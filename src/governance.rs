//! Records management: audit retention with checkpoints, the daily digest,
//! version retention, org deletion, and personal data export and erasure.
//! Build plan phase 7.

use serde_json::{Value, json};
use sqlx::SqliteConnection;

use crate::audit::{self, Actor, Event, PLATFORM};
use crate::db::{now, now_ms};
use crate::state::AppState;

/// Shortest audit retention an org can choose, in days. 0 means keep forever.
pub const MIN_RETENTION_DAYS: i64 = 90;
pub const DELETION_GRACE_DAYS: i64 = 14;
/// Audit events removed per transaction by retention.
const PURGE_BATCH: i64 = 5_000;

/// Deletes audit rows while the guard is open. Only called inside a transaction
/// that has already written a checkpoint, or that removes a whole deleted org.
async fn guarded_delete(conn: &mut SqliteConnection, chain: &str, through_seq: Option<i64>) -> sqlx::Result<u64> {
    sqlx::query("UPDATE audit_guard SET purging = 1, chain = ?, through_seq = ? WHERE id = 1")
        .bind(chain)
        .bind(through_seq)
        .execute(&mut *conn)
        .await?;
    let n = match through_seq {
        Some(seq) => {
            sqlx::query("DELETE FROM audit_events WHERE chain = ? AND seq <= ?")
                .bind(chain)
                .bind(seq)
                .execute(&mut *conn)
                .await?
        }
        None => sqlx::query("DELETE FROM audit_events WHERE chain = ?").bind(chain).execute(&mut *conn).await?,
    }
    .rows_affected();
    sqlx::query("UPDATE audit_guard SET purging = 0, chain = NULL, through_seq = NULL WHERE id = 1")
        .execute(&mut *conn)
        .await?;
    if through_seq.is_none() {
        // The whole chain went with its org; so does its head.
        sqlx::query("DELETE FROM audit_heads WHERE chain = ?").bind(chain).execute(&mut *conn).await?;
    }
    Ok(n)
}

/// Removes audit events older than each org's retention. Before deleting, it
/// appends a signed `audit.checkpoint` recording the MAC of the last removed
/// event, so the shortened chain still verifies from that point.
pub async fn purge_audit(state: &AppState) -> anyhow::Result<u64> {
    let mut orgs: Vec<(String, i64)> = sqlx::query_as(
        "SELECT o.id, COALESCE(s.audit_retention_days, 730) FROM orgs o LEFT JOIN org_settings s ON s.org_id = o.id",
    )
    .fetch_all(&state.db.r)
    .await?;
    // The platform chain holds sign-ins and admin actions with email addresses,
    // so it has a retention period too, set by the operator.
    orgs.push((PLATFORM.to_string(), state.cfg.platform_audit_retention_days));
    let mut total = 0;
    for (org_id, days) in orgs {
        if days == 0 {
            continue;
        }
        let cutoff = now_ms() - days.max(MIN_RETENTION_DAYS) * 86_400_000;
        let target: Option<i64> = sqlx::query_scalar("SELECT MAX(seq) FROM audit_events WHERE chain = ? AND ts_ms < ?")
            .bind(&org_id)
            .bind(cutoff)
            .fetch_one(&state.db.r)
            .await?;
        let Some(target) = target else { continue };
        // In batches, each behind its own checkpoint, so a large first purge
        // doesn't hold the only write connection for minutes, and the chain
        // verifies after every batch.
        loop {
            let mut tx = state.db.w.begin().await?;
            let batch: Option<(i64, Vec<u8>, i64)> = sqlx::query_as(
                "SELECT seq, mac, n FROM (SELECT seq, mac, ROW_NUMBER() OVER (ORDER BY seq) AS n FROM audit_events \
                 WHERE chain = ? AND seq <= ? ORDER BY seq LIMIT ?) ORDER BY seq DESC LIMIT 1",
            )
            .bind(&org_id)
            .bind(target)
            .bind(PURGE_BATCH)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((seq, mac, count)) = batch else { break };
            audit::append(
                &mut tx,
                &state.keys,
                &Actor::system(),
                Event::ok(&org_id, "audit.checkpoint").detail(json!({
                    "through_seq": seq, "last_mac": hex::encode(&mac), "deleted": count, "retention_days": days,
                })),
            )
            .await?;
            total += guarded_delete(&mut tx, &org_id, Some(seq)).await?;
            tx.commit().await?;
            if seq >= target {
                break;
            }
        }
    }
    Ok(total)
}

/// Emails each org's admins yesterday's activity and the chain's latest
/// fingerprint. A copy outside the system means a rewritten log can be caught.
pub async fn digest(state: &AppState) -> anyhow::Result<String> {
    // Suspended orgs too: a suspension is exactly when someone might tidy the log.
    let mut chains: Vec<(String, String)> = sqlx::query_as(
        "SELECT o.id, o.name FROM orgs o LEFT JOIN org_settings s ON s.org_id = o.id \
         WHERE o.status IN ('active', 'suspended') AND COALESCE(s.daily_digest, 1) = 1",
    )
    .fetch_all(&state.db.r)
    .await?;
    // The platform chain records sign-ins, admin changes, erasures and key
    // rotations; its digest goes to the platform admins.
    chains.push((PLATFORM.to_string(), "the platform".to_string()));
    let since = now_ms() - 86_400_000;
    let (mut sent, mut failed) = (0, 0);
    for (org_id, name) in chains {
        let counts: Vec<(String, i64)> = sqlx::query_as(
            "SELECT action, COUNT(*) FROM audit_events WHERE chain = ? AND ts_ms >= ? GROUP BY action ORDER BY COUNT(*) DESC",
        )
        .bind(&org_id)
        .bind(since)
        .fetch_all(&state.db.r)
        .await?;
        if counts.is_empty() {
            continue;
        }
        let (seq, mac): (i64, Vec<u8>) =
            sqlx::query_as("SELECT seq, mac FROM audit_events WHERE chain = ? ORDER BY seq DESC LIMIT 1")
                .bind(&org_id)
                .fetch_one(&state.db.r)
                .await?;
        let admins: Vec<String> = if org_id == PLATFORM {
            sqlx::query_scalar("SELECT email FROM users WHERE is_platform_admin = 1 AND status = 'active'")
                .fetch_all(&state.db.r)
                .await?
        } else {
            sqlx::query_scalar(
                "SELECT u.email FROM org_members m JOIN users u ON u.id = m.user_id \
                 WHERE m.org_id = ? AND m.role = 'admin' AND u.status = 'active'",
            )
            .bind(&org_id)
            .fetch_all(&state.db.r)
            .await?
        };
        let fp = audit::fingerprint(&mac);
        let mut body = format!("Activity in {name} on PublicServe over the last 24 hours:\n\n");
        for (action, n) in &counts {
            body.push_str(&format!("  {n:>6}  {action}\n"));
        }
        body.push_str(&format!(
            "\nLatest audit event: number {seq}\nFingerprint: {fp}\n\n\
             Keep this email. The fingerprint comes from a chain covering every earlier event, so if the \
             audit log were ever cut back or rewritten, event {seq} would be missing or no longer match it. \
             Check it any time under \"Check a fingerprint\" on the audit log page, or with:\n\
             publicserve audit-verify --expect {org_id}:{seq}:{fp}\n\n\
             {}\n",
            if org_id == PLATFORM {
                "Sent to platform admins."
            } else {
                "Org admins can turn these emails off in the organisation's settings."
            }
        ));
        // One bad address or a mail server hiccup shouldn't cost every other org its digest.
        for to in admins {
            let msg = crate::mail::Outgoing {
                to: to.clone(),
                subject: format!("PublicServe daily record for {name}"),
                body: body.clone(),
            };
            match state.mailer.send(msg).await {
                Ok(()) => sent += 1,
                Err(e) => {
                    tracing::warn!(org = %org_id, to = %to, error = %e, "digest not sent");
                    failed += 1;
                }
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("sent {sent} digests, {failed} failed");
    }
    Ok(format!("sent {sent} digests"))
}

/// Withdraws versions a space's retention rules no longer keep. The current
/// version of a report is never withdrawn.
pub async fn retain_versions(state: &AppState) -> anyhow::Result<u64> {
    let spaces: Vec<(String, String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT id, org_id, keep_versions, keep_days FROM spaces WHERE keep_versions IS NOT NULL OR keep_days IS NOT NULL",
    )
    .fetch_all(&state.db.r)
    .await?;
    let mut withdrawn = 0;
    for (space_id, org_id, keep_versions, keep_days) in spaces {
        let reports: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT id, current_version_id FROM reports WHERE space_id = ?")
                .bind(&space_id)
                .fetch_all(&state.db.r)
                .await?;
        for (report_id, current) in reports {
            let versions: Vec<(String, i64)> = sqlx::query_as(
                "SELECT id, created_at FROM versions WHERE report_id = ? AND status = 'committed' AND withdrawn_at IS NULL \
                 ORDER BY created_at DESC, id DESC",
            )
            .bind(&report_id)
            .fetch_all(&state.db.r)
            .await?;
            for (i, (vid, created)) in versions.iter().enumerate() {
                if Some(vid) == current.as_ref() {
                    continue;
                }
                let too_many = keep_versions.is_some_and(|k| i as i64 >= k);
                let too_old = keep_days.is_some_and(|d| *created < now() - d * 86400);
                if !(too_many || too_old) {
                    continue;
                }
                let mut tx = state.db.w.begin().await?;
                // Checked again in the update: the version may have been promoted
                // since it was read, and a live share link may be pinned to it.
                let n = sqlx::query(
                    "UPDATE versions SET withdrawn_at = ?1 WHERE id = ?2 AND withdrawn_at IS NULL \
                     AND id IS NOT (SELECT current_version_id FROM reports WHERE id = ?3) \
                     AND NOT EXISTS (SELECT 1 FROM share_links WHERE version_id = ?2 AND revoked_at IS NULL AND expires_at > ?1)",
                )
                .bind(now())
                .bind(vid)
                .bind(&report_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if n == 1 {
                    audit::append(
                        &mut tx,
                        &state.keys,
                        &Actor::system(),
                        Event::ok(&org_id, "version.withdrawn").target("version", vid).detail(json!({
                            "report": report_id, "reason": "retention",
                            "keep_versions": keep_versions, "keep_days": keep_days,
                        })),
                    )
                    .await?;
                }
                tx.commit().await?;
                if n == 1 {
                    remove_withdrawn_files(state, vid).await?;
                    withdrawn += 1;
                }
            }
        }
    }
    Ok(withdrawn)
}

/// Deletes a withdrawn version's files and records that it did.
pub async fn remove_withdrawn_files(state: &AppState, version_id: &str) -> anyhow::Result<()> {
    state.store.delete_version(version_id).await;
    sqlx::query("UPDATE versions SET files_removed_at = ? WHERE id = ?")
        .bind(now())
        .bind(version_id)
        .execute(&state.db.w)
        .await?;
    Ok(())
}

/// Deletes orgs whose grace period has ended: content first, then rows (which
/// removes the wrapped data key, so backups of the content can't be decrypted),
/// then the org's audit chain. The platform chain keeps a record.
pub async fn delete_due_orgs(state: &AppState) -> anyhow::Result<u64> {
    let due: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, slug, name FROM orgs WHERE delete_after IS NOT NULL AND delete_after <= ?")
            .bind(now())
            .fetch_all(&state.db.r)
            .await?;
    let mut deleted = 0;
    for (org_id, slug, name) in due {
        let versions: Vec<String> =
            sqlx::query_scalar("SELECT id FROM versions WHERE org_id = ?").bind(&org_id).fetch_all(&state.db.r).await?;
        for v in &versions {
            state.store.delete_version(v).await;
        }
        let mut tx = state.db.w.begin().await?;
        sqlx::query(
            "DELETE FROM subscriptions WHERE scope_id IN (SELECT id FROM spaces WHERE org_id = ?1) \
             OR scope_id IN (SELECT id FROM reports WHERE org_id = ?1)",
        )
        .bind(&org_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM orgs WHERE id = ?").bind(&org_id).execute(&mut *tx).await?;
        let events = guarded_delete(&mut tx, &org_id, None).await?;
        audit::append(
            &mut tx,
            &state.keys,
            &Actor::system(),
            Event::ok(PLATFORM, "platform.org_deleted").target("org", &org_id).detail(json!({
                "slug": slug, "name": name, "versions": versions.len(), "audit_events": events,
            })),
        )
        .await?;
        tx.commit().await?;
        deleted += 1;
    }
    if deleted > 0 {
        // Overwritten pages (secure_delete) only leave the WAL at a checkpoint.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&state.db.w).await?;
    }
    Ok(deleted)
}

/// The `retention` job: audit retention, version retention and org deletion.
/// Runs each part even if an earlier one fails, so a stuck org deletion doesn't
/// also stop audit retention and version retention.
pub async fn retention_job(state: &AppState) -> anyhow::Result<String> {
    let mut done = Vec::new();
    let mut errors = Vec::new();
    match delete_due_orgs(state).await {
        Ok(n) => done.push(format!("deleted {n} orgs")),
        Err(e) => errors.push(format!("org deletion: {e}")),
    }
    match purge_audit(state).await {
        Ok(n) => done.push(format!("{n} audit events past retention")),
        Err(e) => errors.push(format!("audit retention: {e}")),
    }
    match retain_versions(state).await {
        Ok(n) => done.push(format!("withdrew {n} versions")),
        Err(e) => errors.push(format!("version retention: {e}")),
    }
    if !errors.is_empty() {
        anyhow::bail!("{}; {}", errors.join("; "), done.join(", "));
    }
    Ok(done.join(", "))
}

// --- Personal data -------------------------------------------------------------

/// Everything PublicServe holds about a person, as JSON.
pub async fn export_user(state: &AppState, user_id: &str) -> anyhow::Result<Value> {
    let pool = &state.db.r;
    let user: (String, String, Option<String>, String, bool, i64, Option<i64>) = sqlx::query_as(
        "SELECT id, email, display_name, status, is_platform_admin, created_at, last_login_at FROM users WHERE id = ?",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    let orgs: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT o.name, m.role, m.added_at FROM org_members m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = ?",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let spaces: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT o.name, s.name, sm.role, sm.added_at FROM space_members sm JOIN spaces s ON s.id = sm.space_id \
         JOIN orgs o ON o.id = s.org_id WHERE sm.user_id = ?",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let grants: Vec<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT r.title, g.created_at, g.expires_at FROM report_grants g JOIN reports r ON r.id = g.report_id WHERE g.user_id = ?",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let subs: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT scope_type, scope_id, created_at FROM subscriptions WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    let sessions: Vec<(i64, i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT created_at, last_seen_at, ip, user_agent FROM sessions WHERE user_id = ? ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let events: Vec<audit::Row> =
        sqlx::query_as("SELECT * FROM audit_events WHERE actor_id = ?1 OR target_id = ?1 ORDER BY seq")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    let identities: Vec<(String, i64, Option<i64>)> =
        sqlx::query_as("SELECT provider, created_at, last_used_at FROM user_identities WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    let mfa: Option<Option<i64>> = sqlx::query_scalar("SELECT enabled_at FROM user_totp WHERE user_id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    let links: Vec<(String, String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT r.title, l.label, l.created_at, l.expires_at, l.revoked_at FROM share_links l \
         JOIN reports r ON r.id = l.report_id WHERE l.created_by = ?",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let tokens: Vec<(String, String, i64, i64, Option<i64>)> =
        sqlx::query_as("SELECT name, scope, created_at, expires_at, revoked_at FROM api_tokens WHERE created_by = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    let mail: Vec<(String, i64, Option<i64>)> =
        sqlx::query_as("SELECT version_id, created_at, sent_at FROM mail_queue WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    Ok(json!({
        "exported_at": now(),
        "account": {
            "id": user.0, "email": user.1, "display_name": user.2, "status": user.3,
            "platform_admin": user.4, "created_at": user.5, "last_sign_in": user.6,
        },
        "organisations": orgs.iter().map(|(n, r, a)| json!({"organisation": n, "role": r, "added_at": a})).collect::<Vec<_>>(),
        "spaces": spaces.iter().map(|(o, s, r, a)| json!({"organisation": o, "space": s, "role": r, "added_at": a})).collect::<Vec<_>>(),
        "shared_reports": grants.iter().map(|(t, c, e)| json!({"report": t, "shared_at": c, "expires_at": e})).collect::<Vec<_>>(),
        "following": subs.iter().map(|(t, id, c)| json!({"type": t, "id": id, "since": c})).collect::<Vec<_>>(),
        "sessions": sessions.iter().map(|(c, l, ip, ua)| json!({"started": c, "last_seen": l, "ip": ip, "browser": ua})).collect::<Vec<_>>(),
        "sign_in_providers": identities.iter().map(|(p, c, u)| json!({"provider": p, "linked_at": c, "last_used": u})).collect::<Vec<_>>(),
        "authenticator_app": mfa.map(|enabled| json!({"enabled_at": enabled})),
        "share_links_created": links.iter().map(|(t, l, c, e, r)| json!({"report": t, "label": l, "created_at": c, "expires_at": e, "revoked_at": r})).collect::<Vec<_>>(),
        "api_tokens_created": tokens.iter().map(|(n, s, c, e, r)| json!({"name": n, "scope": s, "created_at": c, "expires_at": e, "revoked_at": r})).collect::<Vec<_>>(),
        "update_emails": mail.iter().map(|(v, c, s)| json!({"version": v, "queued_at": c, "sent_at": s})).collect::<Vec<_>>(),
        "activity": events.iter().map(|e| json!({
            "time_ms": e.ts_ms, "action": e.action, "outcome": e.outcome, "by_you": e.actor_id.as_deref() == Some(user_id),
            "target_type": e.target_type, "target_id": e.target_id, "ip": e.ip, "detail": e.detail,
        })).collect::<Vec<_>>(),
    }))
}

/// Why an account can't be erased yet, if anything. Runs inside the erasure's
/// write transaction so two admins erasing each other can't both pass, and
/// counts only admins who can still sign in.
async fn erasure_blocker(conn: &mut sqlx::SqliteConnection, user_id: &str) -> sqlx::Result<Option<String>> {
    let last_admin_of: Option<String> = sqlx::query_scalar(
        "SELECT o.name FROM org_members m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = ?1 AND m.role = 'admin' \
         AND NOT EXISTS (SELECT 1 FROM org_members m2 JOIN users u2 ON u2.id = m2.user_id \
                         WHERE m2.org_id = m.org_id AND m2.role = 'admin' AND m2.user_id <> ?1 AND u2.status <> 'disabled') \
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(org) = last_admin_of {
        return Ok(Some(format!("This account is the only admin of {org}. Make someone else an admin first.")));
    }
    let last_platform: bool = sqlx::query_scalar(
        "SELECT is_platform_admin = 1 AND NOT EXISTS (SELECT 1 FROM users u2 WHERE u2.is_platform_admin = 1 \
                AND u2.status = 'active' AND u2.id <> ?1) \
         FROM users WHERE id = ?1",
    )
    .bind(user_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(last_platform.then(|| "This is the only platform admin. Add another platform admin first.".to_string()))
}

/// Removes a person's account details, memberships, shares, sessions, second
/// factors and sign-in provider links. Returns why it couldn't, having changed
/// nothing, if erasing would leave an org or the instance without an admin.
/// Audit events stay until retention removes them (build plan D4); the account
/// row stays, without the email or name, so those events still resolve to an id.
pub async fn erase_user(state: &AppState, actor: &Actor, user_id: &str) -> anyhow::Result<Option<String>> {
    let mut tx = state.db.w.begin().await?;
    if let Some(why) = erasure_blocker(&mut tx, user_id).await? {
        return Ok(Some(why));
    }
    let email: String =
        sqlx::query_scalar("SELECT email FROM users WHERE id = ?").bind(user_id).fetch_one(&mut *tx).await?;
    // Each org the person leaves records it in its own log.
    let orgs: Vec<(String, String)> = sqlx::query_as("SELECT org_id, role FROM org_members WHERE user_id = ?")
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
    for (org_id, role) in &orgs {
        audit::append(
            &mut tx,
            &state.keys,
            actor,
            Event::ok(org_id, "member.removed")
                .target("user", user_id)
                .detail(json!({"role": role, "reason": "erasure"})),
        )
        .await?;
    }
    for sql in [
        "DELETE FROM org_members WHERE user_id = ?",
        "DELETE FROM space_members WHERE user_id = ?",
        "DELETE FROM report_grants WHERE user_id = ?",
        "DELETE FROM subscriptions WHERE user_id = ?",
        "DELETE FROM sessions WHERE user_id = ?",
        "DELETE FROM mail_queue WHERE user_id = ?",
        "DELETE FROM user_totp WHERE user_id = ?",
        "DELETE FROM recovery_codes WHERE user_id = ?",
        "DELETE FROM user_identities WHERE user_id = ?",
    ] {
        sqlx::query(sql).bind(user_id).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM login_tokens WHERE email = ?").bind(&email).execute(&mut *tx).await?;
    // Their name and note on update emails still waiting to go to other people.
    sqlx::query("UPDATE mail_queue SET sender_label = NULL, message = NULL WHERE instr(sender_label, ?) > 0")
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE users SET email = 'erased-' || lower(id) || '@erased.invalid', display_name = NULL, \
         status = 'disabled', is_platform_admin = 0 WHERE id = ?",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &state.keys, actor, Event::ok(PLATFORM, "user.erased").target("user", user_id)).await?;
    tx.commit().await?;
    Ok(None)
}

/// Makes an account platform admin from the command line, for when no platform
/// admin can sign in. The bootstrap email only works once, so this is the way
/// back in. Creates the account if needed and re-enables it if disabled, but
/// refuses erased accounts.
pub async fn recover_platform_admin(db: &crate::db::Db, keys: &crate::crypto::Keys, email: &str) -> anyhow::Result<()> {
    let email = crate::auth::normalise_email(email).ok_or_else(|| anyhow::anyhow!("that email doesn't look right"))?;
    anyhow::ensure!(!email.ends_with("@erased.invalid"), "erased accounts can't be used again");
    let mut tx = db.w.begin().await?;
    let (u, _) = crate::auth::ensure_user(&mut tx, &email).await?;
    sqlx::query(
        "UPDATE users SET is_platform_admin = 1, \
         status = CASE WHEN last_login_at IS NULL THEN 'invited' ELSE 'active' END WHERE id = ?",
    )
    .bind(&u.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE instance SET bootstrapped_at = COALESCE(bootstrapped_at, ?) WHERE id = 1")
        .bind(now())
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        keys,
        &Actor::system(),
        Event::ok(PLATFORM, "platform.admin_added")
            .target("user", &u.id)
            .detail(json!({"email": email, "via": "command line"})),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
