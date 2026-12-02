//! Subscriptions and publish notifications. Emails are queued in the same
//! transaction as the publish and sent by the `notify` job, which re-checks that
//! each recipient can still read the version. Emails carry a link, never content.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::json;
use sqlx::SqliteConnection;

use crate::audit::{self, Event};
use crate::auth::CurrentUser;
use crate::db::now;
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::perm::readable_report;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/subscriptions/{scope_type}/{scope_id}", post(toggle))
}

pub async fn is_subscribed(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    scope_type: &str,
    scope_id: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subscriptions WHERE user_id = ? AND scope_type = ? AND scope_id = ?)",
    )
    .bind(user_id)
    .bind(scope_type)
    .bind(scope_id)
    .fetch_one(pool)
    .await
}

/// A follow/unfollow button. `next` is where to return afterwards.
pub fn button(user: &CurrentUser, scope_type: &str, scope_id: &str, subscribed: bool, next: &str) -> maud::Markup {
    maud::html! {
        form method="post" action={ "/subscriptions/" (scope_type) "/" (scope_id) } {
            (crate::web::ui::csrf(user))
            input type="hidden" name="next" value=(next);
            button.secondary type="submit" title="Get an email when a new version becomes current" {
                @if subscribed { "Unfollow" } @else { "Follow" }
            }
        }
    }
}

#[derive(Deserialize)]
struct ToggleForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    next: String,
}

async fn toggle(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((scope_type, scope_id)): Path<(String, String)>,
    Form(f): Form<ToggleForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    // Only return to our own pages.
    // Browsers treat a backslash like a slash, so "/\evil.example" is off-site too.
    if !f.next.starts_with('/') || f.next.starts_with("//") || f.next.contains('\\') {
        return Err(bad("Bad return address."));
    }
    let org_id: String = match scope_type.as_str() {
        "report" => readable_report(&state.db.r, &user.id, &scope_id).await?.ok_or(AppError::NotFound)?.org_id,
        "space" => {
            let row: Option<String> = sqlx::query_scalar(
                "SELECT s.org_id FROM spaces s JOIN org_members m ON m.org_id = s.org_id AND m.user_id = ?1 \
                 JOIN orgs o ON o.id = s.org_id AND o.status = 'active' \
                 WHERE s.id = ?2 AND (m.role = 'admin' OR (m.role <> 'auditor' AND EXISTS (SELECT 1 FROM space_members sm WHERE sm.space_id = s.id AND sm.user_id = ?1)))",
            )
            .bind(&user.id)
            .bind(&scope_id)
            .fetch_optional(&state.db.r)
            .await?;
            row.ok_or(AppError::NotFound)?
        }
        _ => return Err(AppError::NotFound),
    };
    let mut tx = state.db.w.begin().await?;
    let removed = sqlx::query("DELETE FROM subscriptions WHERE user_id = ? AND scope_type = ? AND scope_id = ?")
        .bind(&user.id)
        .bind(&scope_type)
        .bind(&scope_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        sqlx::query("INSERT INTO subscriptions (user_id, scope_type, scope_id, created_at) VALUES (?,?,?,?)")
            .bind(&user.id)
            .bind(&scope_type)
            .bind(&scope_id)
            .bind(now())
            .execute(&mut *tx)
            .await?;
    }
    let action = if removed == 0 { "user.subscribed" } else { "user.unsubscribed" };
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org_id, action).target(&scope_type, &scope_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&f.next).into_response())
}

/// Queues an email to everyone following the report or its space, plus, when
/// `notify_all` is set, everyone who can currently read it. Excludes the publisher.
/// Returns how many recipients were queued. Call inside the publish transaction.
pub async fn enqueue(
    conn: &mut SqliteConnection,
    report_id: &str,
    version_id: &str,
    sender_id: Option<&str>,
    sender_label: Option<&str>,
    notify_all: Option<&str>,
) -> sqlx::Result<u64> {
    let mut queued = 0;
    if let Some(message) = notify_all {
        let message = (!message.trim().is_empty()).then(|| message.trim().to_string());
        queued += sqlx::query(concat!(
            "INSERT OR IGNORE INTO mail_queue (id, user_id, version_id, sender_label, message, created_at) \
             SELECT lower(hex(randomblob(16))), u.id, ?1, ?2, ?3, unixepoch() FROM users u JOIN reports r ON r.id = ?4 \
             WHERE u.status = 'active' AND u.id IS NOT ?5 \
               AND u.id IN (SELECT user_id FROM org_members WHERE org_id = r.org_id \
                            UNION SELECT user_id FROM report_grants WHERE report_id = r.id) AND ",
            crate::can_read_report!()
        ))
        .bind(version_id)
        .bind(sender_label)
        .bind(message)
        .bind(report_id)
        .bind(sender_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    queued += sqlx::query(
        "INSERT OR IGNORE INTO mail_queue (id, user_id, version_id, sender_label, created_at) \
         SELECT lower(hex(randomblob(16))), s.user_id, ?1, ?2, unixepoch() FROM subscriptions s JOIN reports r ON r.id = ?3 \
         WHERE ((s.scope_type = 'report' AND s.scope_id = r.id) OR (s.scope_type = 'space' AND s.scope_id = r.space_id)) \
           AND s.user_id IS NOT ?4",
    )
    .bind(version_id)
    .bind(sender_label)
    .bind(report_id)
    .bind(sender_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(queued)
}

/// The `notify` job: sends pending emails. Permission is checked now, not when
/// queued, so someone who lost access in between gets nothing.
/// Delivery attempts before a notification is given up on. With the backoff in
/// `retry_delay`, the last one is about a day after the first.
#[macro_export]
macro_rules! max_attempts {
    () => {
        "8"
    };
}
pub use max_attempts;

/// Seconds to wait after the `attempts`th failure: 4 minutes, then 16, then
/// about an hour, then every 4 to 6 hours.
pub(crate) fn retry_delay(attempts: i64) -> i64 {
    (60 * 4i64.pow(attempts.clamp(1, 6) as u32)).min(6 * 3600)
}

pub async fn drain(state: &AppState) -> anyhow::Result<String> {
    let pending: Vec<(String, String, String, String, Option<String>, Option<String>, i64)> = sqlx::query_as(concat!(
        "SELECT q.id, q.user_id, u.email, q.version_id, q.sender_label, q.message, q.attempts FROM mail_queue q \
             JOIN users u ON u.id = q.user_id WHERE q.sent_at IS NULL AND q.next_attempt_at <= unixepoch() \
             AND q.attempts < ",
        max_attempts!(),
        " ORDER BY q.created_at LIMIT 200"
    ))
    .fetch_all(&state.db.r)
    .await?;
    let (mut sent, mut skipped, mut failed) = (0, 0, 0);
    for (id, user_id, email, version_id, sender, message, attempts) in pending {
        let Some(v) = crate::perm::readable_version(&state.db.r, &user_id, &version_id).await? else {
            sqlx::query("UPDATE mail_queue SET sent_at = ?, last_error = 'no access at send time' WHERE id = ?")
                .bind(now())
                .bind(&id)
                .execute(&state.db.w)
                .await?;
            skipped += 1;
            continue;
        };
        let (title, org, member): (String, String, bool) = sqlx::query_as(
            "SELECT r.title, o.name, EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = r.org_id AND m.user_id = ?) \
             FROM reports r JOIN orgs o ON o.id = r.org_id WHERE r.id = ?",
        )
        .bind(&user_id)
        .bind(&v.report_id)
        .fetch_one(&state.db.r)
        .await?;
        let link = state.cfg.url(&format!("/r/{}", v.report_id));
        let footer = "You're getting this because you follow this report or its space, or the publisher \
                      notified everyone who can read it. To stop following, open the report and choose Unfollow.\n";
        // People outside the org, reading through a share, get no title, org name or
        // publisher's note: email passes through servers neither side controls, and
        // titles can be sensitive. Signing in shows them everything.
        let (subject, body) = if member {
            let mut body = format!(
                "{} published a new version of \"{title}\" in {org}.\n\n",
                sender.as_deref().unwrap_or("Someone")
            );
            if let Some(m) = &message {
                body.push_str(m);
                body.push_str("\n\n");
            }
            body.push_str(&format!("Read it: {link}\n\n{footer}"));
            (format!("Updated: {title}"), body)
        } else {
            (
                "A report shared with you has been updated".to_string(),
                format!("A report shared with you on PublicServe has a new version.\n\nRead it: {link}\n\n{footer}"),
            )
        };
        let result = state.mailer.send(crate::mail::Outgoing { to: email, subject, body }).await;
        match result {
            Ok(()) => {
                sqlx::query("UPDATE mail_queue SET sent_at = ?, attempts = attempts + 1 WHERE id = ?")
                    .bind(now())
                    .bind(&id)
                    .execute(&state.db.w)
                    .await?;
                sent += 1;
            }
            Err(e) => {
                sqlx::query(
                    "UPDATE mail_queue SET attempts = attempts + 1, last_error = ?, next_attempt_at = ? WHERE id = ?",
                )
                .bind(e.to_string())
                .bind(now() + retry_delay(attempts + 1))
                .bind(&id)
                .execute(&state.db.w)
                .await?;
                failed += 1;
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("sent {sent}, skipped {skipped}, {failed} failed and will retry");
    }
    Ok(format!("sent {sent}, skipped {skipped}"))
}

/// Audits a "notify everyone" request.
pub async fn audit_notified(
    conn: &mut SqliteConnection,
    state: &AppState,
    actor: &audit::Actor,
    org_id: &str,
    version_id: &str,
    recipients: u64,
) -> sqlx::Result<()> {
    audit::append(
        conn,
        &state.keys,
        actor,
        Event::ok(org_id, "version.notified").target("version", version_id).detail(json!({"recipients": recipients})),
    )
    .await
}
