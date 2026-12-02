//! Phase 7: key rotation, audit retention, digest, version retention, org
//! deletion, personal data export and erasure, access explorer.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use publicserve::audit;

const NEW_KEY: [u8; 32] = [77u8; 32];

/// acme with space finance. ada admin; bob reads finance; carol publishes.
async fn setup(t: &TestApp) -> (Browser, Browser, Browser, Browser) {
    let mut root = t.login(BOOTSTRAP).await;
    let csrf = t.csrf(&mut root).await;
    t.post(
        &mut root,
        "/admin/orgs",
        &[("_csrf", &csrf), ("name", "Acme"), ("slug", "acme"), ("admin_email", "ada@acme.test")],
    )
    .await;
    let mut ada = t.login("ada@acme.test").await;
    let csrf = t.csrf(&mut ada).await;
    for (e, r) in [("bob@acme.test", "member"), ("carol@acme.test", "member")] {
        t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", e), ("role", r)]).await;
    }
    t.post(&mut ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Finance"), ("slug", "finance")]).await;
    for (e, r) in [("bob@acme.test", "reader"), ("carol@acme.test", "publisher")] {
        t.post(&mut ada, "/o/acme/s/finance/members", &[("_csrf", &csrf), ("email", e), ("role", r)]).await;
    }
    let bob = t.login("bob@acme.test").await;
    let carol = t.login("carol@acme.test").await;
    (root, ada, bob, carol)
}

async fn token(t: &TestApp, ada: &mut Browser) -> String {
    let sid: String = sqlx::query_scalar("SELECT id FROM spaces").fetch_one(&t.state.db.r).await.unwrap();
    let csrf = t.csrf(ada).await;
    let page = t
        .post(ada, "/o/acme/tokens", &[("_csrf", &csrf), ("name", "ci"), ("space_id", &sid), ("days", "30")])
        .await
        .text();
    let start = page.find("<pre>ps_").unwrap() + 5;
    page[start..].split('<').next().unwrap().to_string()
}

async fn publish(t: &TestApp, token: &str, slug: &str, body: &'static str) -> StatusCode {
    t.send(
        &mut Browser::default(),
        Request::post(format!("/api/v1/reports/{slug}/versions"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "text/html")
            .header("x-publicserve-promote", "true"),
        Body::from(body),
    )
    .await
    .status
}

fn iframe_src(page: &str) -> String {
    let start = page.find("<iframe").unwrap();
    extract_after(&page[start..], "src=\"").unwrap().replace("&amp;", "&")
}

async fn verify_all(t: &TestApp) {
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(reports.iter().all(|r| r.broken_at.is_none()), "{reports:?}");
}

#[tokio::test]
async fn rotation_keeps_tokens_links_content_and_history_working() {
    let t = TestApp::new().await;
    let (_root, mut ada, mut bob, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    assert_eq!(publish(&t, &tok, "q3", "<p>before</p>").await, StatusCode::CREATED);
    let csrf = t.csrf(&mut ada).await;
    t.post(
        &mut ada,
        "/o/acme/settings/sharing",
        &[("_csrf", &csrf), ("external_domains", ""), ("link_max_days", "30"), ("share_links", "1")],
    )
    .await;
    let page = t
        .post(&mut ada, "/o/acme/s/finance/r/q3/links", &[("_csrf", &csrf), ("label", "l"), ("days", "7")])
        .await
        .text();
    let start = page.find("/l/").unwrap();
    let link = page[start..].split('<').next().unwrap().to_string();

    // Wrong previous key: refused, nothing changes.
    assert!(publicserve::rotate::rotate(&t.state.db, &[1u8; 32], &NEW_KEY, false).await.is_err());
    let (from, to, orgs) = publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &NEW_KEY, false).await.unwrap();
    assert_eq!((from, to, orgs), (1, 2, 1));
    // Rotating again from the old key fails: it isn't current any more.
    assert!(publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &[78u8; 32], false).await.is_err());

    let t = t.restart(|c| c.master_key = NEW_KEY).await;
    assert_eq!(t.state.keys.version, 2);
    assert_eq!(publish(&t, &tok, "q3", "<p>after</p>").await, StatusCode::CREATED, "old token still works");
    let src = iframe_src(&t.get(&mut bob, "/o/acme/s/finance/r/q3").await.text());
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), "<p>after</p>");
    let v1: String = sqlx::query_scalar("SELECT id FROM versions ORDER BY created_at, id LIMIT 1")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let old = iframe_src(&t.get(&mut bob, &format!("/o/acme/s/finance/r/q3?v={v1}")).await.text());
    assert_eq!(
        t.get(&mut Browser::default(), &old).await.text(),
        "<p>before</p>",
        "content from before rotation decrypts"
    );
    let lp = t.get(&mut Browser::default(), &link).await;
    assert_eq!(lp.status, StatusCode::OK, "old share link still works");
    verify_all(&t).await;
    let versions: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT key_version FROM audit_events ORDER BY 1")
        .fetch_all(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(versions, [1, 2]);

    // The server refuses to start with the old key now.
    let cfg_dir = t.dir.path().to_path_buf();
    let mut cfg = test_config(&cfg_dir);
    cfg.master_key = [42u8; 32];
    let db = t.state.db.clone();
    assert!(publicserve::state::AppState::new(cfg, db, publicserve::mail::Mailer::Log).await.is_err());
}

#[tokio::test]
async fn retention_removes_old_audit_events_behind_a_checkpoint() {
    let t = TestApp::new().await;
    let (_root, mut ada, _, _) = setup(&t).await;
    let org: String = sqlx::query_scalar("SELECT id FROM orgs").fetch_one(&t.state.db.r).await.unwrap();
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE chain = ?")
        .bind(&org)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    // Age the first three events by a year. That breaks their MACs, which is fine:
    // retention removes exactly those, and the rest must still verify.
    sqlx::query("DROP TRIGGER audit_no_update").execute(&t.state.db.w).await.unwrap();
    sqlx::query("UPDATE audit_events SET ts_ms = ts_ms - 400 * 86400000 WHERE seq IN (SELECT seq FROM audit_events WHERE chain = ? ORDER BY seq LIMIT 3)")
        .bind(&org)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    let csrf = t.csrf(&mut ada).await;
    let r = t
        .post(
            &mut ada,
            "/o/acme/settings/records",
            &[("_csrf", &csrf), ("audit_retention_days", "30"), ("daily_digest", "1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "under 90 days is refused");
    t.post(
        &mut ada,
        "/o/acme/settings/records",
        &[("_csrf", &csrf), ("audit_retention_days", "365"), ("daily_digest", "1")],
    )
    .await;

    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE chain = ?")
        .bind(&org)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    // Three removed; the settings change and the checkpoint added.
    assert_eq!(after, total - 3 + 2);
    verify_all(&t).await;
    let rows = audit::all(&t.state.db.r, &org).await.unwrap();
    assert!(rows.iter().any(|r| r.action == "audit.checkpoint"));
    assert_eq!(audit::verify_rows(&t.state.keys, &org, rows.iter()).broken_at, None, "an export verifies offline too");
    // Deleting outside the retention job is still refused.
    assert!(sqlx::query("DELETE FROM audit_events WHERE chain = ?").bind(&org).execute(&t.state.db.w).await.is_err());
}

#[tokio::test]
async fn digest_carries_the_chain_fingerprint() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    publicserve::jobs::run(&t.state, "digest").await.unwrap();
    let mail = t.last_mail_to("ada@acme.test").unwrap();
    assert!(mail.subject.contains("daily record for Acme"));
    let org: String = sqlx::query_scalar("SELECT id FROM orgs").fetch_one(&t.state.db.r).await.unwrap();
    let mac: Vec<u8> = sqlx::query_scalar("SELECT mac FROM audit_events WHERE chain = ? ORDER BY seq DESC LIMIT 1")
        .bind(&org)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert!(mail.body.contains(&hex::encode(&mac[..16])), "{}", mail.body);
}

#[tokio::test]
async fn version_retention_keeps_current_and_newest() {
    let t = TestApp::new().await;
    let (_root, mut ada, mut bob, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    for body in ["<p>1</p>", "<p>2</p>", "<p>3</p>", "<p>4</p>"] {
        publish(&t, &tok, "q3", body).await;
    }
    let csrf = t.csrf(&mut ada).await;
    let r = t
        .post(&mut ada, "/o/acme/s/finance/retention", &[("_csrf", &csrf), ("keep_versions", "2"), ("keep_days", "")])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM versions WHERE withdrawn_at IS NULL")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(live, 2);
    let src = iframe_src(&t.get(&mut bob, "/o/acme/s/finance/r/q3").await.text());
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), "<p>4</p>");
    let reasons: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'version.withdrawn' AND detail LIKE '%retention%'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(reasons, 2);
    verify_all(&t).await;
}

#[tokio::test]
async fn org_deletion_has_a_grace_period_then_removes_everything() {
    let t = TestApp::new().await;
    let (mut root, mut ada, _, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    publish(&t, &tok, "q3", "<p>x</p>").await;
    let org: String = sqlx::query_scalar("SELECT id FROM orgs").fetch_one(&t.state.db.r).await.unwrap();
    let version: String = sqlx::query_scalar("SELECT id FROM versions").fetch_one(&t.state.db.r).await.unwrap();
    let csrf = t.csrf(&mut root).await;
    let r =
        t.post(&mut root, &format!("/admin/orgs/{org}/deletion"), &[("_csrf", &csrf), ("action", "schedule")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(t.last_mail_to("ada@acme.test").unwrap().subject.contains("scheduled deletion"));
    assert!(t.get(&mut ada, "/o/acme").await.text().contains("scheduled for deletion"));

    // Nothing happens inside the grace period.
    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    assert_eq!(t.get(&mut ada, "/o/acme").await.status, StatusCode::OK);

    sqlx::query("UPDATE orgs SET delete_after = unixepoch() - 1").execute(&t.state.db.w).await.unwrap();
    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    assert_eq!(t.get(&mut ada, "/o/acme").await.status, StatusCode::NOT_FOUND);
    assert!(!t.dir.path().join("content/v").join(&version).exists());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE chain = ?")
        .bind(&org)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let recorded: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'platform.org_deleted'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(recorded, 1);
    verify_all(&t).await;
}

#[tokio::test]
async fn people_can_export_and_erase_their_data() {
    let t = TestApp::new().await;
    let (mut root, mut ada, mut bob, _) = setup(&t).await;
    let r = t.get(&mut bob, "/account/export.json").await;
    assert_eq!(r.status, StatusCode::OK);
    let data: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(data["account"]["email"], "bob@acme.test");
    assert_eq!(data["spaces"][0]["role"], "reader");

    let csrf = t.csrf(&mut ada).await;
    let r = t.post(&mut ada, "/account/delete", &[("_csrf", &csrf), ("confirm", "ada@acme.test")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the only admin can't delete themselves");

    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/account/delete", &[("_csrf", &csrf), ("confirm", "wrong@acme.test")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t.post(&mut bob, "/account/delete", &[("_csrf", &csrf), ("confirm", "bob@acme.test")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(t.get(&mut bob, "/").await.status, StatusCode::SEE_OTHER, "signed out");
    let (email, status): (String, String) =
        sqlx::query_as("SELECT email, status FROM users WHERE email LIKE 'erased-%'")
            .fetch_one(&t.state.db.r)
            .await
            .unwrap();
    assert!(email.ends_with("@erased.invalid"));
    assert_eq!(status, "disabled");
    let memberships: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_members m JOIN users u ON u.id = m.user_id WHERE u.status = 'disabled'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(memberships, 0);

    // A platform admin can erase someone else.
    let carol: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'carol@acme.test'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let csrf = t.csrf(&mut root).await;
    let r = t.post(&mut root, &format!("/admin/users/{carol}/erase"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::OK);
    verify_all(&t).await;
}

#[tokio::test]
async fn managers_see_who_can_read_a_report() {
    let t = TestApp::new().await;
    let (_root, mut ada, mut bob, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    publish(&t, &tok, "q3", "<p>x</p>").await;
    let csrf = t.csrf(&mut ada).await;
    t.post(
        &mut ada,
        "/o/acme/settings/sharing",
        &[
            ("_csrf", &csrf),
            ("external_domains", ""),
            ("link_max_days", "30"),
            ("share_links", "1"),
            ("external_sharing", "1"),
        ],
    )
    .await;
    t.post(&mut ada, "/o/acme/s/finance/r/q3/grants", &[("_csrf", &csrf), ("email", "dee@partner.test"), ("days", "")])
        .await;
    t.post(
        &mut ada,
        "/o/acme/s/finance/r/q3/links",
        &[("_csrf", &csrf), ("label", "Board"), ("days", "7"), ("max_views", "5")],
    )
    .await;
    let page = t.get(&mut ada, "/o/acme/s/finance/r/q3").await.text();
    let start = page.find("Who can read this right now").expect("explorer shown to managers");
    let section = &page[start..start + 3000];
    for expect in [
        "ada@acme.test",
        "org admin",
        "bob@acme.test",
        "space reader",
        "dee@partner.test",
        "shared",
        "Board",
        "5 views left",
    ] {
        assert!(section.contains(expect), "missing {expect}");
    }
    assert!(
        !t.get(&mut bob, "/o/acme/s/finance/r/q3").await.text().contains("Who can read this"),
        "readers don't see it"
    );
}

#[tokio::test]
async fn command_line_tools_never_create_or_migrate_a_database() {
    let empty = tempfile::tempdir().unwrap();
    let err = publicserve::db::open_existing(empty.path(), false).await.err().unwrap().to_string();
    assert!(err.contains("no database"), "{err}");
    assert!(!empty.path().join("publicserve.db").exists());

    let t = TestApp::new().await;
    let db = publicserve::db::open_existing(t.dir.path(), false).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&db.r).await.unwrap();
    assert_eq!(n, 0);
    assert!(sqlx::query("DELETE FROM users").execute(&db.w).await.is_err(), "read-only means read-only");
}

#[tokio::test]
async fn only_one_process_holds_the_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let held = publicserve::db::lock_data_dir(dir.path()).unwrap();
    let err = publicserve::db::lock_data_dir(dir.path()).err().unwrap().to_string();
    assert!(err.contains("Stop the server first"), "{err}");
    drop(held);
    assert!(publicserve::db::lock_data_dir(dir.path()).is_ok());
}

// --- Audit integrity (December 2026 review) ----------------------------------------------

async fn org_id(t: &TestApp) -> String {
    sqlx::query_scalar("SELECT id FROM orgs").fetch_one(&t.state.db.r).await.unwrap()
}

/// What someone with write access to the database, but not the key, could do:
/// open the guard for a chain and delete from it.
async fn tamper_delete(t: &TestApp, chain: &str, sql: &'static str) {
    sqlx::query("UPDATE audit_guard SET purging = 1, chain = ?, through_seq = NULL WHERE id = 1")
        .bind(chain)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    sqlx::query(sql).bind(chain).execute(&t.state.db.w).await.unwrap();
    sqlx::query("UPDATE audit_guard SET purging = 0, chain = NULL WHERE id = 1").execute(&t.state.db.w).await.unwrap();
}

fn broken<'a>(reports: &'a [audit::ChainReport], chain: &str) -> Option<&'a audit::ChainReport> {
    reports.iter().find(|r| r.chain == chain && r.broken_at.is_some())
}

#[tokio::test]
async fn cutting_a_chain_short_or_deleting_it_is_caught() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    let org = org_id(&t).await;
    verify_all(&t).await;

    tamper_delete(
        &t,
        &org,
        "DELETE FROM audit_events WHERE chain = ?1 AND seq >= (SELECT MAX(seq) - 1 FROM audit_events WHERE chain = ?1)",
    )
    .await;
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    let r = broken(&reports, &org).expect("truncation is caught");
    assert!(r.problem.as_deref().unwrap().contains("head"), "{r:?}");

    tamper_delete(&t, &org, "DELETE FROM audit_events WHERE chain = ?1").await;
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(broken(&reports, &org).is_some(), "a whole missing chain is caught: {reports:?}");

    // Deleting the head too still leaves an org with no chain.
    sqlx::query("DELETE FROM audit_heads WHERE chain = ?").bind(&org).execute(&t.state.db.w).await.unwrap();
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(broken(&reports, &org).is_some(), "{reports:?}");
}

#[tokio::test]
async fn the_guard_only_opens_for_its_own_chain_and_fails_closed() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    let org = org_id(&t).await;
    assert!(sqlx::query("DELETE FROM audit_events WHERE chain = ?").bind(&org).execute(&t.state.db.w).await.is_err());
    sqlx::query("UPDATE audit_guard SET purging = 1, chain = 'platform' WHERE id = 1")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    assert!(
        sqlx::query("DELETE FROM audit_events WHERE chain = ?").bind(&org).execute(&t.state.db.w).await.is_err(),
        "open for another chain is closed for this one"
    );
    sqlx::query("UPDATE audit_guard SET purging = 0, chain = NULL WHERE id = 1").execute(&t.state.db.w).await.unwrap();
    assert!(sqlx::query("DELETE FROM audit_guard").execute(&t.state.db.w).await.is_err(), "the guard row stays");
}

#[tokio::test]
async fn a_retired_key_cant_sign_after_its_successor() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    let org = org_id(&t).await;
    publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &NEW_KEY, false).await.unwrap();
    let t = t.restart(|c| c.master_key = NEW_KEY).await;
    let mut tx = t.state.db.w.begin().await.unwrap();
    audit::append(&mut tx, &t.state.keys, &audit::Actor::system(), audit::Event::ok(&org, "org.renamed"))
        .await
        .unwrap();
    // Someone holding the old key appends a forged event after the rotation.
    let old = publicserve::crypto::Keys::new(&[42u8; 32], 1);
    audit::append(&mut tx, &old, &audit::Actor::system(), audit::Event::ok(&org, "member.removed")).await.unwrap();
    tx.commit().await.unwrap();
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    let r = broken(&reports, &org).expect("forgery caught");
    assert!(r.problem.as_deref().unwrap().contains("after version 2"), "{r:?}");
}

#[tokio::test]
async fn rotation_checks_the_previous_key_even_with_no_orgs_and_can_revoke_old_tokens() {
    let t = TestApp::new().await;
    let _ = t.login(BOOTSTRAP).await;
    let err = publicserve::rotate::rotate(&t.state.db, &[1u8; 32], &NEW_KEY, false).await.unwrap_err().to_string();
    assert!(err.contains("isn't the current master key"), "{err}");
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(reports.iter().all(|r| r.broken_at.is_none()), "nothing changed: {reports:?}");

    let (_root, mut ada, _, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &NEW_KEY, true).await.unwrap();
    let t = t.restart(|c| c.master_key = NEW_KEY).await;
    assert_eq!(publish(&t, &tok, "q3", "<p>x</p>").await, StatusCode::UNAUTHORIZED, "revoked with the old key");
    verify_all(&t).await;

    // And the server won't start with the wrong key.
    let wrong = publicserve::crypto::load_ring(&t.state.db.r, &[42u8; 32]).await;
    assert!(wrong.is_err());
}

#[tokio::test]
async fn digest_fingerprints_can_be_checked_later() {
    let t = TestApp::new().await;
    let (mut root, mut ada, _, _) = setup(&t).await;
    publicserve::jobs::run(&t.state, "digest").await.unwrap();
    let mail = t.last_mail_to("ada@acme.test").unwrap();
    let expect = mail.body.lines().find(|l| l.contains("audit-verify --expect")).unwrap();
    let spec = expect.rsplit(' ').next().unwrap();
    let mut parts = spec.splitn(3, ':');
    let (chain, seq, fp) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
    let seq: i64 = seq.parse().unwrap();
    assert!(audit::check_fingerprint(&t.state.db.r, chain, seq, fp).await.unwrap());
    let page = t.get(&mut ada, &format!("/o/acme/audit?check_seq={seq}&check_fp={fp}")).await.text();
    assert!(page.contains("matches"), "org admins can check it themselves");
    let platform = t.last_mail_to(BOOTSTRAP).unwrap();
    assert!(platform.subject.contains("the platform"), "platform admins get the platform chain's digest");

    tamper_delete(&t, chain, "DELETE FROM audit_events WHERE chain = ?1").await;
    assert!(!audit::check_fingerprint(&t.state.db.r, chain, seq, fp).await.unwrap());
    let page = t.get(&mut root, &format!("/admin/audit?check_seq=1&check_fp={fp}")).await.text();
    assert!(page.contains("doesn't match"));
}

#[tokio::test]
async fn the_platform_chain_has_retention_too() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    sqlx::query("DROP TRIGGER audit_no_update").execute(&t.state.db.w).await.unwrap();
    sqlx::query("UPDATE audit_events SET ts_ms = ts_ms - 800 * 86400000 WHERE seq IN (SELECT seq FROM audit_events WHERE chain = 'platform' ORDER BY seq LIMIT 2)")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    let checkpoint: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE chain = 'platform' AND action = 'audit.checkpoint'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(checkpoint, 1);
    verify_all(&t).await;
}

#[tokio::test]
async fn exports_cover_factors_providers_links_and_tokens() {
    let t = TestApp::new().await;
    let (_root, mut ada, _, _) = setup(&t).await;
    let _tok = token(&t, &mut ada).await;
    let r = t.get(&mut ada, "/account/export.json").await;
    let data: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    for key in ["sign_in_providers", "authenticator_app", "share_links_created", "api_tokens_created", "update_emails"]
    {
        assert!(data.get(key).is_some(), "{key} missing");
    }
    assert_eq!(data["api_tokens_created"][0]["name"], "ci");
    assert!(
        data["activity"].as_array().unwrap().iter().any(|e| e["by_you"] == false),
        "events about you, not only by you"
    );
}

#[tokio::test]
async fn api_titles_keep_their_accents() {
    let t = TestApp::new().await;
    let (_root, mut ada, _, _) = setup(&t).await;
    let tok = token(&t, &mut ada).await;
    let send = |slug: &'static str, name: &'static str, value: &'static [u8]| {
        let (t, tok) = (&t, tok.clone());
        async move {
            t.send(
                &mut Browser::default(),
                Request::post(format!("/api/v1/reports/{slug}/versions"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header(header::CONTENT_TYPE, "text/html")
                    .header(name, axum::http::HeaderValue::from_bytes(value).unwrap()),
                Body::from("<p>x</p>"),
            )
            .await
        }
    };
    assert_eq!(send("raw", "x-publicserve-title", "Qualité des soins".as_bytes()).await.status, StatusCode::CREATED);
    assert_eq!(
        send("enc", "x-publicserve-title-encoded", b"Te%20Whatu%20Ora%20%E2%80%94%20M%C4%81ori").await.status,
        StatusCode::CREATED
    );
    assert_eq!(send("bad", "x-publicserve-title", &[0x51, 0xff, 0xfe]).await.status, StatusCode::BAD_REQUEST);
    let titles: Vec<String> =
        sqlx::query_scalar("SELECT title FROM reports ORDER BY slug").fetch_all(&t.state.db.r).await.unwrap();
    assert_eq!(titles, ["Te Whatu Ora — Māori", "Qualité des soins"]);
}
