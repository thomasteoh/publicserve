//! Role transitions: what someone keeps when their role changes or they leave,
//! what a platform admin can do to an org, the one-time bootstrap, and the
//! second-factor setup flow.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use publicserve::mfa;

/// acme with space finance and report q3. ada admin; bob reads finance; erin is
/// a member outside finance with q3 shared to her.
async fn setup(t: &TestApp) -> (Browser, Browser, Browser, Browser, String) {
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
    for e in ["bob@acme.test", "erin@acme.test"] {
        t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", e), ("role", "member")]).await;
    }
    t.post(&mut ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Finance"), ("slug", "finance")]).await;
    t.post(&mut ada, "/o/acme/s/finance/members", &[("_csrf", &csrf), ("email", "bob@acme.test"), ("role", "reader")])
        .await;

    let sid: String = sqlx::query_scalar("SELECT id FROM spaces").fetch_one(&t.state.db.r).await.unwrap();
    let page = t
        .post(&mut ada, "/o/acme/tokens", &[("_csrf", &csrf), ("name", "ci"), ("space_id", &sid), ("days", "30")])
        .await
        .text();
    let start = page.find("<pre>ps_").unwrap() + 5;
    let token = page[start..].split('<').next().unwrap().to_string();
    let r = t
        .send(
            &mut Browser::default(),
            Request::post("/api/v1/reports/q3/versions")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "text/html")
                .header("x-publicserve-promote", "true"),
            Body::from("<p>q3</p>"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = t
        .post(&mut ada, "/o/acme/s/finance/r/q3/grants", &[("_csrf", &csrf), ("email", "erin@acme.test"), ("days", "")])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let report: String = sqlx::query_scalar("SELECT id FROM reports").fetch_one(&t.state.db.r).await.unwrap();

    let bob = t.login("bob@acme.test").await;
    let erin = t.login("erin@acme.test").await;
    (root, ada, bob, erin, report)
}

async fn user_id(t: &TestApp, email: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE email = ?").bind(email).fetch_one(&t.state.db.r).await.unwrap()
}

async fn org_id(t: &TestApp) -> String {
    sqlx::query_scalar("SELECT id FROM orgs WHERE slug = 'acme'").fetch_one(&t.state.db.r).await.unwrap()
}

async fn count(t: &TestApp, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&t.state.db.r).await.unwrap()
}

#[tokio::test]
async fn becoming_an_auditor_ends_content_access() {
    let t = TestApp::new().await;
    let (_root, mut ada, mut bob, mut erin, report) = setup(&t).await;
    assert_eq!(t.get(&mut bob, "/o/acme/s/finance/r/q3").await.status, StatusCode::OK);
    assert_eq!(t.get(&mut erin, &format!("/r/{report}")).await.status, StatusCode::OK);

    let csrf = t.csrf(&mut ada).await;
    for who in ["bob@acme.test", "erin@acme.test"] {
        let id = user_id(&t, who).await;
        let r = t.post(&mut ada, &format!("/o/acme/members/{id}/role"), &[("_csrf", &csrf), ("role", "auditor")]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    assert_eq!(t.get(&mut bob, "/o/acme/s/finance").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut bob, "/o/acme/s/finance/r/q3").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut erin, &format!("/r/{report}")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut bob, "/o/acme/audit").await.status, StatusCode::OK, "auditors still read the log");
    assert_eq!(count(&t, "SELECT COUNT(*) FROM space_members").await, 0);
    assert_eq!(count(&t, "SELECT COUNT(*) FROM report_grants").await, 0);

    // Even if rows were left behind, the access rule ignores them for auditors.
    let (bob_id, erin_id) = (user_id(&t, "bob@acme.test").await, user_id(&t, "erin@acme.test").await);
    sqlx::query("INSERT INTO space_members (space_id, user_id, role, added_at, added_by) SELECT id, ?, 'reader', 0, 'x' FROM spaces")
        .bind(&bob_id)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    sqlx::query("INSERT INTO report_grants (report_id, user_id, granted_by, created_at) VALUES (?, ?, 'x', 0)")
        .bind(&report)
        .bind(&erin_id)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    assert_eq!(t.get(&mut bob, "/o/acme/s/finance/r/q3").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut erin, &format!("/r/{report}")).await.status, StatusCode::NOT_FOUND);
    let page = t.get(&mut bob, "/o/acme").await.text();
    assert!(!page.contains("Finance"), "auditors don't see spaces listed");
}

#[tokio::test]
async fn leaving_the_org_ends_shared_reports() {
    let t = TestApp::new().await;
    let (_root, mut ada, _bob, mut erin, report) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let id = user_id(&t, "erin@acme.test").await;
    let r = t.post(&mut ada, &format!("/o/acme/members/{id}/remove"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut erin, &format!("/r/{report}")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(count(&t, "SELECT COUNT(*) FROM report_grants").await, 0);
    let detail: String =
        sqlx::query_scalar("SELECT detail FROM audit_events WHERE action = 'member.removed' ORDER BY seq DESC LIMIT 1")
            .fetch_one(&t.state.db.r)
            .await
            .unwrap();
    assert!(detail.contains(r#""shares_removed":1"#), "{detail}");
}

#[tokio::test]
async fn platform_admins_cannot_make_themselves_org_admins() {
    let t = TestApp::new().await;
    let (mut root, _ada, _bob, _erin, _) = setup(&t).await;
    let org = org_id(&t).await;
    let csrf = t.csrf(&mut root).await;
    let path = format!("/admin/orgs/{org}/admins");

    let r = t.post(&mut root, &path, &[("_csrf", &csrf), ("email", BOOTSTRAP)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("can't make themselves"));

    // Nor another platform admin.
    t.post(&mut root, "/admin/platform-admins", &[("_csrf", &csrf), ("email", "pat@ops.test")]).await;
    let r = t.post(&mut root, &path, &[("_csrf", &csrf), ("email", "pat@ops.test")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Nor quietly promote an existing member.
    let r = t.post(&mut root, &path, &[("_csrf", &csrf), ("email", "bob@acme.test")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("already in this organisation"));
    let role: String = sqlx::query_scalar(
        "SELECT m.role FROM org_members m JOIN users u ON u.id = m.user_id WHERE u.email = 'bob@acme.test'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(role, "member");

    // A new admin is fine, and the existing admins hear about it.
    let before = t.mail_count();
    let r = t.post(&mut root, &path, &[("_csrf", &csrf), ("email", "dan@acme.test")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let notice = t.last_mail_to("ada@acme.test").unwrap();
    assert!(notice.subject.contains("new admin"), "{}", notice.subject);
    assert!(notice.body.contains("dan@acme.test"));
    assert_eq!(t.mail_count(), before + 2);
}

#[tokio::test]
async fn bootstrap_email_only_works_once() {
    let t = TestApp::new().await;
    let _ = t.login(BOOTSTRAP).await;
    // Every platform admin gone (by whatever route): the bootstrap address
    // doesn't get admin back just by signing in.
    sqlx::query("UPDATE users SET is_platform_admin = 0").execute(&t.state.db.w).await.unwrap();
    let mut b = t.login(BOOTSTRAP).await;
    assert_eq!(t.get(&mut b, "/admin").await.status, StatusCode::NOT_FOUND);
    // And nobody new gets in on the strength of the bootstrap setting.
    let before = t.mail_count();
    t.post(&mut Browser::default(), "/login", &[("email", "stranger@x.test")]).await;
    assert_eq!(t.mail_count(), before);

    // The command line puts an admin back.
    publicserve::governance::recover_platform_admin(&t.state.db, &t.state.keys, BOOTSTRAP).await.unwrap();
    let mut b = t.login(BOOTSTRAP).await;
    assert_eq!(t.get(&mut b, "/admin").await.status, StatusCode::OK);
    assert!(
        publicserve::governance::recover_platform_admin(&t.state.db, &t.state.keys, "x@erased.invalid").await.is_err()
    );
}

#[tokio::test]
async fn disabled_admins_dont_count_towards_the_last_admin() {
    let t = TestApp::new().await;
    let (mut root, mut ada, _bob, _erin, _) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", "dan@acme.test"), ("role", "admin")]).await;
    let dan = user_id(&t, "dan@acme.test").await;
    let csrf = t.csrf(&mut root).await;
    t.post(&mut root, &format!("/admin/users/{dan}/status"), &[("_csrf", &csrf), ("status", "disabled")]).await;

    let csrf = t.csrf(&mut ada).await;
    let r = t.post(&mut ada, "/account/delete", &[("_csrf", &csrf), ("confirm", "ada@acme.test")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "dan is disabled, so ada is the last usable admin");
    let ada_id = user_id(&t, "ada@acme.test").await;
    let r = t.post(&mut ada, &format!("/o/acme/members/{ada_id}/role"), &[("_csrf", &csrf), ("role", "member")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn erasure_removes_second_factors_and_cannot_be_undone() {
    let t = TestApp::new().await;
    let (mut root, _ada, mut bob, _erin, _) = setup(&t).await;
    let page = t.get(&mut bob, "/account/mfa").await.text();
    let secret = secret_from(&page);
    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    assert_eq!(r.status, StatusCode::OK);
    let bob_id = user_id(&t, "bob@acme.test").await;
    sqlx::query("INSERT INTO user_identities (issuer, subject, user_id, provider, created_at) VALUES ('https://idp', 's', ?, 'idp', 0)")
        .bind(&bob_id)
        .execute(&t.state.db.w)
        .await
        .unwrap();

    let csrf = t.csrf(&mut root).await;
    let r = t.post(&mut root, &format!("/admin/users/{bob_id}/erase"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::OK);
    for sql in [
        "SELECT COUNT(*) FROM user_totp",
        "SELECT COUNT(*) FROM recovery_codes",
        "SELECT COUNT(*) FROM user_identities",
    ] {
        assert_eq!(count(&t, sql).await, 0, "{sql}");
    }
    let r =
        t.post(&mut root, &format!("/admin/users/{bob_id}/status"), &[("_csrf", &csrf), ("status", "active")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let reason: String = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'member.removed' AND target_id = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(&bob_id)
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert!(reason.contains("erasure"), "the org's own log records it: {reason}");
}

// --- Second-factor setup ---------------------------------------------------------------

fn secret_from(page: &str) -> Vec<u8> {
    let key = extract_after(page, "this key instead: <code>").unwrap();
    let key = key.split('<').next().unwrap().to_string();
    data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap()
}

fn code(secret: &[u8], offset_steps: i64) -> String {
    let now = publicserve::db::now() as i64;
    format!("{:06}", mfa::code_at(secret, (now / 30 + offset_steps) as u64))
}

#[tokio::test]
async fn a_secret_seen_by_another_session_cant_be_enrolled() {
    let t = TestApp::new().await;
    let _ = setup(&t).await;
    // Someone with a stolen sign-in link opens the setup page and keeps the key.
    let mut thief = t.login("bob@acme.test").await;
    let stolen = secret_from(&t.get(&mut thief, "/account/mfa").await.text());

    // Later, bob sets up two-step sign-in himself and gets a different key.
    let mut bob = t.login("bob@acme.test").await;
    let page = t.get(&mut bob, "/account/mfa").await.text();
    let mine = secret_from(&page);
    assert_ne!(stolen, mine);
    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&stolen, 0))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&mine, 0))]).await;
    assert_eq!(r.status, StatusCode::OK);

    // The thief's next stolen link stops at the second step, and the old key fails there.
    let mut again = t.login("bob@acme.test").await;
    let page = t.get(&mut again, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    let r = t.post(&mut again, "/auth/mfa", &[("_csrf", &csrf), ("code", &code(&stolen, 1))]).await;
    assert_ne!(r.location(), Some("/"));
    assert_eq!(t.get(&mut again, "/o/acme").await.location(), Some("/auth/mfa"));
}

#[tokio::test]
async fn an_unconfirmed_authenticator_doesnt_pass_the_second_step() {
    let t = TestApp::new().await;
    let (_root, mut ada, _bob, _erin, _) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, "/o/acme/settings/signin", &[("_csrf", &csrf), ("require_mfa_admins", "1")]).await;
    let page = t.get(&mut ada, "/auth/mfa").await.text();
    let secret = secret_from(&page);
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    // Posting to the challenge instead of confirming setup gets nowhere.
    t.post(&mut ada, "/auth/mfa", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    assert_eq!(t.get(&mut ada, "/o/acme").await.location(), Some("/auth/mfa"));
    assert_eq!(count(&t, "SELECT COUNT(*) FROM recovery_codes").await, 0);
    assert_eq!(count(&t, "SELECT COUNT(*) FROM user_totp WHERE enabled_at IS NOT NULL").await, 0);
}
