mod common;

use axum::http::StatusCode;
use common::*;
use publicserve::audit;

async fn org_id(t: &TestApp, slug: &str) -> String {
    sqlx::query_scalar("SELECT id FROM orgs WHERE slug = ?").bind(slug).fetch_one(&t.state.db.r).await.unwrap()
}

async fn user_id(t: &TestApp, email: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE email = ?").bind(email).fetch_one(&t.state.db.r).await.unwrap()
}

/// Platform admin creates an org with an admin; that admin invites a member.
async fn onboard(t: &TestApp) -> (Browser, Browser, Browser) {
    let mut root = t.login(BOOTSTRAP).await;
    let csrf = t.csrf(&mut root).await;
    let r = t
        .post(
            &mut root,
            "/admin/orgs",
            &[("_csrf", &csrf), ("name", "Acme Health"), ("slug", "acme"), ("admin_email", "ada@acme.test")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(t.last_mail_to("ada@acme.test").unwrap().body.contains("/login"));

    let mut ada = t.login("ada@acme.test").await;
    assert!(t.get(&mut ada, "/").await.text().contains("Acme Health"));
    let csrf = t.csrf(&mut ada).await;
    let r =
        t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", "bob@acme.test"), ("role", "member")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());

    let bob = t.login("bob@acme.test").await;
    (root, ada, bob)
}

#[tokio::test]
async fn bootstrap_then_onboarding_is_audited_and_verifies() {
    let t = TestApp::new().await;
    let (_root, _ada, mut bob) = onboard(&t).await;
    assert!(t.get(&mut bob, "/").await.text().contains("Acme Health"));

    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(reports.iter().all(|r| r.broken_at.is_none()), "{reports:?}");
    let org = org_id(&t, "acme").await;
    let org_actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_events WHERE chain = ? ORDER BY seq")
        .bind(&org)
        .fetch_all(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(org_actions, ["org.created", "member.added", "member.added"]);
    let platform_actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE chain = 'platform' ORDER BY seq")
            .fetch_all(&t.state.db.r)
            .await
            .unwrap();
    assert!(platform_actions.contains(&"platform.bootstrap".to_string()));
    assert!(platform_actions.contains(&"platform.org_created".to_string()));
}

#[tokio::test]
async fn audit_rows_cannot_be_changed_and_tampering_is_detected() {
    let t = TestApp::new().await;
    onboard(&t).await;
    let err = sqlx::query("UPDATE audit_events SET action = 'x' WHERE seq = 1").execute(&t.state.db.w).await;
    assert!(err.is_err(), "update trigger should abort");
    let err = sqlx::query("DELETE FROM audit_events").execute(&t.state.db.w).await;
    assert!(err.is_err(), "delete trigger should abort");

    // Someone with raw database access drops the trigger and edits a row.
    sqlx::query("DROP TRIGGER audit_no_update").execute(&t.state.db.w).await.unwrap();
    sqlx::query("UPDATE audit_events SET actor_label = 'someone-else' WHERE seq = 2")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(reports.iter().any(|r| r.broken_at == Some(2)), "{reports:?}");
}

#[tokio::test]
async fn only_the_bootstrap_address_can_sign_in_first() {
    let t = TestApp::new().await;
    let mut b = Browser::default();
    t.get(&mut b, "/login").await;
    let r = t.post(&mut b, "/login", &[("email", "intruder@evil.test")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("Check your email"));
    assert_eq!(t.mail_count(), 0, "no mail for a non-bootstrap address");
}

#[tokio::test]
async fn unknown_and_known_addresses_get_the_same_response() {
    let t = TestApp::new().await;
    onboard(&t).await;
    let mut b = Browser::default();
    let before = t.mail_count();
    let unknown = t.post(&mut b, "/login", &[("email", "nobody@acme.test")]).await;
    assert_eq!(t.mail_count(), before);
    let known = t.post(&mut b, "/login", &[("email", "bob@acme.test")]).await;
    assert_eq!(t.mail_count(), before + 1);
    assert_eq!(unknown.status, known.status);
    assert_eq!(unknown.text().replace("nobody@acme.test", "X"), known.text().replace("bob@acme.test", "X"));
}

#[tokio::test]
async fn magic_links_work_once_and_new_links_void_old_ones() {
    let t = TestApp::new().await;
    let mut b = Browser::default();
    t.post(&mut b, "/login", &[("email", BOOTSTRAP)]).await;
    let first = link_token(&t.last_mail_to(BOOTSTRAP).unwrap().body).unwrap();
    t.post(&mut b, "/login", &[("email", BOOTSTRAP)]).await;
    let second = link_token(&t.last_mail_to(BOOTSTRAP).unwrap().body).unwrap();

    let r = t.post(&mut Browser::default(), "/auth/verify", &[("t", &first)]).await;
    assert_eq!(r.status, StatusCode::OK, "superseded link must fail");
    assert!(r.text().contains("didn"));

    let r = t.post(&mut Browser::default(), "/auth/verify", &[("t", &second)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = t.post(&mut Browser::default(), "/auth/verify", &[("t", &second)]).await;
    assert_eq!(r.status, StatusCode::OK, "reused link must fail");
}

#[tokio::test]
async fn get_on_a_magic_link_does_not_sign_in() {
    let t = TestApp::new().await;
    let mut b = Browser::default();
    t.post(&mut b, "/login", &[("email", BOOTSTRAP)]).await;
    let token = link_token(&t.last_mail_to(BOOTSTRAP).unwrap().body).unwrap();
    let mut scanner = Browser::default();
    let r = t.get(&mut scanner, &format!("/auth/verify?t={token}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(scanner.cookies.keys().all(|k| !k.contains("session")));
    // The real user can still use it.
    let r = t.post(&mut b, "/auth/verify", &[("t", &token)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn cross_origin_posts_are_refused() {
    let t = TestApp::new().await;
    let mut root = t.login(BOOTSTRAP).await;
    let csrf = t.csrf(&mut root).await;
    let body = serde_urlencoded(&[("_csrf", &csrf), ("name", "X"), ("slug", "xx"), ("admin_email", "x@x.test")]);
    let r = t
        .send(
            &mut root,
            axum::http::Request::post("/admin/orgs")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", "https://evil.test"),
            axum::body::Body::from(body),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn wrong_csrf_token_is_refused() {
    let t = TestApp::new().await;
    let mut root = t.login(BOOTSTRAP).await;
    let r = t
        .post(
            &mut root,
            "/admin/orgs",
            &[("_csrf", "nope"), ("name", "X"), ("slug", "xx"), ("admin_email", "x@x.test")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn platform_admin_cannot_see_inside_an_org() {
    let t = TestApp::new().await;
    let (mut root, _ada, _bob) = onboard(&t).await;
    assert_eq!(t.get(&mut root, "/o/acme").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut root, "/o/acme/members").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut root, "/o/acme/audit").await.status, StatusCode::NOT_FOUND);
    let org = org_id(&t, "acme").await;
    let detail = t.get(&mut root, &format!("/admin/orgs/{org}")).await.text();
    assert!(detail.contains("ada@acme.test"), "admins are listed");
    assert!(!detail.contains("bob@acme.test"), "ordinary members are not");
}

#[tokio::test]
async fn members_cannot_reach_admin_pages() {
    let t = TestApp::new().await;
    let (_root, _ada, mut bob) = onboard(&t).await;
    assert_eq!(t.get(&mut bob, "/admin").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut bob, "/o/acme/members").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut bob, "/o/acme/audit").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut bob, "/o/acme").await.status, StatusCode::OK);
}

#[tokio::test]
async fn last_org_admin_cannot_be_removed_or_demoted() {
    let t = TestApp::new().await;
    let (_root, mut ada, _bob) = onboard(&t).await;
    let ada_id = user_id(&t, "ada@acme.test").await;
    let csrf = t.csrf(&mut ada).await;
    let r = t.post(&mut ada, &format!("/o/acme/members/{ada_id}/role"), &[("_csrf", &csrf), ("role", "member")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t.post(&mut ada, &format!("/o/acme/members/{ada_id}/remove"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn suspended_org_is_closed_to_members() {
    let t = TestApp::new().await;
    let (mut root, _ada, mut bob) = onboard(&t).await;
    let org = org_id(&t, "acme").await;
    let csrf = t.csrf(&mut root).await;
    let r = t.post(&mut root, &format!("/admin/orgs/{org}/status"), &[("_csrf", &csrf), ("status", "suspended")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut bob, "/o/acme").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn removing_a_member_ends_their_access_immediately() {
    let t = TestApp::new().await;
    let (_root, mut ada, mut bob) = onboard(&t).await;
    let bob_id = user_id(&t, "bob@acme.test").await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, &format!("/o/acme/members/{bob_id}/remove"), &[("_csrf", &csrf)]).await;
    assert_eq!(t.get(&mut bob, "/o/acme").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sign_out_revokes_the_session() {
    let t = TestApp::new().await;
    let mut root = t.login(BOOTSTRAP).await;
    let stolen = root.clone();
    let csrf = t.csrf(&mut root).await;
    t.post(&mut root, "/logout", &[("_csrf", &csrf)]).await;
    let mut attacker = stolen;
    let r = t.get(&mut attacker, "/").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), Some("/login"));
}

#[tokio::test]
async fn audit_export_verifies_offline() {
    let t = TestApp::new().await;
    let (_root, mut ada, _bob) = onboard(&t).await;
    let r = t.get(&mut ada, "/o/acme/audit.jsonl").await;
    assert_eq!(r.status, StatusCode::OK);
    let rows: Vec<audit::Row> = r.text().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(rows.len() >= 4);
    let report = audit::verify_rows(&t.state.keys, &rows[0].chain, rows.iter());
    assert_eq!(report.broken_at, None);
}

#[tokio::test]
async fn app_pages_carry_a_strict_csp() {
    let t = TestApp::new().await;
    let r = t.get(&mut Browser::default(), "/login").await;
    let csp = r.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(!csp.contains("script-src"), "the app UI runs no script");
    assert_eq!(r.header("x-frame-options"), Some("DENY"));
}

// --- Phase 3 ----------------------------------------------------------------

#[tokio::test]
async fn housekeeping_removes_stale_tokens_and_sessions() {
    let t = TestApp::new().await;
    let _root = t.login(BOOTSTRAP).await;
    let old = publicserve::db::now() - 30 * 86400;
    sqlx::query("UPDATE login_tokens SET expires_at = ?, used_at = ?")
        .bind(old)
        .bind(old)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at) \
                 SELECT 'old', x'00', id, 'c', ?1, ?1, ?1 FROM users LIMIT 1",
    )
    .bind(old)
    .execute(&t.state.db.w)
    .await
    .unwrap();
    publicserve::jobs::run(&t.state, "housekeeping").await.unwrap();
    let tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_tokens").fetch_one(&t.state.db.r).await.unwrap();
    let sessions: Vec<String> = sqlx::query_scalar("SELECT id FROM sessions").fetch_all(&t.state.db.r).await.unwrap();
    assert_eq!(tokens, 0);
    assert_eq!(sessions.len(), 1, "the live session stays");
    assert_ne!(sessions[0], "old");
}

#[tokio::test]
async fn audit_verification_job_flags_tampering_to_platform_admins() {
    let t = TestApp::new().await;
    let (mut root, _ada, _bob) = onboard(&t).await;
    publicserve::jobs::run(&t.state, "audit-verify").await.unwrap();
    assert!(!t.get(&mut root, "/admin").await.text().contains("Audit verification failed"));
    sqlx::query("DROP TRIGGER audit_no_update").execute(&t.state.db.w).await.unwrap();
    sqlx::query("UPDATE audit_events SET action = 'x' WHERE seq = 2").execute(&t.state.db.w).await.unwrap();
    publicserve::jobs::run(&t.state, "audit-verify").await.unwrap();
    assert!(t.get(&mut root, "/admin").await.text().contains("Audit verification failed"));
}

#[tokio::test]
async fn disabling_a_user_ends_sessions_and_blocks_sign_in() {
    let t = TestApp::new().await;
    let (mut root, _ada, mut bob) = onboard(&t).await;
    let page = t.get(&mut root, "/admin/users?email=bob%40acme.test").await.text();
    assert!(page.contains("bob@acme.test"));
    let bob_id = user_id(&t, "bob@acme.test").await;
    let csrf = t.csrf(&mut root).await;
    let r =
        t.post(&mut root, &format!("/admin/users/{bob_id}/status"), &[("_csrf", &csrf), ("status", "disabled")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut bob, "/").await.status, StatusCode::SEE_OTHER, "session gone");
    let before = t.mail_count();
    t.post(&mut Browser::default(), "/login", &[("email", "bob@acme.test")]).await;
    assert_eq!(t.mail_count(), before, "no sign-in link for a disabled user");
    // Re-enable restores sign-in.
    t.post(&mut root, &format!("/admin/users/{bob_id}/status"), &[("_csrf", &csrf), ("status", "active")]).await;
    t.login("bob@acme.test").await;
}

#[tokio::test]
async fn org_admins_cannot_use_platform_user_lookup() {
    let t = TestApp::new().await;
    let (_root, mut ada, _bob) = onboard(&t).await;
    assert_eq!(t.get(&mut ada, "/admin/users?email=bob%40acme.test").await.status, StatusCode::NOT_FOUND);
}
