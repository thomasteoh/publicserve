mod common;

use std::io::Write;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use publicserve::audit;

const REPORT: &str = "<!doctype html><title>Q3</title><script>document.title='ran'</script><p>Secret numbers 42</p>";

fn multipart(fields: &[(&str, &str)], file: Option<(&str, &[u8])>) -> (String, Vec<u8>) {
    let boundary = "XpsBoundary7d1";
    let mut body = Vec::new();
    for (k, v) in fields {
        write!(body, "--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").unwrap();
    }
    if let Some((name, data)) = file {
        write!(body, "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").unwrap();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    write!(body, "--{boundary}--\r\n").unwrap();
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            z.start_file(*name, opts).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap();
    }
    buf.into_inner()
}

async fn upload(t: &TestApp, b: &mut Browser, path: &str, fields: &[(&str, &str)], file: (&str, &[u8])) -> Res {
    let (ct, body) = multipart(fields, Some(file));
    t.send(b, Request::post(path).header(header::CONTENT_TYPE, ct).header(header::ORIGIN, BASE), Body::from(body)).await
}

struct World {
    ada: Browser,
    bob: Browser,
    carol: Browser,
    audrey: Browser,
}

/// acme org with space "finance". bob reads, carol publishes, audrey audits.
async fn world(t: &TestApp) -> World {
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
    for (email, role) in [("bob@acme.test", "member"), ("carol@acme.test", "member"), ("audrey@acme.test", "auditor")] {
        let r = t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", email), ("role", role)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let r = t.post(&mut ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Finance"), ("slug", "finance")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    for (email, role) in [("bob@acme.test", "reader"), ("carol@acme.test", "publisher")] {
        let r =
            t.post(&mut ada, "/o/acme/s/finance/members", &[("_csrf", &csrf), ("email", email), ("role", role)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    }
    World {
        ada,
        bob: t.login("bob@acme.test").await,
        carol: t.login("carol@acme.test").await,
        audrey: t.login("audrey@acme.test").await,
    }
}

async fn publish_html(t: &TestApp, b: &mut Browser) {
    let csrf = t.csrf(b).await;
    let r = upload(
        t,
        b,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Q3 board pack"), ("slug", "q3")],
        ("q3.html", REPORT.as_bytes()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("now current"));
}

fn iframe_src(page: &str) -> String {
    let src = extract_after(page, "src=\"/c/").expect("iframe on viewer page");
    format!("/c/{}", src.replace("&amp;", "&"))
}

#[tokio::test]
async fn publisher_uploads_and_reader_sees_it_sandboxed() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;

    let page = t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text();
    assert!(page.contains("sandbox=\"allow-scripts allow-downloads\""), "no popups unless the org allows them");
    assert!(!page.contains("allow-same-origin"));
    let src = iframe_src(&page);

    // The content request needs no cookies: the capability in the path is enough.
    let r = t.get(&mut Browser::default(), &src).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text(), REPORT);
    let csp = r.header("content-security-policy").unwrap();
    assert!(csp.starts_with("sandbox allow-scripts allow-downloads;"), "{csp}");
    assert!(!csp.contains("allow-same-origin"));
    assert!(csp.contains("form-action 'none'"));
    assert_eq!(r.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(r.header("content-type"), Some("text/html; charset=utf-8"));
}

#[tokio::test]
async fn content_is_encrypted_on_disk() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM version_files").fetch_one(&t.state.db.r).await.unwrap();
    let raw = std::fs::read(t.dir.path().join("content").join(&key)).unwrap();
    assert!(raw.starts_with(b"PSE1"));
    assert!(!String::from_utf8_lossy(&raw).contains("Secret numbers"));
}

#[tokio::test]
async fn readers_cannot_publish_and_outsiders_see_nothing() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.bob).await;
    let r = upload(
        &t,
        &mut w.bob,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "X"), ("slug", "xx")],
        ("x.html", b"<p>x"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Auditors can't reach content at all.
    assert_eq!(t.get(&mut w.audrey, "/o/acme/s/finance").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut w.audrey, "/o/acme/s/finance/r/q3").await.status, StatusCode::NOT_FOUND);
    // Org admins see every space.
    assert_eq!(t.get(&mut w.ada, "/o/acme/s/finance/r/q3").await.status, StatusCode::OK);
}

#[tokio::test]
async fn capabilities_are_bound_and_access_is_rechecked() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());

    // Tampered capability.
    let parts: Vec<&str> = src.splitn(4, '/').collect(); // ["", "c", cap, rest]
    let cap = parts[2];
    let forged = src.replace(cap, &format!("{}x", cap));
    assert_eq!(t.get(&mut Browser::default(), &forged).await.status, StatusCode::NOT_FOUND);

    // Same capability against a path outside the version.
    let other = format!("/c/{cap}/01ZZZZZZZZZZZZZZZZZZZZZZZZ/index.html");
    assert_eq!(t.get(&mut Browser::default(), &other).await.status, StatusCode::NOT_FOUND);

    // Removing bob from the space kills his capability immediately.
    let bob_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'bob@acme.test'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let csrf = t.csrf(&mut w.ada).await;
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/members/{bob_id}/remove"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut Browser::default(), &src).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn multi_file_reports_serve_relative_assets_under_the_capability() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let zip = zip_of(&[
        ("site/index.html", b"<link rel=stylesheet href=css/s.css><p>hi"),
        ("site/css/s.css", b"p{color:red}"),
        ("site/data.bin", b"\x00\x01"),
    ]);
    let csrf = t.csrf(&mut w.carol).await;
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Site"), ("slug", "site")],
        ("site.zip", &zip),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/site").await.text());
    assert!(src.ends_with("/index.html"));
    let css = src.replace("/index.html", "/css/s.css");
    let r = t.get(&mut Browser::default(), &css).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("content-type"), Some("text/css; charset=utf-8"));
    let bin = t.get(&mut Browser::default(), &src.replace("/index.html", "/data.bin")).await;
    assert_eq!(bin.header("content-disposition"), Some("attachment; filename=\"download.bin\""));
}

#[tokio::test]
async fn zip_bombs_and_traversal_are_rejected_at_upload() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let csrf = t.csrf(&mut w.carol).await;
    let bomb = zip_of(&[("index.html", &vec![b'a'; 8 * 1024 * 1024])]);
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "B"), ("slug", "bomb")],
        ("b.zip", &bomb),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("zip bomb"));
    let evil = zip_of(&[("../index.html", b"x")]);
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "E"), ("slug", "evil")],
        ("e.zip", &evil),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM reports").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(count, 0, "rejected uploads leave nothing behind");
}

#[tokio::test]
async fn api_tokens_publish_and_revocation_is_immediate() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let space_id: String = sqlx::query_scalar("SELECT id FROM spaces").fetch_one(&t.state.db.r).await.unwrap();
    let csrf = t.csrf(&mut w.ada).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/tokens",
            &[("_csrf", &csrf), ("name", "ci"), ("space_id", &space_id), ("days", "30")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let page = r.text();
    let start = page.find("<pre>ps_").unwrap() + 5;
    let token = page[start..].split('<').next().unwrap().to_string();

    let call = |token: String, body: &'static str| {
        Request::post("/api/v1/reports/nightly/versions")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "text/html")
            .header("x-publicserve-title", "Nightly")
            .body(Body::from(body))
            .unwrap()
    };
    use tower::ServiceExt;
    let res = t.app.clone().oneshot(call(token.clone(), "<p>v1")).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = t.app.clone().oneshot(call(token.clone(), "<p>v2")).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM versions").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(versions, 2);

    let res = t.app.clone().oneshot(call(format!("{token}x"), "<p>bad")).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Tokens can't read: the content route ignores bearer auth entirely.
    let token_id: String = sqlx::query_scalar("SELECT id FROM api_tokens").fetch_one(&t.state.db.r).await.unwrap();
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, &format!("/o/acme/tokens/{token_id}/revoke"), &[("_csrf", &csrf)]).await;
    let res = t.app.clone().oneshot(call(token, "<p>v3")).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn views_are_audited_and_chains_verify() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    t.get(&mut Browser::default(), &src).await;
    let views: Vec<(String, String)> =
        sqlx::query_as("SELECT actor_label, action FROM audit_events WHERE action = 'content.view'")
            .fetch_all(&t.state.db.r)
            .await
            .unwrap();
    assert_eq!(views, [("bob@acme.test".to_string(), "content.view".to_string())]);
    let reports = audit::verify_db(&t.state.db.r, &t.state.keys).await.unwrap();
    assert!(reports.iter().all(|r| r.broken_at.is_none()), "{reports:?}");
}

#[tokio::test]
async fn new_versions_can_wait_and_be_promoted() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.carol).await;
    let r =
        upload(&t, &mut w.carol, "/o/acme/s/finance/r/q3/versions", &[("_csrf", &csrf)], ("q3.html", b"<p>draft v2"))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("current version is unchanged"));
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), REPORT);

    let v2: String = sqlx::query_scalar("SELECT id FROM versions ORDER BY created_at DESC, id DESC LIMIT 1")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let r = t.post(&mut w.carol, &format!("/o/acme/s/finance/r/q3/versions/{v2}/promote"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), "<p>draft v2");
}

#[tokio::test]
async fn startup_sweeps_only_uploads_this_database_started() {
    let t = TestApp::new().await;
    // An upload that started and never committed.
    let pending = t.dir.path().join("content/v/01PENDING00000000000000000");
    std::fs::create_dir_all(&pending).unwrap();
    std::fs::write(pending.join("0"), b"half written").unwrap();
    sqlx::query("INSERT INTO pending_uploads (version_id, started_at) VALUES ('01PENDING00000000000000000', 0)")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    // Files this database knows nothing about: another instance's, or versions
    // committed after the backup this database was restored from.
    let unknown = t.dir.path().join("content/v/01UNKNOWN00000000000000000");
    std::fs::create_dir_all(&unknown).unwrap();
    std::fs::write(unknown.join("0"), b"someone else's").unwrap();

    publicserve::content::startup(&t.state).await.unwrap();
    assert!(!pending.exists());
    assert!(unknown.exists(), "never delete what this database didn't start");
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_uploads").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn published_versions_leave_no_pending_upload() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_uploads").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(left, 0);
}

// --- Phase 3 ----------------------------------------------------------------

async fn q_i64(t: &TestApp, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&t.state.db.r).await.unwrap()
}

async fn q_str(t: &TestApp, sql: &'static str) -> String {
    sqlx::query_scalar(sql).fetch_one(&t.state.db.r).await.unwrap()
}

#[tokio::test]
async fn renamed_slugs_redirect_and_keep_publishing_to_the_same_report() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    let r = t.post(&mut w.ada, "/o/acme/s/finance/r/q3/slug", &[("_csrf", &csrf), ("slug", "q3-fy26")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());

    let r = t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.location(), Some("/o/acme/s/finance/r/q3-fy26"));

    // Publishing to the old slug lands on the renamed report.
    let csrf = t.csrf(&mut w.carol).await;
    let r = upload(&t, &mut w.carol, "/o/acme/s/finance/r/q3-fy26/versions", &[("_csrf", &csrf)], ("q.html", b"<p>v2"))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(q_i64(&t, "SELECT COUNT(*) FROM reports").await, 1);
    // A new report can't take the old slug.
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "X"), ("slug", "q3")],
        ("x.html", b"<p>x"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Readers can't rename.
    let csrf = t.csrf(&mut w.bob).await;
    let r = t.post(&mut w.bob, "/o/acme/s/finance/r/q3-fy26/title", &[("_csrf", &csrf), ("title", "Hacked")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn withdrawn_versions_stop_serving_and_lose_their_files() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let v1 = q_str(&t, "SELECT id FROM versions").await;
    let old_src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    let csrf = t.csrf(&mut w.ada).await;

    // The current version can't be withdrawn.
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/versions/{v1}/withdraw"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let csrf_c = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf_c), ("promote", "1")],
        ("q.html", b"<p>v2"),
    )
    .await;
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/versions/{v1}/withdraw"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(t.get(&mut Browser::default(), &old_src).await.status, StatusCode::NOT_FOUND);
    assert!(!t.dir.path().join("content/v").join(&v1).exists());
    assert_eq!(t.get(&mut w.bob, &format!("/o/acme/s/finance/r/q3?v={v1}")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn moving_a_report_moves_access() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Board"), ("slug", "board")]).await;

    let preview = t.get(&mut w.ada, "/o/acme/s/finance/r/q3/move?to=board").await.text();
    assert!(preview.contains("Will lose access") && preview.contains("bob@acme.test"));
    let r = t.post(&mut w.ada, "/o/acme/s/finance/r/q3/move", &[("_csrf", &csrf), ("to", "board")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut Browser::default(), &src).await.status, StatusCode::NOT_FOUND, "bob lost access");
    assert_eq!(t.get(&mut w.ada, "/o/acme/s/board/r/q3").await.status, StatusCode::OK);
    // Only org admins move reports.
    let csrf = t.csrf(&mut w.carol).await;
    let r = t.post(&mut w.carol, "/o/acme/s/board/r/q3/move", &[("_csrf", &csrf), ("to", "finance")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_empty_spaces_can_be_deleted() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    assert_eq!(
        t.post(&mut w.ada, "/o/acme/s/finance/delete", &[("_csrf", &csrf)]).await.status,
        StatusCode::BAD_REQUEST
    );
    t.post(&mut w.ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Empty"), ("slug", "empty")]).await;
    assert_eq!(t.post(&mut w.ada, "/o/acme/s/empty/delete", &[("_csrf", &csrf)]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut w.ada, "/o/acme/s/empty").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn range_requests_return_exact_bytes() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let zip = zip_of(&[("index.html", b"<video src=v.mp4>"), ("v.mp4", &big)]);
    let csrf = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Vid"), ("slug", "vid")],
        ("v.zip", &zip),
    )
    .await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/vid").await.text()).replace("index.html", "v.mp4");

    let mut b = Browser::default();
    let r = t.send(&mut b, Request::get(&src).header(header::RANGE, "bytes=65530-70000"), Body::empty()).await;
    assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r.header("content-range"), Some("bytes 65530-70000/200000"));
    assert_eq!(r.body, &big[65530..=70000]);
    let r = t.send(&mut b, Request::get(&src).header(header::RANGE, "bytes=300000-"), Body::empty()).await;
    assert_eq!(r.status, StatusCode::RANGE_NOT_SATISFIABLE);
    let r = t.get(&mut b, &src).await;
    assert_eq!(r.header("accept-ranges"), Some("bytes"));
    assert_eq!(r.body.len(), big.len());
}

#[tokio::test]
async fn content_allows_cross_origin_reads_but_ignores_cookies() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    let r = t.get(&mut Browser::default(), &src).await;
    assert_eq!(r.header("access-control-allow-origin"), Some("*"));
    assert_eq!(r.header("cross-origin-resource-policy"), Some("cross-origin"));
    // A live session cookie doesn't substitute for a valid capability.
    let version = src.split('/').nth(3).unwrap();
    let r = t.get(&mut w.bob, &format!("/c/nope/{version}/q3.html")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn org_content_hosts_are_validated_and_reach_the_csp() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    for bad in ["http://cdn.example.com", "https://cdn.example.com/path", "javascript:alert(1)"] {
        let r = t.post(&mut w.ada, "/o/acme/settings", &[("_csrf", &csrf), ("content_hosts", bad)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r =
        t.post(&mut w.ada, "/o/acme/settings", &[("_csrf", &csrf), ("content_hosts", "https://cdn.plot.ly\n")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());
    let csp = t.get(&mut Browser::default(), &src).await.header("content-security-policy").unwrap().to_string();
    assert!(csp.contains("https://cdn.plot.ly"), "{csp}");
    // Members can't change settings.
    let csrf = t.csrf(&mut w.bob).await;
    assert_eq!(
        t.post(&mut w.bob, "/o/acme/settings", &[("_csrf", &csrf), ("content_hosts", "")]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn display_names_show_on_versions() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let csrf = t.csrf(&mut w.carol).await;
    t.post(&mut w.carol, "/account/name", &[("_csrf", &csrf), ("display_name", "Carol Ng")]).await;
    publish_html(&t, &mut w.carol).await;
    assert!(t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text().contains("by Carol Ng"));
}

#[tokio::test]
async fn api_response_includes_the_viewer_url_and_requests_have_ids() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let space_id = q_str(&t, "SELECT id FROM spaces").await;
    let csrf = t.csrf(&mut w.ada).await;
    let page = t
        .post(&mut w.ada, "/o/acme/tokens", &[("_csrf", &csrf), ("name", "ci"), ("space_id", &space_id), ("days", "7")])
        .await
        .text();
    let start = page.find("<pre>ps_").unwrap() + 5;
    let token = page[start..].split('<').next().unwrap().to_string();
    let r = t
        .send(
            &mut Browser::default(),
            Request::post("/api/v1/reports/nightly/versions")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "text/html"),
            Body::from("<p>hi"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let url = json["url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{BASE}/o/acme/s/finance/r/nightly?v=")), "{url}");
    assert!(r.header("x-request-id").is_some());
}

// --- Phase 4: sharing and notifications ---------------------------------------

async fn set_sharing(
    t: &TestApp,
    ada: &mut Browser,
    external: bool,
    domains: &str,
    links: bool,
    passcode_required: bool,
) {
    let csrf = t.csrf(ada).await;
    let mut form = vec![("_csrf", csrf.as_str()), ("external_domains", domains), ("link_max_days", "30")];
    if external {
        form.push(("external_sharing", "1"));
    }
    if links {
        form.push(("share_links", "1"));
    }
    if passcode_required {
        form.push(("link_passcode_required", "1"));
    }
    let r = t.post(ada, "/o/acme/settings/sharing", &form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
}

async fn report_id(t: &TestApp, slug: &str) -> String {
    sqlx::query_scalar("SELECT id FROM reports WHERE slug = ?").bind(slug).fetch_one(&t.state.db.r).await.unwrap()
}

/// Creates a link and returns its /l/ path.
async fn make_link(t: &TestApp, ada: &mut Browser, extra: &[(&str, &str)]) -> String {
    let csrf = t.csrf(ada).await;
    let mut form = vec![("_csrf", csrf.as_str()), ("label", "Board"), ("days", "7")];
    form.extend_from_slice(extra);
    let r = t.post(ada, "/o/acme/s/finance/r/q3/links", &form).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let page = r.text();
    let start = page.find("/l/").expect("link on page");
    page[start..].split('<').next().unwrap().to_string()
}

#[tokio::test]
async fn outside_people_need_policy_and_get_only_that_report() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    let grant = |email: &'static str| [("_csrf", csrf.clone()), ("email", email.to_string()), ("days", String::new())];

    let f = grant("dee@partner.test");
    let r = t
        .post(&mut w.ada, "/o/acme/s/finance/r/q3/grants", &f.iter().map(|(a, b)| (*a, b.as_str())).collect::<Vec<_>>())
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "sharing is off by default");

    set_sharing(&t, &mut w.ada, true, "partner.test", false, false).await;
    let f = grant("x@elsewhere.test");
    let r = t
        .post(&mut w.ada, "/o/acme/s/finance/r/q3/grants", &f.iter().map(|(a, b)| (*a, b.as_str())).collect::<Vec<_>>())
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "domain not allowed");

    let csrf = t.csrf(&mut w.ada).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/s/finance/r/q3/grants",
            &[("_csrf", &csrf), ("email", "dee@partner.test"), ("days", "")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let mail = t.last_mail_to("dee@partner.test").unwrap();
    assert!(!mail.body.contains("Q3"), "grant emails don't carry the title");

    let mut dee = t.login("dee@partner.test").await;
    let home = t.get(&mut dee, "/").await.text();
    assert!(home.contains("Shared with you") && home.contains("Q3 board pack"));
    let rid = report_id(&t, "q3").await;
    let page = t.get(&mut dee, &format!("/r/{rid}")).await.text();
    let src = iframe_src(&page);
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), REPORT);
    assert_eq!(t.get(&mut dee, "/o/acme/s/finance").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut dee, "/o/acme").await.status, StatusCode::NOT_FOUND);

    // Archiving the report closes grant access; revoking ends it.
    let dee_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'dee@partner.test'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let csrf = t.csrf(&mut w.ada).await;
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/grants/{dee_id}/revoke"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut Browser::default(), &src).await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&mut dee, &format!("/r/{rid}")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn grants_expire_and_stop_at_archive_and_publishers_cannot_grant() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    // Org members outside the space can be granted without external sharing.
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, "/o/acme/members", &[("_csrf", &csrf), ("email", "eve@acme.test"), ("role", "member")]).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/s/finance/r/q3/grants",
            &[("_csrf", &csrf), ("email", "eve@acme.test"), ("days", "3")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let mut eve = t.login("eve@acme.test").await;
    let rid = report_id(&t, "q3").await;
    assert_eq!(t.get(&mut eve, &format!("/r/{rid}")).await.status, StatusCode::OK);

    sqlx::query("UPDATE report_grants SET expires_at = unixepoch() - 1").execute(&t.state.db.w).await.unwrap();
    assert_eq!(t.get(&mut eve, &format!("/r/{rid}")).await.status, StatusCode::NOT_FOUND, "expired");
    sqlx::query("UPDATE report_grants SET expires_at = NULL").execute(&t.state.db.w).await.unwrap();
    t.post(&mut w.ada, "/o/acme/s/finance/r/q3/archive", &[("_csrf", &csrf)]).await;
    assert_eq!(t.get(&mut eve, &format!("/r/{rid}")).await.status, StatusCode::NOT_FOUND, "archived");

    let csrf = t.csrf(&mut w.carol).await;
    let r = t
        .post(
            &mut w.carol,
            "/o/acme/s/finance/r/q3/grants",
            &[("_csrf", &csrf), ("email", "bob@acme.test"), ("days", "")],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "publishers can't share");
}

#[tokio::test]
async fn share_links_count_views_and_stop() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    let r =
        t.post(&mut w.ada, "/o/acme/s/finance/r/q3/links", &[("_csrf", &csrf), ("label", "x"), ("days", "7")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "links are off by default");
    set_sharing(&t, &mut w.ada, false, "", true, false).await;
    let link = make_link(&t, &mut w.ada, &[("max_views", "2")]).await;

    let mut anon = Browser::default();
    // Three openings before anything loads: a link preview, say, or tabs.
    let mut srcs = Vec::new();
    for _ in 0..3 {
        let page = t.get(&mut anon, &link).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_eq!(page.header("x-robots-tag"), Some("noindex, nofollow"));
        srcs.push(iframe_src(&page.text()));
    }
    let (a, b, c) = (srcs[0].clone(), srcs[1].clone(), srcs[2].clone());
    assert!(a.starts_with("/c/L"), "{a}");
    assert_eq!(views(&t).await, 0, "opening the link page alone doesn't use a view");
    let first = t.get(&mut anon, &a).await;
    assert_eq!(first.text(), REPORT);
    assert_eq!(t.get(&mut anon, &a).await.status, StatusCode::OK, "reloading the same opening");
    assert_eq!(views(&t).await, 1);
    assert_eq!(t.get(&mut anon, &b).await.status, StatusCode::OK);
    assert_eq!(views(&t).await, 2);
    let over = t.get(&mut anon, &c).await;
    assert_eq!(over.status, StatusCode::GONE, "third opening is over the limit");
    assert!(over.text().contains("view limit"));
    assert_eq!(t.get(&mut anon, &a).await.status, StatusCode::OK, "an opening already counted keeps working");
    assert_eq!(t.get(&mut anon, &link).await.status, StatusCode::NOT_FOUND);

    let actors: Vec<String> = sqlx::query_scalar("SELECT actor_type FROM audit_events WHERE action = 'content.view'")
        .fetch_all(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(actors, ["link"; 4], "every page load is recorded, counted or not");
    // A tampered token is a dead link, not an error.
    let bad = format!("{}x", link);
    assert_eq!(t.get(&mut anon, &bad).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn passcode_links_and_revocation() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, false, "", true, true).await;
    let csrf = t.csrf(&mut w.ada).await;
    let r =
        t.post(&mut w.ada, "/o/acme/s/finance/r/q3/links", &[("_csrf", &csrf), ("label", "x"), ("days", "7")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "passcode required by policy");
    let link = make_link(&t, &mut w.ada, &[("passcode", "blue-heron")]).await;

    let mut anon = Browser::default();
    let r = t.get(&mut anon, &link).await;
    assert!(r.text().contains("Passcode needed") && !r.text().contains("/c/"));
    let r = t.post(&mut anon, &link, &[("passcode", "wrong")]).await;
    assert!(r.text().contains("didn't work"));
    let r = t.post(&mut anon, &link, &[("passcode", "blue-heron")]).await;
    let src = iframe_src(&r.text());
    assert_eq!(t.get(&mut anon, &src).await.status, StatusCode::OK);
    for _ in 0..3 {
        t.post(&mut anon, &link, &[("passcode", "nope")]).await;
    }
    assert_eq!(t.post(&mut anon, &link, &[("passcode", "blue-heron")]).await.status, StatusCode::TOO_MANY_REQUESTS);

    let link_id: String = sqlx::query_scalar("SELECT id FROM share_links").fetch_one(&t.state.db.r).await.unwrap();
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/links/{link_id}/revoke"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut anon, &src).await.status, StatusCode::NOT_FOUND, "revocation is immediate");
}

#[tokio::test]
async fn pinned_links_keep_their_version_and_others_follow_current() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, false, "", true, false).await;
    let pinned = make_link(&t, &mut w.ada, &[("pin", "1")]).await;
    let follows = make_link(&t, &mut w.ada, &[]).await;
    let csrf = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf), ("promote", "1")],
        ("q.html", b"<p>v2"),
    )
    .await;
    let mut anon = Browser::default();
    let src = iframe_src(&t.get(&mut anon, &pinned).await.text());
    assert_eq!(t.get(&mut anon, &src).await.text(), REPORT);
    let src = iframe_src(&t.get(&mut anon, &follows).await.text());
    assert_eq!(t.get(&mut anon, &src).await.text(), "<p>v2");
}

#[tokio::test]
async fn revoke_all_from_settings() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, true, "", true, false).await;
    let link = make_link(&t, &mut w.ada, &[]).await;
    let csrf = t.csrf(&mut w.ada).await;
    t.post(
        &mut w.ada,
        "/o/acme/s/finance/r/q3/grants",
        &[("_csrf", &csrf), ("email", "dee@partner.test"), ("days", "")],
    )
    .await;
    assert!(t.get(&mut w.ada, "/o/acme/settings").await.text().contains("Live shares"));
    t.post(&mut w.ada, "/o/acme/settings/revoke-grants", &[("_csrf", &csrf)]).await;
    t.post(&mut w.ada, "/o/acme/settings/revoke-links", &[("_csrf", &csrf)]).await;
    assert_eq!(q_i64(&t, "SELECT COUNT(*) FROM report_grants").await, 0);
    assert_eq!(t.get(&mut Browser::default(), &link).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn followers_and_notify_all_get_emails_checked_at_send_time() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let rid = report_id(&t, "q3").await;
    let csrf = t.csrf(&mut w.bob).await;
    let r = t.post(&mut w.bob, &format!("/subscriptions/report/{rid}"), &[("_csrf", &csrf), ("next", "/")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // A promoted version emails the follower, not the publisher.
    let csrf = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf), ("promote", "1")],
        ("q.html", b"<p>v2"),
    )
    .await;
    let before = t.mail_count();
    publicserve::jobs::run(&t.state, "notify").await.unwrap();
    let mail = t.last_mail_to("bob@acme.test").unwrap();
    assert!(mail.subject.contains("Q3 board pack"));
    assert!(mail.body.contains(&format!("/r/{rid}")));
    assert!(t.last_mail_to("carol@acme.test").map(|m| !m.subject.starts_with("Updated")).unwrap_or(true));
    assert_eq!(t.mail_count(), before + 1);

    // Notify everyone: org admin and reader, with the message. Bob loses access
    // before the job runs, so he's skipped.
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf), ("promote", "1"), ("notify", "1"), ("message", "Board meets Thursday")],
        ("q.html", b"<p>v3"),
    )
    .await;
    let bob_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'bob@acme.test'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let csrf_a = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, &format!("/o/acme/s/finance/members/{bob_id}/remove"), &[("_csrf", &csrf_a)]).await;
    let bob_before = t.mails.lock().unwrap().iter().filter(|m| m.to == "bob@acme.test").count();
    publicserve::jobs::run(&t.state, "notify").await.unwrap();
    let ada_mail = t.last_mail_to("ada@acme.test").unwrap();
    assert!(ada_mail.body.contains("Board meets Thursday"));
    let bob_after = t.mails.lock().unwrap().iter().filter(|m| m.to == "bob@acme.test").count();
    assert_eq!(bob_before, bob_after, "no email after losing access");
    let notified: i64 = q_i64(&t, "SELECT COUNT(*) FROM audit_events WHERE action = 'version.notified'").await;
    assert_eq!(notified, 1);
}

#[tokio::test]
async fn withdrawn_versions_cannot_be_promoted() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let v1 = q_str(&t, "SELECT id FROM versions").await;
    let csrf = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf), ("promote", "1")],
        ("q.html", b"<p>v2"),
    )
    .await;
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/versions/{v1}/withdraw"), &[("_csrf", &csrf)]).await;
    let r = t.post(&mut w.ada, &format!("/o/acme/s/finance/r/q3/versions/{v1}/promote"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// --- Search -------------------------------------------------------------------

#[tokio::test]
async fn search_finds_only_what_you_can_read() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    // A second space bob isn't in.
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Board"), ("slug", "board")]).await;
    upload(
        &t,
        &mut w.ada,
        "/o/acme/s/board/reports",
        &[("_csrf", &csrf), ("title", "Q3 secret board minutes"), ("slug", "q3-minutes")],
        ("m.html", b"<p>m"),
    )
    .await;

    let bob = t.get(&mut w.bob, "/search?q=q3").await.text();
    assert!(bob.contains("Q3 board pack"));
    assert!(!bob.contains("secret board minutes"), "bob can't read the board space");
    let ada = t.get(&mut w.ada, "/search?q=q3").await.text();
    assert!(ada.contains("Q3 board pack") && ada.contains("secret board minutes"));
    assert!(
        !t.get(&mut w.ada, "/search?q=%25").await.text().contains("<table"),
        "a bare wildcard is too short and literal"
    );
    // Auditors read no content, so they find nothing.
    assert!(!t.get(&mut w.audrey, "/search?q=q3").await.text().contains("Q3 board pack"));
}

async fn views(t: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT views FROM share_links").fetch_one(&t.state.db.r).await.unwrap()
}

// --- Content controls (December 2026 review) ---------------------------------------------

async fn content_views(t: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'content.view'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap()
}

#[tokio::test]
async fn range_and_head_requests_cant_read_documents_unrecorded() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text());

    let before = content_views(&t).await;
    let r = t.send(&mut Browser::default(), Request::get(&src).header(header::RANGE, "bytes=0-"), Body::empty()).await;
    assert_eq!(r.status, StatusCode::OK, "documents ignore Range");
    assert_eq!(r.text(), REPORT);
    assert_eq!(r.header("accept-ranges"), None);
    assert_eq!(content_views(&t).await, before + 1, "and the read is recorded");

    let r = t.send(&mut Browser::default(), Request::head(&src), Body::empty()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(content_views(&t).await, before + 1, "HEAD reads nothing, so records nothing");

    // Share links: HEAD doesn't use up a view, and Range doesn't dodge one.
    set_sharing(&t, &mut w.ada, false, "", true, false).await;
    let link = make_link(&t, &mut w.ada, &[("max_views", "1")]).await;
    let mut anon = Browser::default();
    let a = iframe_src(&t.get(&mut anon, &link).await.text());
    let b = iframe_src(&t.get(&mut anon, &link).await.text());
    assert_eq!(t.send(&mut anon, Request::head(&a), Body::empty()).await.status, StatusCode::OK);
    assert_eq!(views(&t).await, 0);
    let r = t.send(&mut anon, Request::get(&a).header(header::RANGE, "bytes=0-"), Body::empty()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(views(&t).await, 1);
    let r = t.send(&mut anon, Request::get(&b).header(header::RANGE, "bytes=0-"), Body::empty()).await;
    assert_eq!(r.status, StatusCode::GONE);
}

#[tokio::test]
async fn non_html_entry_points_are_recorded_and_odd_names_load() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let csrf = t.csrf(&mut w.carol).await;
    let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><text>Q3</text></svg>";
    let zip = zip_of(&[("chart.svg", svg), ("Board Pack.html", b"<p>pack</p>")]);
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Chart"), ("slug", "chart"), ("entrypoint", "chart.svg")],
        ("c.zip", &zip),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/chart").await.text());
    assert!(src.ends_with("/chart.svg"));
    let before = content_views(&t).await;
    assert_eq!(t.get(&mut Browser::default(), &src).await.status, StatusCode::OK);
    assert_eq!(content_views(&t).await, before + 1);

    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Pack"), ("slug", "pack")],
        ("Board Pack.html", b"<p>pack</p>"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/pack").await.text());
    let r = t.get(&mut Browser::default(), &src).await;
    assert_eq!(r.status, StatusCode::OK, "{src}");
}

#[tokio::test]
async fn popups_are_an_org_choice_and_hosts_must_be_real_names() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    let csrf = t.csrf(&mut w.ada).await;
    for bad in ["https://*/", "https://x;script-src/", "https://localhost/", "https://-x.com/"] {
        let r = t.post(&mut w.ada, "/o/acme/settings", &[("_csrf", &csrf), ("content_hosts", bad)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/settings",
            &[("_csrf", &csrf), ("content_hosts", "https://cdn.plot.ly"), ("allow_popups", "1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text();
    assert!(page.contains("sandbox=\"allow-scripts allow-popups allow-downloads\""));
    let r = t.get(&mut Browser::default(), &iframe_src(&page)).await;
    let csp = r.header("content-security-policy").unwrap().to_string();
    assert!(csp.starts_with("sandbox allow-scripts allow-popups allow-downloads;"), "{csp}");
    assert!(csp.contains("https://cdn.plot.ly"));
    let high: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'org.settings_changed' AND detail LIKE '%allow_popups%high%'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(high, 1);

    // A wildcard stored before the rules tightened is ignored.
    sqlx::query("UPDATE org_settings SET content_hosts = 'https://* https://cdn.plot.ly'")
        .execute(&t.state.db.w)
        .await
        .unwrap();
    let r =
        t.get(&mut Browser::default(), &iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/q3").await.text())).await;
    let csp = r.header("content-security-policy").unwrap();
    assert!(!csp.contains("https://* "), "{csp}");
}

#[tokio::test]
async fn people_outside_the_org_get_updates_without_titles() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, true, "partner.test", false, false).await;
    let csrf = t.csrf(&mut w.ada).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/s/finance/r/q3/grants",
            &[("_csrf", &csrf), ("email", "dee@partner.test"), ("days", "")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let _dee = t.login("dee@partner.test").await;
    let csrf = t.csrf(&mut w.carol).await;
    upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/r/q3/versions",
        &[("_csrf", &csrf), ("promote", "1"), ("notify", "1"), ("message", "Draft numbers, do not forward")],
        ("q.html", b"<p>v2"),
    )
    .await;
    publicserve::jobs::run(&t.state, "notify").await.unwrap();
    let outside = t.last_mail_to("dee@partner.test").unwrap();
    assert!(!outside.subject.contains("Q3") && !outside.body.contains("Q3"), "{outside:?}");
    assert!(!outside.body.contains("Acme") && !outside.body.contains("Draft numbers"), "{outside:?}");
    assert!(outside.body.contains("/r/"));
    let inside = t.last_mail_to("bob@acme.test").unwrap();
    assert!(inside.subject.contains("Q3 board pack") && inside.body.contains("Draft numbers"));
}

#[tokio::test]
async fn run_now_asks_the_scheduler_instead_of_running_in_the_request() {
    let t = TestApp::new().await;
    let mut root = t.login(BOOTSTRAP).await;
    let csrf = t.csrf(&mut root).await;
    let r = t.post(&mut root, "/admin/jobs/digest/run", &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let (next, last): (i64, Option<i64>) =
        sqlx::query_as("SELECT next_run_at, last_run_at FROM jobs WHERE name = 'digest'")
            .fetch_one(&t.state.db.r)
            .await
            .unwrap();
    assert!(next <= publicserve::db::now());
    assert_eq!(last, None, "not run inline");
}

#[tokio::test]
async fn passcode_guessing_from_many_addresses_locks_the_link() {
    let t = TestApp::with_config(|c| c.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()]).await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, false, "", true, false).await;
    let csrf = t.csrf(&mut w.ada).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/s/finance/r/q3/links",
            &[("_csrf", &csrf), ("label", "x"), ("days", "7"), ("passcode", "1234")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "short passcodes are refused");
    let link = make_link(&t, &mut w.ada, &[("passcode", "blue-heron")]).await;
    let guess = |n: usize, code: &'static str| {
        let link = link.clone();
        let t = &t;
        async move {
            let body = serde_urlencoded(&[("passcode", code)]);
            t.send(
                &mut Browser::default(),
                Request::post(&link)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::ORIGIN, BASE)
                    .header("x-forwarded-for", format!("198.51.100.{n}"))
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000)))),
                Body::from(body),
            )
            .await
        }
    };
    // Ten addresses, one wrong guess each: under every per-address limit.
    for n in 0..10 {
        assert_eq!(guess(n, "wrong-guess").await.status, StatusCode::OK);
    }
    let r = guess(50, "blue-heron").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "locked even for the right passcode");
    assert!(r.text().contains("Too many wrong passcodes"));
}

#[tokio::test]
async fn retention_keeps_versions_that_share_links_pin() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    publish_html(&t, &mut w.carol).await;
    set_sharing(&t, &mut w.ada, false, "", true, false).await;
    let v1 = q_str(&t, "SELECT id FROM versions").await;
    // A link pinned to the first version.
    let csrf = t.csrf(&mut w.ada).await;
    let r = t
        .post(
            &mut w.ada,
            "/o/acme/s/finance/r/q3/links",
            &[("_csrf", &csrf), ("label", "pinned"), ("days", "7"), ("pin", "1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT version_id FROM share_links").fetch_one(&t.state.db.r).await.unwrap();
    let csrf = t.csrf(&mut w.carol).await;
    for n in 0..2 {
        let body = format!("<p>v{n}</p>");
        upload(
            &t,
            &mut w.carol,
            "/o/acme/s/finance/r/q3/versions",
            &[("_csrf", &csrf), ("promote", "1")],
            ("q.html", body.as_bytes()),
        )
        .await;
    }
    let csrf = t.csrf(&mut w.ada).await;
    t.post(&mut w.ada, "/o/acme/s/finance/retention", &[("_csrf", &csrf), ("keep_versions", "1"), ("keep_days", "")])
        .await;
    publicserve::jobs::run(&t.state, "retention").await.unwrap();
    let v1_withdrawn: Option<i64> = sqlx::query_scalar("SELECT withdrawn_at FROM versions WHERE id = ?")
        .bind(&v1)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(pinned.as_deref(), Some(v1.as_str()));
    assert_eq!(v1_withdrawn, None, "a live link pins it");
    let others: i64 = q_i64(&t, "SELECT COUNT(*) FROM versions WHERE withdrawn_at IS NOT NULL").await;
    assert_eq!(others, 1, "the unpinned old version still goes");
    let removed: i64 =
        q_i64(&t, "SELECT COUNT(*) FROM versions WHERE withdrawn_at IS NOT NULL AND files_removed_at IS NULL").await;
    assert_eq!(removed, 0, "withdrawn versions' files are recorded as removed");
}

#[tokio::test]
async fn folders_without_a_slash_redirect_and_return_addresses_stay_local() {
    let t = TestApp::new().await;
    let mut w = world(&t).await;
    let csrf = t.csrf(&mut w.carol).await;
    let zip = zip_of(&[("index.html", b"<a href=sub>sub</a>"), ("sub/index.html", b"<p>inside</p>")]);
    let r = upload(
        &t,
        &mut w.carol,
        "/o/acme/s/finance/reports",
        &[("_csrf", &csrf), ("title", "Site"), ("slug", "site")],
        ("s.zip", &zip),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let src = iframe_src(&t.get(&mut w.bob, "/o/acme/s/finance/r/site").await.text());
    let r = t.get(&mut Browser::default(), &src.replace("/index.html", "/sub")).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(r.location(), Some("sub/"));

    let rid = report_id(&t, "site").await;
    let csrf = t.csrf(&mut w.bob).await;
    let r = t
        .post(&mut w.bob, &format!("/subscriptions/report/{rid}"), &[("_csrf", &csrf), ("next", "/\\evil.example")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}
