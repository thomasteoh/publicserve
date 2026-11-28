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
    assert!(page.contains("sandbox=\"allow-scripts allow-popups allow-downloads\""));
    assert!(!page.contains("allow-same-origin"));
    let src = iframe_src(&page);

    // The content request needs no cookies: the capability in the path is enough.
    let r = t.get(&mut Browser::default(), &src).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text(), REPORT);
    let csp = r.header("content-security-policy").unwrap();
    assert!(csp.starts_with("sandbox allow-scripts allow-popups allow-downloads;"));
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
    assert_eq!(bin.header("content-disposition"), Some("attachment"));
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
async fn startup_sweeps_orphaned_content() {
    let t = TestApp::new().await;
    let orphan = t.dir.path().join("content/v/01ORPHAN000000000000000000");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("0"), b"junk").unwrap();
    publicserve::content::startup(&t.state).await.unwrap();
    assert!(!orphan.exists());
}
