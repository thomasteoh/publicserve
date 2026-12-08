//! Phase 5: separate content origin, and S3 / Azure Blob stores.
//!
//! The object store tests run when PUBLICSERVE_TEST_S3 or PUBLICSERVE_TEST_AZURE
//! names a store URL (CI starts MinIO and Azurite for them) and skip otherwise.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use futures_util::TryStreamExt;
use publicserve::content::Store;

const CONTENT: &str = "http://127.0.0.1:9090";

async fn get_on(t: &TestApp, b: &mut Browser, host: &str, path: &str) -> Res {
    t.send(b, Request::get(path).header(header::HOST, host), Body::empty()).await
}

/// Signs in, creates acme/finance with an uploaded report, returns ada's browser
/// and the iframe src of the report.
async fn publish_one(t: &TestApp) -> (Browser, String) {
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
    t.post(&mut ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Finance"), ("slug", "finance")]).await;
    let boundary = "B0undary";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nQ3\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"slug\"\r\n\r\nq3\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"q3.html\"\r\n\r\n<p>numbers</p>\r\n--{boundary}--\r\n"
    );
    let r = t
        .send(
            &mut ada,
            Request::post("/o/acme/s/finance/reports")
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .header(header::ORIGIN, BASE),
            Body::from(body),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let page = t.get(&mut ada, "/o/acme/s/finance/r/q3").await.text();
    let start = page.find("<iframe").unwrap();
    let src = extract_after(&page[start..], "src=\"").unwrap().replace("&amp;", "&");
    (ada, src)
}

#[tokio::test]
async fn content_origin_serves_only_content_and_app_serves_none() {
    let t = TestApp::with_config(|c| c.content_origin = Some(CONTENT.into())).await;
    let (mut ada, src) = publish_one(&t).await;
    assert!(src.starts_with(&format!("{CONTENT}/c/")), "iframe src is absolute: {src}");
    let path = src.trim_start_matches(CONTENT);

    let app_host = "localhost:8080";
    let content_host = "127.0.0.1:9090";
    let r = get_on(&t, &mut Browser::default(), content_host, path).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text(), "<p>numbers</p>");
    let csp = r.header("content-security-policy").unwrap().to_string();
    assert!(csp.contains(&format!("default-src 'self' {CONTENT} ")), "{csp}");
    assert!(csp.contains(&format!("frame-ancestors {BASE}")), "{csp}");
    assert!(!csp.contains(&format!("default-src 'self' {BASE}")), "content may not load from the app origin: {csp}");

    assert_eq!(get_on(&t, &mut Browser::default(), app_host, path).await.status, StatusCode::NOT_FOUND);
    assert_eq!(get_on(&t, &mut ada, content_host, "/").await.status, StatusCode::NOT_FOUND);
    assert_eq!(get_on(&t, &mut ada, content_host, "/login").await.status, StatusCode::NOT_FOUND);
    assert_eq!(get_on(&t, &mut ada, content_host, "/healthz").await.status, StatusCode::OK);

    let page = get_on(&t, &mut ada, app_host, "/o/acme/s/finance/r/q3").await;
    let app_csp = page.header("content-security-policy").unwrap();
    assert!(app_csp.contains(&format!("frame-src 'self' {CONTENT}")), "{app_csp}");
}

async fn exercise_store(url: &str) {
    let dir = tempfile::tempdir().unwrap();
    let tmp = dir.path().join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let store = Store::from_url(url, tmp.clone()).unwrap();
    let dek = [9u8; 32];
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
    let src = tmp.join("src");
    std::fs::write(&src, &data).unwrap();
    let version = publicserve::db::new_id();
    let key = Store::version_key(&version, 0);

    store.put_file(&dek, &key, &src).await.unwrap();
    let all: Vec<bytes::Bytes> = store.open(&dek, &key, data.len() as u64).await.unwrap().try_collect().await.unwrap();
    assert_eq!(all.concat(), data);
    let part: Vec<bytes::Bytes> =
        store.open_range(&dek, &key, data.len() as u64, 70_000, 200_123).await.unwrap().try_collect().await.unwrap();
    assert_eq!(part.concat(), &data[70_000..=200_123]);
    assert!(store.version_ids().await.unwrap().contains(&version));

    // Migrate to local disk and read it back from there.
    let local = Store::local(dir.path().join("copy"), tmp.clone()).unwrap();
    let (files, _) = store.copy_to(&local).await.unwrap();
    assert!(files >= 1);
    let back: Vec<bytes::Bytes> = local.open(&dek, &key, data.len() as u64).await.unwrap().try_collect().await.unwrap();
    assert_eq!(back.concat(), data);

    assert_eq!(store.version_file_count(&version).await.unwrap(), 1);
    assert_eq!(store.delete_version(&version).await, 1);
    assert_eq!(store.version_file_count(&version).await.unwrap(), 0);
    assert!(store.open(&dek, &key, data.len() as u64).await.is_err());
}

#[tokio::test]
#[ignore = "needs an S3 test store; CI runs it with --include-ignored"]
async fn s3_store_round_trips() {
    let Ok(url) = std::env::var("PUBLICSERVE_TEST_S3") else {
        eprintln!("skipped: PUBLICSERVE_TEST_S3 not set");
        return;
    };
    exercise_store(&url).await;
}

#[tokio::test]
#[ignore = "needs an Azure test store; CI runs it with --include-ignored"]
async fn azure_store_round_trips() {
    let Ok(url) = std::env::var("PUBLICSERVE_TEST_AZURE") else {
        eprintln!("skipped: PUBLICSERVE_TEST_AZURE not set");
        return;
    };
    exercise_store(&url).await;
}

#[tokio::test]
#[ignore = "needs an S3 test store; CI runs it with --include-ignored"]
async fn the_whole_app_runs_on_s3() {
    let Ok(url) = std::env::var("PUBLICSERVE_TEST_S3") else {
        eprintln!("skipped: PUBLICSERVE_TEST_S3 not set");
        return;
    };
    let prefixed = format!("{}/app-{}", url.trim_end_matches('/'), publicserve::db::new_id().to_lowercase());
    let t = TestApp::with_config(|c| c.store_url = Some(prefixed)).await;
    let (_ada, src) = publish_one(&t).await;
    assert_eq!(t.get(&mut Browser::default(), &src).await.text(), "<p>numbers</p>");
}
