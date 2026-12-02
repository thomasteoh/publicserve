//! Phase 6: pull sources. The import tests need PUBLICSERVE_TEST_S3_ENDPOINT
//! (with AWS_* test keys, as in CI) and PUBLICSERVE_TEST_AZURE_ENDPOINT, and
//! skip otherwise. Validation and token tests always run.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use object_store::ObjectStoreExt;
use object_store::path::Path as ObjPath;
use publicserve::sources;

/// Org acme with space finance; ada is admin, bob reads finance.
async fn setup(t: &TestApp) -> (Browser, Browser) {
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
    t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", "bob@acme.test"), ("role", "member")]).await;
    t.post(&mut ada, "/o/acme/spaces", &[("_csrf", &csrf), ("name", "Finance"), ("slug", "finance")]).await;
    t.post(&mut ada, "/o/acme/s/finance/members", &[("_csrf", &csrf), ("email", "bob@acme.test"), ("role", "reader")])
        .await;
    let bob = t.login("bob@acme.test").await;
    (ada, bob)
}

async fn space_id(t: &TestApp) -> String {
    sqlx::query_scalar("SELECT id FROM spaces").fetch_one(&t.state.db.r).await.unwrap()
}

fn form<'a>(pairs: &'a [(&'a str, String)]) -> Vec<(&'a str, &'a str)> {
    pairs.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

#[tokio::test]
async fn locations_are_validated_before_any_connection() {
    let t = TestApp::new().await;
    let (mut ada, _) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let sid = space_id(&t).await;
    let base = |bucket: &str, endpoint: &str| {
        vec![
            ("_csrf", csrf.clone()),
            ("name", "x".into()),
            ("space_id", sid.clone()),
            ("kind", "s3".into()),
            ("bucket", bucket.into()),
            ("prefix", "".into()),
            ("layout", "folder_per_report".into()),
            ("schedule", "manual".into()),
            ("region", "ap-southeast-2".into()),
            ("endpoint", endpoint.into()),
            ("access_key_id", "a".into()),
            ("secret_access_key", "b".into()),
        ]
    };
    for (bucket, endpoint) in [("evil.com/x", ""), ("Reports", ""), ("reports", "http://169.254.169.254")] {
        let f = base(bucket, endpoint);
        let r = t.post(&mut ada, "/o/acme/sources", &form(&f)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bucket} {endpoint}");
    }
    // Without explicit keys, a source can't fall back to the server's own identity.
    let mut f = base("reports", "");
    f.retain(|(k, _)| *k != "access_key_id" && *k != "secret_access_key");
    let r = t.post(&mut ada, "/o/acme/sources", &form(&f)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("never use the server"));
    // Members can't reach source pages.
    let (_, mut bob) = (0, t.login("bob@acme.test").await);
    assert_eq!(t.get(&mut bob, "/o/acme/sources").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn token_scopes_are_enforced() {
    let t = TestApp::new().await;
    let (mut ada, _) = setup(&t).await;
    let sid = space_id(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let mut tokens = Vec::new();
    for scope in ["publish", "sync"] {
        let page = t
            .post(
                &mut ada,
                "/o/acme/tokens",
                &[("_csrf", &csrf), ("name", scope), ("space_id", &sid), ("days", "7"), ("scope", scope)],
            )
            .await
            .text();
        let start = page.find("<pre>ps_").unwrap() + 5;
        tokens.push(page[start..].split('<').next().unwrap().to_string());
    }
    let publish = |tok: &str| {
        Request::post("/api/v1/reports/x1/versions")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "text/html")
    };
    let r = t.send(&mut Browser::default(), publish(&tokens[1]), Body::from("<p>x")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "sync tokens can't publish");
    let r = t.send(&mut Browser::default(), publish(&tokens[0]), Body::from("<p>x")).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = t
        .send(
            &mut Browser::default(),
            Request::post("/api/v1/sources/nope/sync").header(header::AUTHORIZATION, format!("Bearer {}", tokens[0])),
            Body::empty(),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "publish tokens can't sync");
}

// --- Against real stores ---------------------------------------------------------

async fn put(store: &dyn object_store::ObjectStore, path: &str, body: &str) {
    store.put(&ObjPath::from(path), body.to_string().into()).await.unwrap();
}

fn s3_writer(prefix: &str) -> Option<(std::sync::Arc<dyn object_store::ObjectStore>, String)> {
    let endpoint = std::env::var("PUBLICSERVE_TEST_S3_ENDPOINT").ok()?;
    let store = object_store::aws::AmazonS3Builder::from_env()
        .with_bucket_name("publicserve")
        .with_endpoint(&endpoint)
        .with_allow_http(true)
        .with_virtual_hosted_style_request(false)
        .build()
        .unwrap();
    Some((std::sync::Arc::new(object_store::prefix::PrefixStore::new(store, prefix)), endpoint))
}

#[tokio::test]
#[ignore = "needs an S3 test store; CI runs it with --include-ignored"]
async fn s3_folders_import_once_and_update_on_change() {
    let prefix = format!("src-{}", publicserve::db::new_id().to_lowercase());
    let Some((bucket, endpoint)) = s3_writer(&prefix) else {
        eprintln!("skipped: PUBLICSERVE_TEST_S3_ENDPOINT not set");
        return;
    };
    put(bucket.as_ref(), "q3-board-pack/index.html", "<link rel=stylesheet href=s.css><p>Q3</p>").await;
    put(bucket.as_ref(), "q3-board-pack/s.css", "p{}").await;
    put(bucket.as_ref(), "Ward 7 Safety/report.html", "<p>Ward 7</p>").await;
    put(bucket.as_ref(), "Ward 7 Safety/publicserve.yaml", "title: Ward 7 safety\nslug: ward-7\n").await;
    put(bucket.as_ref(), "!!/a.html", "<p>no slug</p>").await;

    let ep = endpoint.clone();
    let t = TestApp::with_config(move |c| c.source_endpoints = vec![ep]).await;
    let (mut ada, mut bob) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let sid = space_id(&t).await;
    let secret = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap();
    let f = vec![
        ("_csrf", csrf.clone()),
        ("name", "Finance pipeline".to_string()),
        ("space_id", sid),
        ("kind", "s3".into()),
        ("bucket", "publicserve".into()),
        ("prefix", prefix.clone()),
        ("layout", "folder_per_report".into()),
        ("schedule", "manual".into()),
        ("auto_promote", "1".into()),
        ("region", "us-east-1".into()),
        ("endpoint", endpoint),
        ("access_key_id", std::env::var("AWS_ACCESS_KEY_ID").unwrap()),
        ("secret_access_key", secret.clone()),
    ];
    let r = t.post(&mut ada, "/o/acme/sources", &form(&f)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let source_id: String = sqlx::query_scalar("SELECT id FROM sources").fetch_one(&t.state.db.r).await.unwrap();
    let source = sources::load(&t.state.db.r, &source_id).await.unwrap().unwrap();

    let run = sources::start_run(&t.state, &source, "manual", None).await.unwrap();
    assert!(sources::start_run(&t.state, &source, "manual", None).await.is_err(), "one run at a time per org");
    let s = sources::execute_run(&t.state, &source, &run).await;
    assert_eq!((s.seen, s.published, s.unchanged, s.failed), (3, 2, 0, 1), "{:?}", s.log);
    let titles: Vec<String> =
        sqlx::query_scalar("SELECT title FROM reports ORDER BY slug").fetch_all(&t.state.db.r).await.unwrap();
    assert_eq!(titles, ["q3-board-pack", "Ward 7 safety"]);
    assert_eq!(t.get(&mut bob, "/o/acme/s/finance/r/ward-7").await.status, StatusCode::OK);

    // Nothing changed: nothing imported.
    let run = sources::start_run(&t.state, &source, "manual", None).await.unwrap();
    let s = sources::execute_run(&t.state, &source, &run).await;
    assert_eq!((s.published, s.unchanged), (0, 2));

    // One file changes: one new version.
    put(bucket.as_ref(), "q3-board-pack/index.html", "<p>Q3 revised</p>").await;
    let run = sources::start_run(&t.state, &source, "manual", None).await.unwrap();
    let s = sources::execute_run(&t.state, &source, &run).await;
    assert_eq!((s.published, s.unchanged), (1, 1));
    let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM versions").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(versions, 3);

    // The secret never appears in pages or the audit log.
    let page = t.get(&mut ada, &format!("/o/acme/sources/{source_id}")).await.text();
    assert!(!page.contains(&secret));
    let leaked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE detail LIKE ?")
        .bind(format!("%{secret}%"))
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(leaked, 0);
    let publishers: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT actor_type FROM audit_events WHERE action = 'version.published'")
            .fetch_all(&t.state.db.r)
            .await
            .unwrap();
    assert_eq!(publishers, ["source"]);
}

#[tokio::test]
#[ignore = "needs an Azure test store; CI runs it with --include-ignored"]
async fn azure_files_import_with_the_sync_api() {
    let Ok(endpoint) = std::env::var("PUBLICSERVE_TEST_AZURE_ENDPOINT") else {
        eprintln!("skipped: PUBLICSERVE_TEST_AZURE_ENDPOINT not set");
        return;
    };
    let prefix = format!("src-{}", publicserve::db::new_id().to_lowercase());
    let key = std::env::var("AZURE_STORAGE_ACCOUNT_KEY").unwrap();
    let writer = object_store::azure::MicrosoftAzureBuilder::new()
        .with_account("devstoreaccount1")
        .with_access_key(&key)
        .with_container_name("publicserve")
        .with_endpoint(endpoint.clone())
        .with_allow_http(true)
        .build()
        .unwrap();
    let writer = object_store::prefix::PrefixStore::new(writer, prefix.as_str());
    put(&writer, "Monthly Ops.html", "<p>ops</p>").await;
    put(&writer, "Risk register.html", "<p>risk</p>").await;
    put(&writer, "notes.txt", "ignored").await;

    let ep = endpoint.clone();
    let t = TestApp::with_config(move |c| c.source_endpoints = vec![ep]).await;
    let (mut ada, _) = setup(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let sid = space_id(&t).await;
    let f = vec![
        ("_csrf", csrf.clone()),
        ("name", "Ops".to_string()),
        ("space_id", sid.clone()),
        ("kind", "azure".into()),
        ("bucket", "publicserve".into()),
        ("prefix", prefix),
        ("layout", "file_per_report".into()),
        ("schedule", "manual".into()),
        ("account", "devstoreaccount1".into()),
        ("endpoint", endpoint),
        ("azure_key", key),
    ];
    let r = t.post(&mut ada, "/o/acme/sources", &form(&f)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let source_id: String = sqlx::query_scalar("SELECT id FROM sources").fetch_one(&t.state.db.r).await.unwrap();

    let page = t
        .post(
            &mut ada,
            "/o/acme/tokens",
            &[("_csrf", &csrf), ("name", "sync"), ("space_id", &sid), ("days", "7"), ("scope", "sync")],
        )
        .await
        .text();
    let start = page.find("<pre>ps_").unwrap() + 5;
    let token = page[start..].split('<').next().unwrap().to_string();
    let r = t
        .send(
            &mut Browser::default(),
            Request::post(format!("/api/v1/sources/{source_id}/sync"))
                .header(header::AUTHORIZATION, format!("Bearer {token}")),
            Body::empty(),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    // The run happens in the background; wait for it.
    for _ in 0..100 {
        let done: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sync_runs WHERE finished_at IS NOT NULL)")
            .fetch_one(&t.state.db.r)
            .await
            .unwrap();
        if done {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (published, error): (i64, Option<String>) =
        sqlx::query_as("SELECT published, error FROM sync_runs").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!((published, error), (2, None));
    let slugs: Vec<String> =
        sqlx::query_scalar("SELECT slug FROM reports ORDER BY slug").fetch_all(&t.state.db.r).await.unwrap();
    assert_eq!(slugs, ["monthly-ops", "risk-register"]);
}

#[tokio::test]
#[ignore = "needs an S3 test store; CI runs it with --include-ignored"]
async fn sources_keep_to_their_own_reports_and_dont_retry_unchanged_failures() {
    let prefix = format!("own-{}", publicserve::db::new_id().to_lowercase());
    let Some((bucket, endpoint)) = s3_writer(&prefix) else {
        eprintln!("skipped: PUBLICSERVE_TEST_S3_ENDPOINT not set");
        return;
    };
    put(bucket.as_ref(), "q3/index.html", "<p>Q3</p>").await;
    put(bucket.as_ref(), "Q3 copy/index.html", "<p>copy</p>").await;
    put(bucket.as_ref(), "Q3 copy/publicserve.yaml", "slug: q3\n").await;
    put(bucket.as_ref(), "takeover/index.html", "<p>mine now</p>").await;
    put(bucket.as_ref(), "takeover/publicserve.yaml", "slug: board-pack\n").await;

    let ep = endpoint.clone();
    let t = TestApp::with_config(move |c| c.source_endpoints = vec![ep]).await;
    let (mut ada, _bob) = setup(&t).await;
    let sid = space_id(&t).await;
    let org: String = sqlx::query_scalar("SELECT id FROM orgs").fetch_one(&t.state.db.r).await.unwrap();
    // A report someone published by hand.
    sqlx::query("INSERT INTO reports (id, space_id, org_id, slug, title, created_at, created_by) VALUES ('R1', ?, ?, 'board-pack', 'Board pack', 0, 'x')")
        .bind(&sid)
        .bind(&org)
        .execute(&t.state.db.w)
        .await
        .unwrap();
    let csrf = t.csrf(&mut ada).await;
    let f = vec![
        ("_csrf", csrf.clone()),
        ("name", "Pipeline".to_string()),
        ("space_id", sid),
        ("kind", "s3".into()),
        ("bucket", "publicserve".into()),
        ("prefix", prefix.clone()),
        ("layout", "folder_per_report".into()),
        ("schedule", "manual".into()),
        ("auto_promote", "1".into()),
        ("region", "us-east-1".into()),
        ("endpoint", endpoint),
        ("access_key_id", std::env::var("AWS_ACCESS_KEY_ID").unwrap()),
        ("secret_access_key", std::env::var("AWS_SECRET_ACCESS_KEY").unwrap()),
    ];
    assert_eq!(t.post(&mut ada, "/o/acme/sources", &form(&f)).await.status, StatusCode::SEE_OTHER);
    let source_id: String = sqlx::query_scalar("SELECT id FROM sources").fetch_one(&t.state.db.r).await.unwrap();
    let source = sources::load(&t.state.db.r, &source_id).await.unwrap().unwrap();
    let sync = || async {
        let run = sources::start_run(&t.state, &source, "manual", None).await.unwrap();
        sources::execute_run(&t.state, &source, &run).await
    };

    let s = sync().await;
    // "Q3 copy" sorts before "q3", so it takes the slug and q3 is refused.
    assert_eq!((s.published, s.failed), (1, 2), "{:?}", s.log);
    let log = serde_json::to_string(&s.log).unwrap();
    assert!(log.contains("already used by the item"), "{log}");
    assert!(log.contains("didn't create"), "{log}");
    let hand: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM versions WHERE report_id = 'R1'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(hand, 0, "the hand-published report is untouched");

    // Unchanged failures aren't fetched again; changing one tries it again.
    let s = sync().await;
    assert_eq!((s.failed, s.still_failing, s.unchanged), (0, 2, 1), "{:?}", s.log);
    put(bucket.as_ref(), "takeover/publicserve.yaml", "slug: takeover\n").await;
    let s = sync().await;
    assert_eq!((s.published, s.still_failing), (1, 1), "{:?}", s.log);

    // A renamed report keeps receiving its item's versions.
    let csrf = t.csrf(&mut ada).await;
    let old: String = sqlx::query_scalar("SELECT slug FROM reports WHERE slug IN ('q3') LIMIT 1")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let r =
        t.post(&mut ada, &format!("/o/acme/s/finance/r/{old}/slug"), &[("_csrf", &csrf), ("slug", "q3-fy26")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    put(bucket.as_ref(), "Q3 copy/index.html", "<p>copy v2</p>").await;
    let s = sync().await;
    assert_eq!(s.published, 1, "{:?}", s.log);
    let versions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM versions v JOIN reports r ON r.id = v.report_id WHERE r.slug = 'q3-fy26'",
    )
    .fetch_one(&t.state.db.r)
    .await
    .unwrap();
    assert_eq!(versions, 2);
}
