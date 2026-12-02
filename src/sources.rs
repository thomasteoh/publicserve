//! Pull sources: import reports from an S3 or Azure Blob prefix. Build plan phase 6.
//!
//! The customer's bucket is an input, never the serving path. Every item goes
//! through the same publish pipeline and validation as an upload. Credentials are
//! sealed with the org's data key and are only ever explicit keys: a source can
//! never borrow the server's own cloud identity.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, bail};
use futures_util::{StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::azure::MicrosoftAzureBuilder;
use object_store::path::Path as ObjPath;
use object_store::prefix::PrefixStore;
use object_store::{ObjectMeta, ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::audit::{self, Actor, Event};
use crate::content::TempPath;
use crate::content::ingest::{Kind, MAX_FILES, MAX_UPLOAD_BYTES, is_html};
use crate::content::publish::{self, Target, Upload};
use crate::crypto::{open_blob, seal_blob};
use crate::db::{new_id, now};
use crate::error::AppError;
use crate::state::AppState;

/// Changed items imported per run. Unchanged items don't count, so a large
/// prefix works through its changes over successive runs.
pub const MAX_ITEMS_PER_RUN: usize = 200;
/// Items listed per run. Beyond this the run says so and syncs the first ones.
pub const MAX_ITEMS_LISTED: usize = 2_000;
/// A manifest is a few lines; anything bigger isn't one.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MANIFEST: &str = "publicserve.yaml";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Credentials {
    S3 { access_key_id: String, secret_access_key: String, session_token: Option<String> },
    AzureKey { access_key: String },
    AzureSas { sas: String },
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Source {
    pub id: String,
    pub org_id: String,
    pub space_id: String,
    pub name: String,
    pub kind: String,
    pub bucket: String,
    pub prefix: String,
    pub region: Option<String>,
    pub account: Option<String>,
    pub endpoint: Option<String>,
    pub credential_ct: Vec<u8>,
    pub layout: String,
    pub auto_promote: bool,
    pub schedule: String,
    pub next_sync_at: Option<i64>,
    pub disabled_at: Option<i64>,
}

/// What's needed to reach a bucket. Validated so user input can't steer requests
/// anywhere but a real bucket on an allowed endpoint.
#[derive(Debug, Clone)]
pub struct Location {
    pub kind: String,
    pub bucket: String,
    pub prefix: String,
    pub region: Option<String>,
    pub account: Option<String>,
    pub endpoint: Option<String>,
}

fn all_chars(s: &str, ok: impl Fn(char) -> bool) -> bool {
    s.chars().all(ok)
}

impl Location {
    pub fn validate(&self, allowed_endpoints: &[String]) -> Result<(), String> {
        let lower_digit = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        match self.kind.as_str() {
            "s3" => {
                let b = &self.bucket;
                if !(3..=63).contains(&b.len()) || !all_chars(b, |c| lower_digit(c) || c == '-' || c == '.') {
                    return Err("S3 bucket names are 3 to 63 lowercase letters, digits, dots or hyphens.".into());
                }
                let r = self.region.as_deref().unwrap_or("");
                if r.is_empty() || r.len() > 32 || !all_chars(r, |c| lower_digit(c) || c == '-') {
                    return Err("Give the bucket's region, such as ap-southeast-2.".into());
                }
            }
            "azure" => {
                let a = self.account.as_deref().unwrap_or("");
                if !(3..=24).contains(&a.len()) || !all_chars(a, lower_digit) {
                    return Err("Azure storage account names are 3 to 24 lowercase letters and digits.".into());
                }
                let c = &self.bucket;
                if !(3..=63).contains(&c.len()) || !all_chars(c, |ch| lower_digit(ch) || ch == '-') {
                    return Err("Azure container names are 3 to 63 lowercase letters, digits or hyphens.".into());
                }
            }
            _ => return Err("Choose S3 or Azure.".into()),
        }
        let p = &self.prefix;
        if p.len() > 512
            || p.starts_with('/')
            || p.split('/').any(|seg| seg == ".." || seg == ".")
            || p.chars().any(|c| c.is_control() || c == '\\')
        {
            return Err("The folder path can't start with /, contain .., or have control characters.".into());
        }
        if let Some(e) = &self.endpoint
            && !allowed_endpoints.contains(e)
        {
            return Err("That endpoint isn't one the operator has allowed.".into());
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        let p = if self.prefix.is_empty() { String::new() } else { format!("/{}", self.prefix) };
        match self.kind.as_str() {
            "s3" => format!("s3://{}{p}", self.bucket),
            _ => format!("az://{}/{}{p}", self.account.as_deref().unwrap_or(""), self.bucket),
        }
    }
}

pub fn build_store(loc: &Location, creds: &Credentials) -> anyhow::Result<Arc<dyn ObjectStore>> {
    let store: Arc<dyn ObjectStore> = match (loc.kind.as_str(), creds) {
        ("s3", Credentials::S3 { access_key_id, secret_access_key, session_token }) => {
            let mut b = AmazonS3Builder::new()
                .with_bucket_name(&loc.bucket)
                .with_region(loc.region.as_deref().unwrap_or("us-east-1"))
                .with_access_key_id(access_key_id)
                .with_secret_access_key(secret_access_key);
            if let Some(t) = session_token {
                b = b.with_token(t);
            }
            if let Some(e) = &loc.endpoint {
                b = b
                    .with_endpoint(e)
                    .with_allow_http(e.starts_with("http://"))
                    .with_virtual_hosted_style_request(false);
            }
            Arc::new(b.build()?)
        }
        ("azure", Credentials::AzureKey { .. } | Credentials::AzureSas { .. }) => {
            let mut b = MicrosoftAzureBuilder::new()
                .with_account(loc.account.as_deref().unwrap_or(""))
                .with_container_name(&loc.bucket);
            b = match creds {
                Credentials::AzureKey { access_key } => b.with_access_key(access_key),
                Credentials::AzureSas { sas } => {
                    let pairs: Vec<(String, String)> =
                        url::form_urlencoded::parse(sas.trim_start_matches('?').as_bytes()).into_owned().collect();
                    if pairs.is_empty() {
                        bail!("the SAS token is empty");
                    }
                    b.with_sas_authorization(pairs)
                }
                _ => unreachable!(),
            };
            if let Some(e) = &loc.endpoint {
                b = b.with_endpoint(e.clone()).with_allow_http(e.starts_with("http://"));
            }
            Arc::new(b.build()?)
        }
        _ => bail!("those credentials don't match the storage type"),
    };
    Ok(if loc.prefix.is_empty() { store } else { Arc::new(PrefixStore::new(store, loc.prefix.trim_end_matches('/'))) })
}

/// Why one item couldn't be imported, in words fit for the run log.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ItemError(pub String);

/// One report-to-be found under the prefix.
#[derive(Debug)]
pub struct Item {
    pub key: String,
    pub files: Vec<ObjectMeta>,
}

impl Item {
    fn manifest_hash(&self) -> String {
        let mut entries: Vec<String> = self
            .files
            .iter()
            .map(|m| {
                let tag = m.e_tag.clone().unwrap_or_else(|| m.last_modified.to_rfc3339());
                format!("{}\t{}\t{}", m.location, m.size, tag)
            })
            .collect();
        entries.sort();
        hex::encode(Sha256::digest(entries.join("\n").as_bytes()))
    }
}

/// Lists items under the prefix according to the layout.
pub async fn list_items(store: &dyn ObjectStore, layout: &str) -> anyhow::Result<Vec<Item>> {
    let mut top = store.list_with_delimiter(None).await.context("listing the source")?;
    // Sorted first so the same items fall inside the cap every run.
    top.objects.sort_by(|a, b| a.location.cmp(&b.location));
    top.common_prefixes.sort();
    top.objects.truncate(MAX_ITEMS_LISTED);
    top.common_prefixes.truncate(MAX_ITEMS_LISTED);
    let mut items = Vec::new();
    match layout {
        "file_per_report" => {
            for m in top.objects {
                let name = m.location.filename().unwrap_or("").to_string();
                if is_html(&name) {
                    items.push(Item { key: name, files: vec![m] });
                }
            }
        }
        _ => {
            for p in top.common_prefixes {
                let key = p.filename().unwrap_or("").to_string();
                if key.is_empty() {
                    continue;
                }
                let files: Vec<ObjectMeta> =
                    store.list(Some(&p)).take(MAX_FILES + 2).try_collect().await.context("listing a folder")?;
                if !files.is_empty() {
                    items.push(Item { key, files });
                }
            }
        }
    }
    items.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(items)
}

/// Turns a folder or file name into a report slug: lowercase letters, digits and
/// single hyphens, 2 to 40 characters.
pub fn slugify(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let stem = if lower.ends_with(".html") {
        &name[..name.len() - 5]
    } else if lower.ends_with(".htm") {
        &name[..name.len() - 4]
    } else {
        name
    };
    let mut out = String::new();
    for c in stem.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out: String = out.trim_end_matches('-').chars().take(40).collect();
    let out = out.trim_end_matches('-').to_string();
    crate::web::valid_slug(&out).then_some(out)
}

/// `title:`, `slug:` and `entrypoint:` lines from a folder's publicserve.yaml.
/// Deliberately tiny: three keys, one per line, values optionally quoted.
pub fn parse_manifest(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if matches!(k, "title" | "slug" | "entrypoint") {
                let v = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !v.is_empty() {
                    out.insert(k.to_string(), v.chars().take(200).collect());
                }
            }
        }
    }
    out
}

// --- Credentials ----------------------------------------------------------------

async fn org_dek(state: &AppState, org_id: &str) -> anyhow::Result<[u8; 32]> {
    state.org_dek(org_id).await
}

pub async fn seal_credentials(
    state: &AppState,
    org_id: &str,
    source_id: &str,
    creds: &Credentials,
) -> anyhow::Result<Vec<u8>> {
    let dek = org_dek(state, org_id).await?;
    Ok(seal_blob(&dek, &format!("source:{source_id}"), &serde_json::to_vec(creds)?))
}

pub async fn open_credentials(state: &AppState, source: &Source) -> anyhow::Result<Credentials> {
    let dek = org_dek(state, &source.org_id).await?;
    let plain = open_blob(&dek, &format!("source:{}", source.id), &source.credential_ct)?;
    Ok(serde_json::from_slice(&plain)?)
}

impl Source {
    pub fn location(&self) -> Location {
        Location {
            kind: self.kind.clone(),
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
            region: self.region.clone(),
            account: self.account.clone(),
            endpoint: self.endpoint.clone(),
        }
    }
}

pub async fn load(pool: &sqlx::SqlitePool, id: &str) -> sqlx::Result<Option<Source>> {
    sqlx::query_as(
        "SELECT id, org_id, space_id, name, kind, bucket, prefix, region, account, endpoint, credential_ct, layout, \
         auto_promote, schedule, next_sync_at, disabled_at FROM sources WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Lists the source to check the credentials and location work. Returns a short
/// summary, or an error message safe to show (no credentials, no internal detail).
pub async fn test_connection(loc: &Location, creds: &Credentials, layout: &str) -> Result<String, String> {
    let store = build_store(loc, creds).map_err(|e| format!("Couldn't configure the connection: {e}"))?;
    match tokio::time::timeout(std::time::Duration::from_secs(20), list_items(store.as_ref(), layout)).await {
        Err(_) => Err("The storage service didn't answer within 20 seconds.".into()),
        Ok(Err(e)) => Err(format!("Couldn't list {}: {}", loc.describe(), short_error(&e))),
        Ok(Ok(items)) => Ok(match layout {
            "file_per_report" => format!("Connected. Found {} HTML files at the top level.", items.len()),
            _ => format!("Connected. Found {} folders.", items.len()),
        }),
    }
}

/// First line of an error chain, trimmed, without anything that looks like a key.
fn short_error(e: &anyhow::Error) -> String {
    let msg = format!("{e:#}");
    let line = msg.lines().next().unwrap_or("").chars().take(300).collect::<String>();
    if line.contains("Signature") || line.contains("Authorization") || line.contains("403") || line.contains("401") {
        "access was refused. Check the keys and that they can list and read this location.".into()
    } else {
        line
    }
}

// --- Runs ---------------------------------------------------------------------------

/// Starts a run if none is in progress for the org. Returns the run id.
pub async fn start_run(
    state: &AppState,
    source: &Source,
    trigger: &str,
    triggered_by: Option<&str>,
) -> Result<String, AppError> {
    let mut tx = state.db.w.begin().await?;
    let busy: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sync_runs WHERE org_id = ? AND finished_at IS NULL)")
            .bind(&source.org_id)
            .fetch_one(&mut *tx)
            .await?;
    if busy {
        return Err(AppError::BadRequest(
            "A sync is already running for this organisation. Try again when it finishes.".into(),
        ));
    }
    let id = new_id();
    sqlx::query(
        "INSERT INTO sync_runs (id, source_id, org_id, trigger, triggered_by, started_at) VALUES (?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&source.id)
    .bind(&source.org_id)
    .bind(trigger)
    .bind(triggered_by)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

#[derive(Debug, Default, Serialize)]
pub struct RunSummary {
    pub seen: i64,
    pub published: i64,
    pub unchanged: i64,
    pub failed: i64,
    /// Failed before and unchanged since, so not tried again.
    pub still_failing: i64,
    /// Changed, but over this run's limit; picked up by the next run.
    pub waiting: i64,
    pub log: Vec<serde_json::Value>,
}

/// Executes a started run to completion, recording the outcome. Never panics the
/// caller: failures land in the run row and the audit log.
pub async fn execute_run(state: &AppState, source: &Source, run_id: &str) -> RunSummary {
    let result = run_inner(state, source).await;
    let (summary, error) = match result {
        Ok(s) => (s, None),
        Err((s, e)) => (s, Some(short_error(&e))),
    };
    let next = match source.schedule.as_str() {
        "hourly" => Some(now() + 3600),
        "daily" => Some(now() + 86400),
        _ => None,
    };
    let finish = async {
        let mut tx = state.db.w.begin().await?;
        sqlx::query(
            "UPDATE sync_runs SET finished_at = ?, seen = ?, published = ?, unchanged = ?, failed = ?, error = ?, items_log = ? WHERE id = ?",
        )
        .bind(now())
        .bind(summary.seen)
        .bind(summary.published)
        .bind(summary.unchanged)
        .bind(summary.failed)
        .bind(&error)
        .bind(serde_json::to_string(&summary.log)?)
        .bind(run_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE sources SET next_sync_at = ? WHERE id = ?")
            .bind(next)
            .bind(&source.id)
            .execute(&mut *tx)
            .await?;
        let actor = Actor {
            kind: "source",
            id: Some(source.id.clone()),
            label: Some(source.name.clone()),
            ..Default::default()
        };
        let ev = if error.is_some() {
            Event::denied(&source.org_id, "source.synced")
        } else {
            Event::ok(&source.org_id, "source.synced")
        };
        let ev = Event { outcome: if error.is_some() { "error" } else { "ok" }, ..ev };
        audit::append(
            &mut tx,
            &state.keys,
            &actor,
            ev.target("source", &source.id).detail(json!({
                "run": run_id, "seen": summary.seen, "published": summary.published,
                "unchanged": summary.unchanged, "failed": summary.failed, "still_failing": summary.still_failing,
                "waiting": summary.waiting, "error": error,
            })),
        )
        .await?;
        tx.commit().await?;
        anyhow::Ok(())
    };
    if let Err(e) = finish.await {
        tracing::error!(error = ?e, run_id, "recording sync run failed");
    }
    summary
}

async fn run_inner(state: &AppState, source: &Source) -> Result<RunSummary, (RunSummary, anyhow::Error)> {
    let mut s = RunSummary::default();
    macro_rules! fail {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Err((s, anyhow::Error::from(e))),
            }
        };
    }
    let creds = fail!(open_credentials(state, source).await);
    let store = fail!(build_store(&source.location(), &creds));
    let items = fail!(list_items(store.as_ref(), &source.layout).await);
    if items.len() >= MAX_ITEMS_LISTED {
        s.log.push(json!({"outcome": "truncated", "detail": format!(
            "More than {MAX_ITEMS_LISTED} items under the prefix. Only the first {MAX_ITEMS_LISTED} are synced; split the source."
        )}));
    }
    let known: HashMap<String, (String, Option<String>)> = fail!(
        sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT item_key, manifest_hash, failed_hash FROM source_items WHERE source_id = ?"
        )
        .bind(&source.id)
        .fetch_all(&state.db.r)
        .await
    )
    .into_iter()
    .map(|(k, h, f)| (k, (h, f)))
    .collect();

    let mut attempts = 0;
    for item in items {
        s.seen += 1;
        let hash = item.manifest_hash();
        let prior = known.get(&item.key);
        if prior.is_some_and(|(ok, _)| *ok == hash) {
            s.unchanged += 1;
            continue;
        }
        if prior.is_some_and(|(_, failed)| failed.as_deref() == Some(hash.as_str())) {
            s.still_failing += 1;
            continue;
        }
        if attempts >= MAX_ITEMS_PER_RUN {
            s.waiting += 1;
            continue;
        }
        attempts += 1;
        match import_item(state, source, store.as_ref(), &item).await {
            Ok((report_id, version_id, slug)) => {
                s.published += 1;
                s.log.push(json!({"item": item.key, "outcome": "published", "slug": slug, "version": version_id}));
                let saved = sqlx::query(
                    "INSERT INTO source_items (source_id, item_key, report_id, manifest_hash, last_version, last_synced_at) \
                     VALUES (?,?,?,?,?,?) ON CONFLICT (source_id, item_key) DO UPDATE SET report_id = excluded.report_id, \
                     manifest_hash = excluded.manifest_hash, last_version = excluded.last_version, last_synced_at = excluded.last_synced_at, \
                     failed_hash = NULL, last_error = NULL",
                )
                .bind(&source.id)
                .bind(&item.key)
                .bind(&report_id)
                .bind(&hash)
                .bind(&version_id)
                .bind(now())
                .execute(&state.db.w)
                .await;
                fail!(saved);
            }
            Err(e) => {
                s.failed += 1;
                let msg = match e.downcast_ref::<ItemError>() {
                    Some(ItemError(m)) => m.clone(),
                    None => short_error(&e),
                };
                // Remember what failed, so it isn't downloaded again until it changes.
                let saved = sqlx::query(
                    "INSERT INTO source_items (source_id, item_key, manifest_hash, failed_hash, last_error, last_synced_at) \
                     VALUES (?,?,'',?,?,?) ON CONFLICT (source_id, item_key) DO UPDATE SET \
                     failed_hash = excluded.failed_hash, last_error = excluded.last_error, last_synced_at = excluded.last_synced_at",
                )
                .bind(&source.id)
                .bind(&item.key)
                .bind(&hash)
                .bind(&msg)
                .bind(now())
                .execute(&state.db.w)
                .await;
                s.log.push(json!({"item": item.key, "outcome": "failed", "detail": msg}));
                fail!(saved);
            }
        }
    }
    if s.waiting > 0 {
        s.log.push(json!({"outcome": "waiting", "detail": format!(
            "{} more changed items wait for the next run.", s.waiting
        )}));
    }
    Ok(s)
}

/// Downloads one item and publishes it. Returns (report id, version id, slug).
async fn import_item(
    state: &AppState,
    source: &Source,
    store: &dyn ObjectStore,
    item: &Item,
) -> anyhow::Result<(String, String, String)> {
    if item.files.len() > MAX_FILES {
        bail!(ItemError(format!("More than {MAX_FILES} files.")));
    }
    let total: u64 = item.files.iter().map(|m| m.size).sum();
    if total > MAX_UPLOAD_BYTES {
        bail!(ItemError("Larger than 250 MB.".into()));
    }
    let work = state.store.temp_path();
    tokio::fs::create_dir_all(&work.0).await?;
    // What the listing said is a promise, not a limit: the store could serve more.
    let mut budget = MAX_UPLOAD_BYTES;

    let (upload_path, kind, manifest) = if source.layout == "file_per_report" {
        let path = work.0.join("report.html");
        download(store, &item.files[0].location, &path, &mut budget).await?;
        (path, Kind::Html, HashMap::new())
    } else {
        let folder = format!("{}/", item.key);
        // The manifest first, so a bad slug fails before anything big is fetched.
        let mut manifest = HashMap::new();
        if let Some(m) = item.files.iter().find(|m| m.location.as_ref().strip_prefix(&folder) == Some(MANIFEST)) {
            let local = work.0.join("manifest");
            let mut small = MAX_MANIFEST_BYTES;
            download(store, &m.location, &local, &mut small)
                .await
                .map_err(|_| ItemError(format!("{MANIFEST} is missing or larger than 64 KB.")))?;
            manifest = parse_manifest(&tokio::fs::read_to_string(&local).await.unwrap_or_default());
        }
        report_for(state, source, item, &manifest).await?;

        let mut files = Vec::new();
        for (n, m) in item.files.iter().enumerate() {
            let rel = m.location.as_ref().strip_prefix(&folder).unwrap_or(m.location.as_ref()).to_string();
            if rel.is_empty() || rel.ends_with('/') || rel == MANIFEST {
                continue;
            }
            let local = work.0.join(format!("f{n}"));
            download(store, &m.location, &local, &mut budget).await?;
            files.push((rel, local));
        }
        // Zip the folder so it goes through exactly the same validation as an
        // upload. File work, so off the async threads.
        let zip_path = work.0.join("item.zip");
        let zp = zip_path.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&zp)?);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (rel, local) in files {
                zip.start_file(&rel, opts)?;
                std::io::copy(&mut std::fs::File::open(&local)?, &mut zip)?;
                std::fs::remove_file(&local)?;
            }
            zip.finish()?;
            Ok(())
        })
        .await??;
        (zip_path, Kind::Zip, manifest)
    };

    let (slug, space_id, new_only) = report_for(state, source, item, &manifest).await?;
    let title = manifest.get("title").cloned().unwrap_or_else(|| item.key.clone());
    let upload_file = TempPath(work.0.join("upload"));
    tokio::fs::rename(&upload_path, &upload_file.0).await?;

    let actor =
        Actor { kind: "source", id: Some(source.id.clone()), label: Some(source.name.clone()), ..Default::default() };
    let p = publish::publish(
        state,
        &actor,
        Target { org_id: &source.org_id, space_id: &space_id, slug: &slug, title: Some(&title), new_only },
        Upload {
            file: upload_file,
            kind,
            filename: Some(item.key.clone()),
            entrypoint: manifest.get("entrypoint").cloned(),
            promote: source.auto_promote,
            notify: None,
        },
    )
    .await
    .map_err(|e| match e {
        AppError::Internal(e) => e,
        AppError::BadRequest(m) => ItemError(m).into(),
        AppError::NotFound => ItemError("not found".into()).into(),
        AppError::TooManyRequests => ItemError("rate limited".into()).into(),
    })?;
    drop(work);
    Ok((p.report_id, p.version_id, slug))
}

/// Where an item publishes: (slug, space id, whether it's a new report). An item that has published before
/// goes to the same report, wherever it has since been moved or renamed. A new
/// item gets a slug from its manifest or name, and may not take over a report
/// that the source didn't create, or that another of its items publishes to.
async fn report_for(
    state: &AppState,
    source: &Source,
    item: &Item,
    manifest: &HashMap<String, String>,
) -> anyhow::Result<(String, String, bool)> {
    let bound: Option<(String, String)> = sqlx::query_as(
        "SELECT r.slug, r.space_id FROM source_items i JOIN reports r ON r.id = i.report_id \
         WHERE i.source_id = ? AND i.item_key = ?",
    )
    .bind(&source.id)
    .bind(&item.key)
    .fetch_optional(&state.db.r)
    .await?;
    if let Some((slug, space)) = bound {
        return Ok((slug, space, false));
    }
    let slug = match manifest.get("slug") {
        Some(s) if crate::web::valid_slug(s) => s.clone(),
        Some(s) => bail!(ItemError(format!("{MANIFEST} names an invalid slug: {s}"))),
        None => {
            slugify(&item.key).ok_or_else(|| ItemError(format!("Can't make a report slug from {:?}.", item.key)))?
        }
    };
    let taken: Option<String> = sqlx::query_scalar(
        "SELECT id FROM reports WHERE space_id = ?1 \
         AND (slug = ?2 OR id = (SELECT report_id FROM report_aliases WHERE space_id = ?1 AND slug = ?2))",
    )
    .bind(&source.space_id)
    .bind(&slug)
    .fetch_optional(&state.db.r)
    .await?;
    if let Some(report_id) = taken {
        let other: Option<String> =
            sqlx::query_scalar("SELECT item_key FROM source_items WHERE source_id = ? AND report_id = ?")
                .bind(&source.id)
                .bind(&report_id)
                .fetch_optional(&state.db.r)
                .await?;
        bail!(ItemError(match other {
            Some(k) => format!(
                "The slug {slug} is already used by the item {k:?}. Give one of them a different slug in {MANIFEST}."
            ),
            None => format!(
                "The slug {slug} belongs to a report this source didn't create. Give the item a different slug in {MANIFEST}."
            ),
        }));
    }
    Ok((slug, source.space_id.clone(), true))
}

/// Downloads one object, stopping if it goes past `budget` bytes, which it
/// reduces by what was read.
async fn download(
    store: &dyn ObjectStore,
    from: &ObjPath,
    to: &std::path::Path,
    budget: &mut u64,
) -> anyhow::Result<()> {
    let mut stream = store.get(from).await?.into_stream();
    let mut out = tokio::fs::File::create(to).await?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let n = chunk.len() as u64;
        if n > *budget {
            bail!(ItemError("Larger than allowed while downloading.".into()));
        }
        *budget -= n;
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    Ok(())
}

/// The `sources` job: runs scheduled syncs that are due.
pub async fn run_due(state: &AppState) -> anyhow::Result<String> {
    let due: Vec<String> = sqlx::query_scalar(
        "SELECT s.id FROM sources s JOIN orgs o ON o.id = s.org_id AND o.status = 'active' \
         WHERE s.disabled_at IS NULL AND s.schedule != 'manual' AND (s.next_sync_at IS NULL OR s.next_sync_at <= ?) \
         ORDER BY s.next_sync_at",
    )
    .bind(now())
    .fetch_all(&state.db.r)
    .await?;
    let mut ran = 0;
    for id in due {
        let Some(source) = load(&state.db.r, &id).await? else { continue };
        let Ok(run_id) = start_run(state, &source, "schedule", None).await else { continue };
        execute_run(state, &source, &run_id).await;
        ran += 1;
    }
    Ok(format!("ran {ran} scheduled syncs"))
}

/// Marks runs left unfinished by a restart as failed, so they don't block new ones.
pub async fn recover(state: &AppState) -> anyhow::Result<()> {
    sqlx::query("UPDATE sync_runs SET finished_at = ?, error = 'interrupted by a restart' WHERE finished_at IS NULL")
        .bind(now())
        .execute(&state.db.w)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Q3 Board Pack.html").as_deref(), Some("q3-board-pack"));
        assert_eq!(slugify("ward_7--safety").as_deref(), Some("ward-7-safety"));
        assert_eq!(slugify("!!").as_deref(), None);
        assert_eq!(slugify("Q3.HTML").as_deref(), Some("q3"));
        assert_eq!(slugify(&"x".repeat(60)).map(|s| s.len()), Some(40));
    }

    #[test]
    fn manifests() {
        let m = parse_manifest("# comment\ntitle: \"Ward 7: safety\"\nslug: ward-7\nother: ignored\n");
        assert_eq!(m.get("title").map(String::as_str), Some("Ward 7: safety"));
        assert_eq!(m.get("slug").map(String::as_str), Some("ward-7"));
        assert!(!m.contains_key("other"));
    }

    #[test]
    fn locations_reject_injection() {
        let base = Location {
            kind: "s3".into(),
            bucket: "reports".into(),
            prefix: "out/".into(),
            region: Some("ap-southeast-2".into()),
            account: None,
            endpoint: None,
        };
        assert!(base.validate(&[]).is_ok());
        for bad in ["evil.com/x", "a", "Reports", "reports#x", "reports@x"] {
            assert!(Location { bucket: bad.into(), ..base.clone() }.validate(&[]).is_err(), "{bad}");
        }
        assert!(Location { prefix: "../x".into(), ..base.clone() }.validate(&[]).is_err());
        assert!(Location { region: Some("x/y".into()), ..base.clone() }.validate(&[]).is_err());
        let ep = Location { endpoint: Some("http://169.254.169.254".into()), ..base.clone() };
        assert!(ep.validate(&[]).is_err(), "unlisted endpoint");
        assert!(ep.validate(&["http://169.254.169.254".into()]).is_ok(), "operator's choice");
    }
}
