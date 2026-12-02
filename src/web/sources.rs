//! Org admin pages for pull sources. Build plan phase 6.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Event};
use crate::auth::CurrentUser;
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::perm::{OrgCtx, org_ctx};
use crate::sources::{self, Credentials, Location, Source};
use crate::state::AppState;
use crate::web::{CsrfForm, ui};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/o/{org}/sources", get(list).post(create))
        .route("/o/{org}/sources/{id}", get(detail))
        .route("/o/{org}/sources/{id}/sync", post(sync_now))
        .route("/o/{org}/sources/{id}/test", post(test))
        .route("/o/{org}/sources/{id}/settings", post(settings))
        .route("/o/{org}/sources/{id}/credentials", post(credentials))
        .route("/o/{org}/sources/{id}/delete", post(delete))
}

async fn admin(state: &AppState, user: &CurrentUser, slug: &str) -> AppResult<OrgCtx> {
    let org = org_ctx(&state.db.r, &user.id, slug).await?;
    org.require_admin()?;
    Ok(org)
}

async fn source_in(state: &AppState, org: &OrgCtx, id: &str) -> AppResult<Source> {
    sources::load(&state.db.r, id).await?.filter(|s| s.org_id == org.id).ok_or(AppError::NotFound)
}

fn schedule_label(s: &str) -> &'static str {
    match s {
        "hourly" => "every hour",
        "daily" => "every day",
        _ => "when asked",
    }
}

async fn list(State(state): State<AppState>, user: CurrentUser, Path(slug): Path<String>) -> AppResult<Markup> {
    let org = admin(&state, &user, &slug).await?;
    let rows: Vec<(String, String, String, String, String, String, Option<i64>, Option<i64>, Option<String>, i64)> =
        sqlx::query_as(
            "SELECT s.id, s.name, sp.name, s.kind, s.bucket, s.schedule, s.disabled_at, \
           (SELECT MAX(started_at) FROM sync_runs r WHERE r.source_id = s.id), \
           (SELECT error FROM sync_runs r WHERE r.source_id = s.id ORDER BY started_at DESC LIMIT 1), \
           (SELECT COUNT(*) FROM source_items i WHERE i.source_id = s.id) \
         FROM sources s JOIN spaces sp ON sp.id = s.space_id WHERE s.org_id = ? ORDER BY s.name",
        )
        .bind(&org.id)
        .fetch_all(&state.db.r)
        .await?;
    let spaces: Vec<(String, String)> = sqlx::query_as("SELECT id, name FROM spaces WHERE org_id = ? ORDER BY name")
        .bind(&org.id)
        .fetch_all(&state.db.r)
        .await?;
    let endpoints = &state.cfg.source_endpoints;

    Ok(ui::page(
        "Sources",
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (org.slug) } { (org.name) } " / sources" }
            h1 { "Sources" }
            p.muted {
                "A source imports reports from a folder in Amazon S3 or Azure storage, so pipelines that already write there don't need changing. "
                "Each report goes through the same checks as an upload. Reports are copied in; PublicServe never serves from your bucket."
            }
            @if !rows.is_empty() {
                table {
                    tr { th { "Source" } th { "Into space" } th { "Syncs" } th { "Reports" } th { "Last run" } }
                    @for (id, name, space, kind, bucket, schedule, disabled, last, error, items) in &rows {
                        tr {
                            td { a href={ "/o/" (org.slug) "/sources/" (id) } { (name) } br; span.muted { (if kind == "s3" { "S3 " } else { "Azure " }) (bucket) } }
                            td { (space) }
                            td { @if disabled.is_some() { span.badge { "paused" } } @else { (schedule_label(schedule)) } }
                            td { (items) }
                            td {
                                @match last {
                                    None => span.muted { "never" },
                                    Some(t) => {
                                        (ui::fmt_time(*t)) " "
                                        @if error.is_some() { span.badge.warn { "failed" } } @else { span.badge.ok { "ok" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if spaces.is_empty() {
                p { "Create a space first. A source imports into one space." }
            } @else {
                div.card {
                    h2 { "Add a source" }
                    p.muted { "PublicServe checks the connection before saving. Use keys that can only list and read this location." }
                    form.stack method="post" action={ "/o/" (org.slug) "/sources" } {
                        (ui::csrf(&user))
                        label { "Name" } input type="text" name="name" required maxlength="80" placeholder="Finance pipeline output";
                        label { "Import into space" } select name="space_id" { @for (id, n) in &spaces { option value=(id) { (n) } } }
                        label { "Storage" } select name="kind" { option value="s3" { "Amazon S3 or S3-compatible" } option value="azure" { "Azure Blob storage" } }
                        label { "Bucket (S3) or container (Azure)" } input type="text" name="bucket" required maxlength="63";
                        label { "Folder inside it (optional)" } input type="text" name="prefix" maxlength="512" placeholder="reports/published";
                        label { "How reports are laid out" }
                        select name="layout" {
                            option value="folder_per_report" { "One folder per report (a rendered site, or one HTML file in its own folder)" }
                            option value="file_per_report" { "One HTML file per report, all in the same folder" }
                        }
                        label { "Check for changes" }
                        select name="schedule" { option value="manual" { "Only when asked" } option value="hourly" { "Every hour" } option value="daily" { "Every day" } }
                        label { input type="checkbox" name="auto_promote" value="1" checked; " Make updated reports current straight away (untick to import as drafts)" }
                        @if !endpoints.is_empty() {
                            label { "Endpoint" }
                            select name="endpoint" {
                                option value="" { "AWS or Azure public endpoint" }
                                @for e in endpoints { option value=(e) { (e) } }
                            }
                        }
                        h2 { "For S3" }
                        label { "Region" } input type="text" name="region" placeholder="ap-southeast-2";
                        label { "Access key ID" } input type="text" name="access_key_id" autocomplete="off";
                        label { "Secret access key" } input type="password" name="secret_access_key" autocomplete="off";
                        label { "Session token (only for temporary keys)" } input type="password" name="session_token" autocomplete="off";
                        h2 { "For Azure" }
                        label { "Storage account name" } input type="text" name="account" autocomplete="off";
                        label { "Account key, or leave blank and use a SAS token" } input type="password" name="azure_key" autocomplete="off";
                        label { "SAS token with read and list permission" } input type="password" name="azure_sas" autocomplete="off";
                        button type="submit" { "Test and save" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct SourceForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    space_id: String,
    kind: String,
    bucket: String,
    #[serde(default)]
    prefix: String,
    layout: String,
    schedule: String,
    auto_promote: Option<String>,
    endpoint: Option<String>,
    region: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    account: Option<String>,
    azure_key: Option<String>,
    azure_sas: Option<String>,
}

fn opt(v: &Option<String>) -> Option<String> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

struct CredForm<'a> {
    kind: &'a str,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    azure_key: Option<String>,
    azure_sas: Option<String>,
}

fn credentials_from(f: CredForm) -> AppResult<Credentials> {
    match f.kind {
        "s3" => match (f.access_key_id, f.secret_access_key) {
            (Some(access_key_id), Some(secret_access_key)) => {
                Ok(Credentials::S3 { access_key_id, secret_access_key, session_token: f.session_token })
            }
            _ => Err(bad(
                "Give an access key ID and secret access key. Sources never use the server's own cloud identity.",
            )),
        },
        "azure" => match (f.azure_key, f.azure_sas) {
            (Some(access_key), None) => Ok(Credentials::AzureKey { access_key }),
            (None, Some(sas)) => Ok(Credentials::AzureSas { sas }),
            (Some(_), Some(_)) => Err(bad("Give either an account key or a SAS token, not both.")),
            (None, None) => Err(bad("Give an account key or a SAS token.")),
        },
        _ => Err(bad("Choose S3 or Azure.")),
    }
}

async fn create(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<SourceForm>,
) -> AppResult<Response> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(bad("Name the source, up to 80 characters."));
    }
    if !matches!(f.layout.as_str(), "folder_per_report" | "file_per_report")
        || !matches!(f.schedule.as_str(), "manual" | "hourly" | "daily")
    {
        return Err(bad("Unknown layout or schedule."));
    }
    let space_ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM spaces WHERE id = ? AND org_id = ?)")
        .bind(&f.space_id)
        .bind(&org.id)
        .fetch_one(&state.db.r)
        .await?;
    if !space_ok {
        return Err(AppError::NotFound);
    }
    let loc = Location {
        kind: f.kind.clone(),
        bucket: f.bucket.trim().to_string(),
        prefix: f.prefix.trim().trim_matches('/').to_string(),
        region: if f.kind == "s3" { opt(&f.region) } else { None },
        account: if f.kind == "azure" { opt(&f.account).map(|a| a.to_lowercase()) } else { None },
        endpoint: opt(&f.endpoint),
    };
    loc.validate(&state.cfg.source_endpoints).map_err(AppError::BadRequest)?;
    let creds = credentials_from(CredForm {
        kind: &f.kind,
        access_key_id: opt(&f.access_key_id),
        secret_access_key: opt(&f.secret_access_key),
        session_token: opt(&f.session_token),
        azure_key: opt(&f.azure_key),
        azure_sas: opt(&f.azure_sas),
    })?;
    let found = sources::test_connection(&loc, &creds, &f.layout).await.map_err(AppError::BadRequest)?;

    let id = new_id();
    let sealed = sources::seal_credentials(&state, &org.id, &id, &creds).await?;
    let mut tx = state.db.w.begin().await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sources WHERE org_id = ? AND name = ?)")
        .bind(&org.id)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(bad("There's already a source with that name."));
    }
    sqlx::query(
        "INSERT INTO sources (id, org_id, space_id, name, kind, bucket, prefix, region, account, endpoint, credential_ct, \
         layout, auto_promote, schedule, next_sync_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&org.id)
    .bind(&f.space_id)
    .bind(name)
    .bind(&loc.kind)
    .bind(&loc.bucket)
    .bind(&loc.prefix)
    .bind(&loc.region)
    .bind(&loc.account)
    .bind(&loc.endpoint)
    .bind(sealed)
    .bind(&f.layout)
    .bind(f.auto_promote.is_some())
    .bind(&f.schedule)
    .bind((f.schedule != "manual").then(now))
    .bind(&user.id)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "source.created").target("source", &id).detail(json!({
            "name": name, "location": loc.describe(), "space": f.space_id, "layout": f.layout,
            "schedule": f.schedule, "auto_promote": f.auto_promote.is_some(), "test": found,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/sources/{id}", org.slug)).into_response())
}

async fn detail(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((slug, id)): Path<(String, String)>,
) -> AppResult<Markup> {
    let org = admin(&state, &user, &slug).await?;
    let s = source_in(&state, &org, &id).await?;
    let space: (String, String) =
        sqlx::query_as("SELECT slug, name FROM spaces WHERE id = ?").bind(&s.space_id).fetch_one(&state.db.r).await?;
    let runs: Vec<(String, String, i64, Option<i64>, i64, i64, i64, i64, Option<String>, String)> = sqlx::query_as(
        "SELECT id, trigger, started_at, finished_at, seen, published, unchanged, failed, error, items_log \
         FROM sync_runs WHERE source_id = ? ORDER BY started_at DESC LIMIT 20",
    )
    .bind(&s.id)
    .fetch_all(&state.db.r)
    .await?;
    #[derive(sqlx::FromRow)]
    struct ItemRow {
        item_key: String,
        report_slug: Option<String>,
        title: Option<String>,
        space_slug: Option<String>,
        last_synced_at: i64,
        last_error: Option<String>,
    }
    let items: Vec<ItemRow> = sqlx::query_as(
        "SELECT i.item_key, r.slug AS report_slug, r.title, sp.slug AS space_slug, i.last_synced_at, i.last_error \
         FROM source_items i LEFT JOIN reports r ON r.id = i.report_id LEFT JOIN spaces sp ON sp.id = r.space_id \
         WHERE i.source_id = ? ORDER BY i.item_key",
    )
    .bind(&s.id)
    .fetch_all(&state.db.r)
    .await?;
    let loc = s.location();
    let running = runs.first().is_some_and(|r| r.3.is_none());
    let base = format!("/o/{}/sources/{}", org.slug, s.id);

    Ok(ui::page(
        &s.name,
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (org.slug) } { (org.name) } " / " a href={ "/o/" (org.slug) "/sources" } { "sources" } " / " (s.name) }
            h1 { (s.name) " " @if s.disabled_at.is_some() { span.badge { "paused" } } }
            div.card {
                p { "Imports from " code { (loc.describe()) } @if let Some(e) = &s.endpoint { " via " code { (e) } } " into " a href={ "/o/" (org.slug) "/s/" (space.0) } { (space.1) } "." }
                p.muted {
                    (if s.layout == "file_per_report" { "One HTML file per report. " } else { "One folder per report. " })
                    "Checks for changes " (schedule_label(&s.schedule)) ". "
                    (if s.auto_promote { "Updates become current straight away." } else { "Updates arrive as drafts." })
                    " Credentials are stored encrypted and never shown."
                }
                div.inline-forms {
                    form method="post" action={ (base) "/sync" } {
                        (ui::csrf(&user))
                        button type="submit" disabled[running || s.disabled_at.is_some()] { @if running { "Sync running…" } @else { "Sync now" } }
                    }
                    form method="post" action={ (base) "/test" } {
                        (ui::csrf(&user))
                        button.secondary type="submit" { "Test connection" }
                    }
                }
            }
            h2 { "Recent runs" }
            @if runs.is_empty() { p.muted { "No runs yet." } } @else {
                table {
                    tr { th { "Started" } th { "How" } th { "Found" } th { "Imported" } th { "Unchanged" } th { "Failed" } th { "" } }
                    @for (_rid, trigger, started, finished, seen, published, unchanged, failed, error, log) in &runs {
                        tr {
                            td { (ui::fmt_time(*started)) }
                            td { (trigger) }
                            td { (seen) } td { (published) } td { (unchanged) } td { (failed) }
                            td {
                                @if finished.is_none() { span.badge { "running" } }
                                @else if let Some(e) = error { span.badge.warn { "failed" } " " span.muted { (e) } }
                                @else if *failed > 0 { span.badge.warn { "some failed" } }
                                @else { span.badge.ok { "ok" } }
                                @if log != "[]" {
                                    details { summary { "items" } code { (log) } }
                                }
                            }
                        }
                    }
                }
            }
            h2 { "Reports from this source" }
            @if items.is_empty() { p.muted { "None yet." } } @else {
                table {
                    tr { th { "Item" } th { "Report" } th { "Last checked" } }
                    @for i in &items {
                        tr {
                            td { code { (i.item_key) } }
                            td {
                                @if let (Some(r), Some(t), Some(sp)) = (&i.report_slug, &i.title, &i.space_slug) {
                                    a href={ "/o/" (org.slug) "/s/" (sp) "/r/" (r) } { (t) }
                                }
                                @if let Some(e) = &i.last_error {
                                    " " span.badge.warn { "failing" } " " span.muted { (e) " It's tried again when the item changes." }
                                }
                            }
                            td { (ui::fmt_time(i.last_synced_at)) }
                        }
                    }
                }
            }
            h2 { "Settings" }
            div.card {
                form.inline method="post" action={ (base) "/settings" } {
                    (ui::csrf(&user))
                    label { "Check for changes" select name="schedule" {
                        @for (v, l) in [("manual", "Only when asked"), ("hourly", "Every hour"), ("daily", "Every day")] { option value=(v) selected[s.schedule == v] { (l) } }
                    } }
                    label { "Make updates current" input type="checkbox" name="auto_promote" value="1" checked[s.auto_promote]; }
                    label { "Paused" input type="checkbox" name="paused" value="1" checked[s.disabled_at.is_some()]; }
                    button.secondary type="submit" { "Save" }
                }
                form.stack method="post" action={ (base) "/credentials" } {
                    (ui::csrf(&user))
                    h2 { "Replace credentials" }
                    @if s.kind == "s3" {
                        label { "Access key ID" } input type="text" name="access_key_id" autocomplete="off";
                        label { "Secret access key" } input type="password" name="secret_access_key" autocomplete="off";
                        label { "Session token (optional)" } input type="password" name="session_token" autocomplete="off";
                    } @else {
                        label { "Account key" } input type="password" name="azure_key" autocomplete="off";
                        label { "or SAS token" } input type="password" name="azure_sas" autocomplete="off";
                    }
                    button.secondary type="submit" { "Test and replace" }
                }
                form method="post" action={ (base) "/delete" } {
                    (ui::csrf(&user))
                    button.danger type="submit" { "Delete source" }
                    span.muted { " Reports it imported stay where they are." }
                }
            }
        },
    ))
}

async fn sync_now(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((slug, id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let s = source_in(&state, &org, &id).await?;
    if s.disabled_at.is_some() {
        return Err(bad("This source is paused."));
    }
    let run_id = sources::start_run(&state, &s, "manual", Some(&user.id)).await?;
    let st = state.clone();
    tokio::spawn(async move {
        sources::execute_run(&st, &s, &run_id).await;
    });
    Ok(Redirect::to(&format!("/o/{}/sources/{id}", org.slug)).into_response())
}

async fn test(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((slug, id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Markup> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let s = source_in(&state, &org, &id).await?;
    let creds = sources::open_credentials(&state, &s).await?;
    let outcome = sources::test_connection(&s.location(), &creds, &s.layout).await;
    Ok(ui::page(
        "Test connection",
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (org.slug) "/sources/" (s.id) } { (s.name) } " / test" }
            h1 { "Test connection" }
            @match &outcome {
                Ok(m) => div.notice { (m) },
                Err(m) => div.notice.warn { (m) },
            }
            p { a href={ "/o/" (org.slug) "/sources/" (s.id) } { "Back to the source" } }
        },
    ))
}

#[derive(Deserialize)]
struct SettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    schedule: String,
    auto_promote: Option<String>,
    paused: Option<String>,
}

async fn settings(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((slug, id)): Path<(String, String)>,
    Form(f): Form<SettingsForm>,
) -> AppResult<Response> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let s = source_in(&state, &org, &id).await?;
    if !matches!(f.schedule.as_str(), "manual" | "hourly" | "daily") {
        return Err(bad("Unknown schedule."));
    }
    let paused = f.paused.is_some();
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE sources SET schedule = ?, auto_promote = ?, disabled_at = ?, next_sync_at = ? WHERE id = ?")
        .bind(&f.schedule)
        .bind(f.auto_promote.is_some())
        .bind(if paused { s.disabled_at.or(Some(now())) } else { None })
        .bind((f.schedule != "manual").then(now))
        .bind(&s.id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "source.updated").target("source", &s.id).detail(json!({
            "schedule": f.schedule, "auto_promote": f.auto_promote.is_some(), "paused": paused,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/sources/{id}", org.slug)).into_response())
}

#[derive(Deserialize)]
struct CredsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    azure_key: Option<String>,
    azure_sas: Option<String>,
}

async fn credentials(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((slug, id)): Path<(String, String)>,
    Form(f): Form<CredsForm>,
) -> AppResult<Response> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let s = source_in(&state, &org, &id).await?;
    let creds = credentials_from(CredForm {
        kind: &s.kind,
        access_key_id: opt(&f.access_key_id),
        secret_access_key: opt(&f.secret_access_key),
        session_token: opt(&f.session_token),
        azure_key: opt(&f.azure_key),
        azure_sas: opt(&f.azure_sas),
    })?;
    sources::test_connection(&s.location(), &creds, &s.layout).await.map_err(AppError::BadRequest)?;
    let sealed = sources::seal_credentials(&state, &org.id, &s.id, &creds).await?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE sources SET credential_ct = ? WHERE id = ?").bind(sealed).bind(&s.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "source.credentials_replaced").target("source", &s.id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/sources/{id}", org.slug)).into_response())
}

async fn delete(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((slug, id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let org = admin(&state, &user, &slug).await?;
    user.check_csrf(&f.csrf)?;
    let s = source_in(&state, &org, &id).await?;
    let mut tx = state.db.w.begin().await?;
    let running: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sync_runs WHERE source_id = ? AND finished_at IS NULL)")
            .bind(&s.id)
            .fetch_one(&mut *tx)
            .await?;
    if running {
        return Err(bad("Wait for the running sync to finish."));
    }
    sqlx::query("DELETE FROM sources WHERE id = ?").bind(&s.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "source.deleted")
            .target("source", &s.id)
            .detail(json!({"name": s.name, "location": s.location().describe()})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/sources", org.slug)).into_response())
}
