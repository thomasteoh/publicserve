//! Publish API and publish tokens. PRD section 7.3.
//!
//! Tokens are `ps_<prefix>_<secret>`. The secret is stored as an HMAC under a key
//! derived from the master key. Tokens publish into one space and never read.

use std::time::Duration;

use axum::Form;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Actor, Event};
use crate::auth::CurrentUser;
use crate::content::ingest::{Kind, MAX_UPLOAD_BYTES};
use crate::content::publish::{self, Target, Upload};
use crate::crypto::{ct_eq, random_alnum};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::perm::org_ctx;
use crate::state::AppState;
use crate::web::upload::read_body;
use crate::web::{CsrfForm, ui};

pub const MAX_TOKEN_DAYS: i64 = 365;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/reports/{slug}/versions",
            post(api_publish).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES as usize + 1024 * 1024)),
        )
        .route("/api/v1/sources/{id}/sync", post(api_sync))
        .route("/o/{org}/tokens", get(tokens_page).post(create_token))
        .route("/o/{org}/tokens/{id}/revoke", post(revoke_token))
}

// --- API ---------------------------------------------------------------------

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::NotFound => ApiError(StatusCode::NOT_FOUND, "not found".into()),
            AppError::BadRequest(m) => ApiError(StatusCode::BAD_REQUEST, m),
            AppError::TooManyRequests => ApiError(StatusCode::TOO_MANY_REQUESTS, "too many requests".into()),
            AppError::Internal(e) => {
                let id = crate::web::current_request_id();
                tracing::error!(error = ?e, request_id = %id, "api internal error");
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("internal error, reference {id}"))
            }
        }
    }
}

fn unauthorised() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "missing, invalid, expired or revoked token".into())
}

struct TokenCtx {
    id: String,
    name: String,
    org_id: String,
    space_id: String,
    scope: String,
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<TokenCtx, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(unauthorised)?;
    let rest = raw.strip_prefix("ps_").ok_or_else(unauthorised)?;
    let (prefix, secret) = rest.split_once('_').ok_or_else(unauthorised)?;
    let row: Option<(String, String, String, String, Vec<u8>, String, i64)> = sqlx::query_as(
        "SELECT t.id, t.name, t.org_id, t.space_id, t.secret_mac, t.scope, t.key_version FROM api_tokens t JOIN orgs o ON o.id = t.org_id \
         WHERE t.prefix = ? AND t.revoked_at IS NULL AND t.expires_at > ? AND o.status = 'active'",
    )
    .bind(prefix)
    .bind(now())
    .fetch_optional(&state.db.r)
    .await
    .map_err(|e| ApiError::from(AppError::from(e)))?;
    let (id, name, org_id, space_id, mac, scope, version) = row.ok_or_else(unauthorised)?;
    let expected = state.keys.token_mac_for(version, secret).ok_or_else(unauthorised)?;
    if !ct_eq(&mac, &expected) {
        return Err(unauthorised());
    }
    Ok(TokenCtx { id, name, org_id, space_id, scope })
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
}

/// A free-text header such as a title. `<name>-Encoded`, percent-encoded UTF-8,
/// wins if present; otherwise the raw header, taken as UTF-8 (which is what
/// curl and most clients send for non-ASCII text). Anything undecodable is an
/// error rather than silently dropped.
fn text_header(headers: &HeaderMap, name: &str) -> AppResult<Option<String>> {
    let encoded = format!("{name}-encoded");
    let text = if let Some(v) = headers.get(encoded.as_str()) {
        percent_decode(v.as_bytes())
            .ok_or_else(|| AppError::BadRequest(format!("{encoded} isn't percent-encoded UTF-8.")))?
    } else if let Some(v) = headers.get(name) {
        String::from_utf8(v.as_bytes().to_vec())
            .map_err(|_| AppError::BadRequest(format!("{name} isn't UTF-8. Send {encoded} percent-encoded instead.")))?
    } else {
        return Ok(None);
    };
    let text = text.trim();
    Ok((!text.is_empty()).then(|| text.to_string()))
}

fn percent_decode(raw: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            let hex = std::str::from_utf8(raw.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

async fn api_publish(
    State(state): State<AppState>,
    client: Client,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let token = authenticate(&state, &headers).await?;
    if token.scope != "publish" {
        return Err(ApiError(StatusCode::FORBIDDEN, "this token can trigger syncs, not publish".into()));
    }
    if !state.limiter.allow(&format!("api:{}", token.id), 60, Duration::from_secs(60)) {
        return Err(AppError::TooManyRequests.into());
    }
    let kind = match header_str(&headers, "content-type").map(|c| c.split(';').next().unwrap_or("").trim()) {
        Some("text/html") => Kind::Html,
        Some("application/zip") => Kind::Zip,
        _ => {
            return Err(ApiError(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be text/html or application/zip".into(),
            ));
        }
    };
    let file = read_body(&state, body).await?;
    let actor = Actor {
        kind: "token",
        id: Some(token.id.clone()),
        label: Some(token.name.clone()),
        ip: client.audit_ip.clone(),
        user_agent: client.user_agent.clone(),
    };
    let promote = matches!(header_str(&headers, "x-publicserve-promote"), Some("true" | "1" | "yes"));
    let title = text_header(&headers, "x-publicserve-title")?;
    let entrypoint = text_header(&headers, "x-publicserve-entrypoint")?;
    let message = text_header(&headers, "x-publicserve-message")?;
    let p = publish::publish(
        &state,
        &actor,
        Target {
            org_id: &token.org_id,
            space_id: &token.space_id,
            slug: &slug,
            title: title.as_deref(),
            new_only: false,
        },
        Upload {
            file,
            kind,
            filename: None,
            entrypoint,
            promote,
            notify: matches!(header_str(&headers, "x-publicserve-notify"), Some("true" | "1" | "yes"))
                .then(|| message.unwrap_or_default().chars().take(1000).collect()),
        },
    )
    .await?;
    sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
        .bind(now())
        .bind(&token.id)
        .execute(&state.db.w)
        .await
        .map_err(|e| ApiError::from(AppError::from(e)))?;
    let (org_slug, space_slug, report_slug): (String, String, String) = sqlx::query_as(
        "SELECT o.slug, s.slug, r.slug FROM reports r JOIN spaces s ON s.id = r.space_id JOIN orgs o ON o.id = r.org_id WHERE r.id = ?",
    )
    .bind(&p.report_id)
    .fetch_one(&state.db.r)
    .await
    .map_err(|e| ApiError::from(AppError::from(e)))?;
    let mut body = serde_json::to_value(&p).map_err(|e| ApiError::from(AppError::from(e)))?;
    body["url"] = json!(state.cfg.url(&format!("/o/{org_slug}/s/{space_slug}/r/{report_slug}?v={}", p.version_id)));
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

// --- Token management --------------------------------------------------------

async fn tokens_page(State(state): State<AppState>, user: CurrentUser, Path(org): Path<String>) -> AppResult<Markup> {
    let o = org_ctx(&state.db.r, &user.id, &org).await?;
    o.require_admin()?;
    render_tokens(&state, &user, &o, None).await
}

async fn render_tokens(
    state: &AppState,
    user: &CurrentUser,
    o: &crate::perm::OrgCtx,
    fresh: Option<(String, String)>,
) -> AppResult<Markup> {
    let tokens: Vec<(String, String, String, String, i64, i64, Option<i64>, Option<i64>, String)> = sqlx::query_as(
        "SELECT t.id, t.name, t.prefix, s.name, t.created_at, t.expires_at, t.last_used_at, t.revoked_at, t.scope \
         FROM api_tokens t JOIN spaces s ON s.id = t.space_id WHERE t.org_id = ? ORDER BY t.created_at DESC",
    )
    .bind(&o.id)
    .fetch_all(&state.db.r)
    .await?;
    let spaces: Vec<(String, String)> = sqlx::query_as("SELECT id, name FROM spaces WHERE org_id = ? ORDER BY name")
        .bind(&o.id)
        .fetch_all(&state.db.r)
        .await?;
    let t = now();
    let api = state.cfg.url("/api/v1/reports/<slug>/versions");

    Ok(ui::page(
        "Publish tokens",
        Some(user),
        html! {
            div.crumbs { a href={ "/o/" (o.slug) } { (o.name) } " / tokens" }
            h1 { "API tokens" }
            @if let Some((name, raw)) = &fresh {
                div.notice {
                    p { "Token " strong { (name) } " created. Copy it now; it won't be shown again." }
                    pre { (raw) }
                    p { "Publish from CI:" }
                    pre { "curl -fsS -X POST " (api.replace("<slug>", "my-report")) " \\\n  -H 'Authorization: Bearer " (raw) "' \\\n  -H 'Content-Type: text/html' \\\n  -H 'X-PublicServe-Title: My report' \\\n  -H 'X-PublicServe-Promote: true' \\\n  --data-binary @report.html" }
                }
            }
            p.muted { "Tokens publish into one space and can't read anything. Each one expires." }
            @if !tokens.is_empty() {
                table {
                    tr { th { "Name" } th { "Prefix" } th { "Space" } th { "Expires" } th { "Last used" } th { "" } }
                    @for (id, name, prefix, space, _created, expires, last, revoked, scope) in &tokens {
                        tr {
                            td { (name) " " span.badge { @if scope == "sync" { "syncs" } @else { "publishes" } } }
                            td { code { "ps_" (prefix) "_…" } }
                            td { (space) }
                            td { (ui::fmt_time(*expires)) }
                            td { (last.map(ui::fmt_time).unwrap_or_else(|| "never".into())) }
                            td.actions {
                                @if revoked.is_some() { span.badge { "revoked" } }
                                @else if *expires <= t { span.badge { "expired" } }
                                @else {
                                    form method="post" action={ "/o/" (o.slug) "/tokens/" (id) "/revoke" } {
                                        (ui::csrf(user))
                                        button.danger type="submit" { "Revoke" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if spaces.is_empty() {
                p { "Create a space first." }
            } @else {
                div.card {
                    h2 { "New token" }
                    form.inline method="post" action={ "/o/" (o.slug) "/tokens" } {
                        (ui::csrf(user))
                        label { "Name" input type="text" name="name" required maxlength="80" placeholder="github-actions"; }
                        label { "Space" select name="space_id" { @for (id, name) in &spaces { option value=(id) { (name) } } } }
                        label { "Days valid" input type="number" name="days" value="90" min="1" max=(MAX_TOKEN_DAYS); }
                    label { "Can" select name="scope" { option value="publish" { "publish reports" } option value="sync" { "trigger source syncs" } } }
                        button type="submit" { "Create" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct NewToken {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    space_id: String,
    days: i64,
    scope: Option<String>,
}

async fn create_token(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(org): Path<String>,
    Form(f): Form<NewToken>,
) -> AppResult<Markup> {
    let o = org_ctx(&state.db.r, &user.id, &org).await?;
    o.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(bad("Name the token, up to 80 characters."));
    }
    if !(1..=MAX_TOKEN_DAYS).contains(&f.days) {
        return Err(bad(format!("Tokens last between 1 and {MAX_TOKEN_DAYS} days.")));
    }
    let space_ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM spaces WHERE id = ? AND org_id = ?)")
        .bind(&f.space_id)
        .bind(&o.id)
        .fetch_one(&state.db.r)
        .await?;
    if !space_ok {
        return Err(AppError::NotFound);
    }
    let scope = f.scope.as_deref().unwrap_or("publish");
    if !matches!(scope, "publish" | "sync") {
        return Err(bad("Unknown token type."));
    }
    let prefix = random_alnum(8);
    let secret = random_alnum(32);
    let id = new_id();
    let t = now();
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO api_tokens (id, org_id, space_id, name, prefix, secret_mac, created_by, created_at, expires_at, scope, key_version) \
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&o.id)
    .bind(&f.space_id)
    .bind(name)
    .bind(&prefix)
    .bind(state.keys.token_mac(&secret))
    .bind(&user.id)
    .bind(t)
    .bind(t + f.days * 86400)
    .bind(scope)
    .bind(state.keys.version)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&o.id, "token.created")
            .target("token", &id)
            .detail(json!({"name": name, "space": f.space_id, "days": f.days, "prefix": prefix, "scope": scope})),
    )
    .await?;
    tx.commit().await?;
    render_tokens(&state, &user, &o, Some((name.to_string(), format!("ps_{prefix}_{secret}")))).await
}

async fn revoke_token(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let o = org_ctx(&state.db.r, &user.id, &org).await?;
    o.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(&id)
        .bind(&o.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    audit::append(&mut tx, &state.keys, &user.actor(&client), Event::ok(&o.id, "token.revoked").target("token", &id))
        .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/tokens", o.slug)).into_response())
}

/// Triggers a sync of a source in the token's space. Returns at once with the run id.
async fn api_sync(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = authenticate(&state, &headers).await?;
    if token.scope != "sync" {
        return Err(ApiError(StatusCode::FORBIDDEN, "this token can publish, not trigger syncs".into()));
    }
    if !state.limiter.allow(&format!("api-sync:{}", token.id), 12, Duration::from_secs(3600)) {
        return Err(AppError::TooManyRequests.into());
    }
    let source = crate::sources::load(&state.db.r, &id)
        .await
        .map_err(|e| ApiError::from(AppError::from(e)))?
        .filter(|s| s.space_id == token.space_id && s.org_id == token.org_id && s.disabled_at.is_none())
        .ok_or_else(|| ApiError::from(AppError::NotFound))?;
    let run_id = crate::sources::start_run(&state, &source, "api", Some(&token.id)).await.map_err(|e| match e {
        AppError::BadRequest(m) => ApiError(StatusCode::CONFLICT, m),
        other => ApiError::from(other),
    })?;
    sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
        .bind(now())
        .bind(&token.id)
        .execute(&state.db.w)
        .await
        .map_err(|e| ApiError::from(AppError::from(e)))?;
    let st = state.clone();
    let rid = run_id.clone();
    tokio::spawn(async move {
        crate::sources::execute_run(&st, &source, &rid).await;
    });
    Ok((StatusCode::ACCEPTED, Json(json!({"run_id": run_id}))).into_response())
}
