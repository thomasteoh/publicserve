//! HTTP routing and cross-cutting middleware.

pub mod api;
pub mod home;
pub mod login;
pub mod mfa;
pub mod notify;
pub mod org;
pub mod platform;
pub mod search;
pub mod serve;
pub mod share;
pub mod sources;
pub mod space;
pub mod ui;
pub mod upload;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

fn app_csp(state: &AppState) -> String {
    let frames = state.cfg.content_origin.as_deref().unwrap_or("");
    format!(
        "default-src 'none'; style-src 'self'; img-src 'self' data:; frame-src 'self' {frames}; \
         form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/static/app.css", get(css))
        .route("/login", get(login::form).post(login::request))
        .route("/auth/verify", get(login::confirm).post(login::verify))
        .route("/logout", post(login::logout))
        .route("/auth/oidc/{id}", get(login::oidc_start))
        .route("/auth/oidc/{id}/callback", get(login::oidc_callback))
        .route("/", get(home::index))
        .route("/account", get(home::account))
        .route("/account/sessions/{id}/revoke", post(home::revoke_session))
        .route("/account/name", post(home::set_name))
        .route("/account/export.json", get(home::export))
        .route("/account/delete", post(home::delete_account))
        .route("/account/link/{id}", post(login::oidc_link))
        .route("/account/identities/{provider}/unlink", post(home::unlink_identity))
        .merge(platform::routes())
        .merge(org::routes())
        .merge(space::routes())
        .merge(serve::routes())
        .merge(api::routes())
        .merge(share::routes())
        .merge(notify::routes())
        .merge(sources::routes())
        .merge(search::routes())
        .merge(mfa::routes())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), origin_check))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), split_hosts))
        .layer(middleware::from_fn(request_id))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

tokio::task_local! {
    /// The current request's id, shown on error pages and attached to every log line.
    pub static REQUEST_ID: String;
}

pub fn current_request_id() -> String {
    REQUEST_ID.try_with(|id| id.clone()).unwrap_or_else(|_| crate::db::new_id())
}

async fn request_id(req: Request, next: Next) -> Response {
    use tracing::Instrument;
    let id = crate::db::new_id();
    let span = tracing::info_span!("request", id = %id, method = %req.method(), path = %req.uri().path());
    let mut res = REQUEST_ID.scope(id.clone(), next.run(req).instrument(span)).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert("x-request-id", v);
    }
    res
}

async fn healthz(State(state): State<AppState>) -> Response {
    // The scheduler looks for work at least once a minute. If it hasn't for five,
    // something is wedged and a restart is the fix.
    if state.jobs.stalled_for().is_some_and(|s| s > 300) {
        tracing::error!("health check failed: the job scheduler has stopped");
        return (StatusCode::SERVICE_UNAVAILABLE, "job scheduler stopped").into_response();
    }
    match sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&state.db.r).await {
        Ok(_) => (StatusCode::OK, "ok").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "health check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

async fn css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, "public, max-age=3600")],
        include_str!("../../static/app.css"),
    )
        .into_response()
}

/// Cookie-authenticated state changes must come from our own pages. Bearer-token
/// API routes carry no cookies, so they're exempt.
async fn origin_check(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if safe || req.uri().path().starts_with("/api/") {
        return next.run(req).await;
    }
    let base = state.cfg.base_origin.as_str();
    let headers = req.headers();
    let ok = match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => origin == base,
        None => headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|r| r == base || r.starts_with(&format!("{base}/"))),
    };
    if ok { next.run(req).await } else { (StatusCode::FORBIDDEN, "Cross-origin request refused").into_response() }
}

/// With a separate content origin, report content is served only there and app
/// pages only on the app origin. Each host answers 404 for the other's paths.
async fn split_hosts(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(content) = state.cfg.content_origin.as_deref() else { return next.run(req).await };
    let path = req.uri().path();
    let is_content_path = path.starts_with("/c/");
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let on_content_host = authority(content).is_some_and(|a| a == host);
    let allowed = path == "/healthz" || is_content_path == on_content_host;
    if allowed { next.run(req).await } else { (StatusCode::NOT_FOUND, "Not found").into_response() }
}

/// `host[:port]` of an origin, as a browser would send it in the Host header.
fn authority(origin: &str) -> Option<String> {
    let u: url::Url = origin.parse().ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// Default headers for app pages. Content responses set their own CSP first.
async fn security_headers(State(state): State<AppState>, req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        if let Ok(v) = HeaderValue::from_str(&app_csp(&state)) {
            h.insert(header::CONTENT_SECURITY_POLICY, v);
        }
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    }
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.entry("permissions-policy")
        .or_insert(HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"));
    h.entry("cross-origin-opener-policy").or_insert(HeaderValue::from_static("same-origin"));
    if state.cfg.secure_cookies() {
        h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

#[derive(Deserialize)]
pub struct BeforeQuery {
    pub before: Option<i64>,
    /// A fingerprint to check, from a digest email: event number and fingerprint.
    pub check_seq: Option<i64>,
    pub check_fp: Option<String>,
}

impl BeforeQuery {
    /// Checks the fingerprint in the query, if there is one, against `chain`.
    pub async fn fingerprint_result(&self, pool: &sqlx::SqlitePool, chain: &str) -> sqlx::Result<Option<(i64, bool)>> {
        match (self.check_seq, self.check_fp.as_deref()) {
            (Some(seq), Some(fp)) => Ok(Some((seq, crate::audit::check_fingerprint(pool, chain, seq, fp).await?))),
            _ => Ok(None),
        }
    }
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(rename = "_csrf")]
    pub csrf: String,
}

pub fn valid_slug(s: &str) -> bool {
    let len = s.len();
    (2..=40).contains(&len)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}
