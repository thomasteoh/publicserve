//! Report content behind capability URLs. PRD sections 8.2 and 8.3.

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::audit::{self, Actor, Event};
use crate::content::ingest::is_html;
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::net::Client;
use crate::perm::readable_version;
use crate::state::AppState;
use crate::web::space::SANDBOX;

pub fn routes() -> Router<AppState> {
    Router::new().route("/c/{cap}/{version}/", get(serve_root)).route("/c/{cap}/{version}/{*path}", get(serve))
}

/// Extension allowlist. Anything else downloads as an opaque attachment.
pub fn content_type(path: &str) -> Option<&'static str> {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "csv" => "text/csv; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => return None,
    })
}

pub fn content_csp(state: &AppState) -> String {
    let base = &state.cfg.base_origin;
    let extra = state.cfg.content_allowed_hosts.join(" ");
    format!(
        "sandbox {SANDBOX}; default-src 'self' {base} data: blob: 'unsafe-inline' 'unsafe-eval' {extra}; \
         connect-src 'self' {base} {extra}; form-action 'none'; base-uri 'self'; frame-ancestors {base}"
    )
}

async fn serve_root(
    state: State<AppState>,
    client: Client,
    Path((cap, version)): Path<(String, String)>,
) -> AppResult<Response> {
    serve_path(state, client, cap, version, String::new()).await
}

async fn serve(
    state: State<AppState>,
    client: Client,
    Path((cap, version, path)): Path<(String, String, String)>,
) -> AppResult<Response> {
    serve_path(state, client, cap, version, path).await
}

async fn serve_path(
    State(state): State<AppState>,
    client: Client,
    cap: String,
    version: String,
    path: String,
) -> AppResult<Response> {
    let user_id = state.keys.verify_cap(&cap, &version, now()).ok_or(AppError::NotFound)?;
    // Re-check access on every request so revocation is immediate.
    let v = readable_version(&state.db.r, &user_id, &version).await?.ok_or(AppError::NotFound)?;

    let path = if path.is_empty() || path.ends_with('/') { format!("{path}index.html") } else { path };
    let (storage_key, size): (String, i64) =
        sqlx::query_as("SELECT storage_key, size FROM version_files WHERE version_id = ? AND path = ?")
            .bind(&version)
            .bind(&path)
            .fetch_optional(&state.db.r)
            .await?
            .ok_or(AppError::NotFound)?;

    let wrapped: Vec<u8> =
        sqlx::query_scalar("SELECT dek_wrapped FROM orgs WHERE id = ?").bind(&v.org_id).fetch_one(&state.db.r).await?;
    let dek = state.keys.unwrap_dek(&v.org_id, &wrapped)?;
    let stream = state.store.open(&dek, &storage_key).await?;

    let html = is_html(&path);
    if html {
        let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
            .bind(&user_id)
            .fetch_optional(&state.db.r)
            .await?;
        let actor = Actor {
            kind: "user",
            id: Some(user_id.clone()),
            label: email,
            ip: client.audit_ip.clone(),
            user_agent: client.user_agent.clone(),
        };
        let mut tx = state.db.w.begin().await?;
        audit::append(
            &mut tx,
            &state.keys,
            &actor,
            Event::ok(&v.org_id, "content.view")
                .target("version", &version)
                .detail(json!({"report": v.report_id, "path": path})),
        )
        .await?;
        tx.commit().await?;
    }

    let mut res = Response::new(Body::from_stream(stream));
    *res.status_mut() = StatusCode::OK;
    let h = res.headers_mut();
    match content_type(&path) {
        Some(ct) => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
        }
        None => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
        }
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&content_csp(&state)).map_err(anyhow::Error::from)?,
    );
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if html { "private, no-store" } else { "private, max-age=3600, immutable" }),
    );
    Ok(res.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_extensions_are_not_typed() {
        assert_eq!(content_type("a/b.HTML"), Some("text/html; charset=utf-8"));
        assert_eq!(content_type("x.exe"), None);
        assert_eq!(content_type("noext"), None);
    }
}
