//! Report content behind capability URLs. PRD sections 8.2 and 8.3.

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::audit::{self, Actor, Event};
use crate::content::ingest::is_html;
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::net::Client;
use crate::perm::{ReadableVersion, readable_version};
use crate::state::AppState;
use crate::web::org::ContentPolicy;
use crate::web::space::sandbox;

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

pub fn content_csp(state: &AppState, policy: &ContentPolicy) -> String {
    // 'self' is ambiguous for an opaque origin, so name the content origin too.
    let own = state.cfg.content_base();
    let app = &state.cfg.base_origin;
    let extra = state.cfg.content_allowed_hosts.iter().chain(&policy.hosts).cloned().collect::<Vec<_>>().join(" ");
    let sandbox = sandbox(policy.popups);
    // `webrtc 'block'` is ignored by browsers that don't know it yet; where it's
    // supported it closes the peer-connection channel CSP otherwise can't.
    format!(
        "sandbox {sandbox}; default-src 'self' {own} data: blob: 'unsafe-inline' 'unsafe-eval' {extra}; \
         connect-src 'self' {own} {extra}; form-action 'none'; base-uri 'self'; frame-ancestors {app}; webrtc 'block'"
    )
}

async fn serve_root(
    state: State<AppState>,
    client: Client,
    method: Method,
    headers: HeaderMap,
    Path((cap, version)): Path<(String, String)>,
) -> AppResult<Response> {
    serve_path(state, client, method, headers, cap, version, String::new()).await
}

async fn serve(
    state: State<AppState>,
    client: Client,
    method: Method,
    headers: HeaderMap,
    Path((cap, version, path)): Path<(String, String, String)>,
) -> AppResult<Response> {
    serve_path(state, client, method, headers, cap, version, path).await
}

/// Parses a single `bytes=` range against a file of `size` bytes.
/// `None` means serve the whole file; `Some(Err(()))` means unsatisfiable.
pub fn parse_range(header: Option<&str>, size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = header?.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // Multiple ranges: serve it all rather than multipart.
    }
    let (a, b) = spec.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    let range = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 || size == 0 {
            return Some(Err(()));
        }
        (size.saturating_sub(n), size - 1)
    } else {
        let start: u64 = a.parse().ok()?;
        let end: u64 =
            if b.is_empty() { size.saturating_sub(1) } else { b.parse::<u64>().ok()?.min(size.saturating_sub(1)) };
        if start >= size || end < start {
            return Some(Err(()));
        }
        (start, end)
    };
    Some(Ok(range))
}

async fn serve_path(
    State(state): State<AppState>,
    client: Client,
    method: Method,
    headers: HeaderMap,
    cap: String,
    version: String,
    path: String,
) -> AppResult<Response> {
    let principal = state.keys.verify_cap(&cap, &version, now()).ok_or(AppError::NotFound)?;
    // Re-check access on every request so revocation is immediate. User ids are
    // ULIDs and never start with 'L', so the prefix marks a share link; after the
    // link id comes the nonce for this opening of it.
    let (v, link) = match principal.strip_prefix('L') {
        Some(rest) => {
            let (link_id, nonce) = rest.split_once('-').ok_or(AppError::NotFound)?;
            let link = crate::web::share::live_link(&state.db.r, link_id).await?.ok_or(AppError::NotFound)?;
            if link.version() != Some(version.as_str()) {
                return Err(AppError::NotFound);
            }
            let live: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM versions WHERE id = ? AND report_id = ? AND status = 'committed' AND withdrawn_at IS NULL)",
            )
            .bind(&version)
            .bind(&link.report_id)
            .fetch_one(&state.db.r)
            .await?;
            if !live {
                return Err(AppError::NotFound);
            }
            let v = ReadableVersion {
                org_id: link.org_id.clone(),
                space_id: String::new(),
                report_id: link.report_id.clone(),
            };
            (v, Some((link, nonce.to_string())))
        }
        None => (readable_version(&state.db.r, &principal, &version).await?.ok_or(AppError::NotFound)?, None),
    };
    let user_id = principal;

    let path = if path.is_empty() || path.ends_with('/') { format!("{path}index.html") } else { path };
    let found: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT f.storage_key, f.size, v.entrypoint FROM version_files f JOIN versions v ON v.id = f.version_id \
         WHERE f.version_id = ? AND f.path = ?",
    )
    .bind(&version)
    .bind(&path)
    .fetch_optional(&state.db.r)
    .await?;
    let Some((storage_key, size, entrypoint)) = found else {
        // A folder asked for without its trailing slash: send the browser to the
        // folder, so the page's relative links resolve inside it.
        let folder_index: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM version_files WHERE version_id = ? AND path = ?)")
                .bind(&version)
                .bind(format!("{path}/index.html"))
                .fetch_one(&state.db.r)
                .await?;
        if folder_index {
            let last = path.rsplit('/').next().unwrap_or(&path);
            let to = format!("{}/", crate::web::share::encode_segment(last));
            return Ok((StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, to)]).into_response());
        }
        return Err(AppError::NotFound);
    };

    let dek = state.org_dek(&v.org_id).await?;
    let size = size as u64;
    // A document is any page, plus the entry file whatever its type. Opening one
    // is what gets audited and counted, so documents are always served whole: a
    // range request would otherwise read the page without either.
    let document = is_html(&path) || path == entrypoint;
    let range =
        if document { None } else { parse_range(headers.get(header::RANGE).and_then(|v| v.to_str().ok()), size) };
    if let Some(Err(())) = range {
        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
        res.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes */{size}")).map_err(anyhow::Error::from)?,
        );
        return Ok(res);
    }
    let range = range.map(|r| r.expect("unsatisfiable handled above"));
    let body = match range {
        Some((a, b)) => Body::from_stream(state.store.open_range(&dek, &storage_key, size, a, b).await?),
        None => Body::from_stream(state.store.open(&dek, &storage_key, size).await?),
    };

    // HEAD returns headers only, so it neither counts nor gets recorded.
    if document && method != Method::HEAD {
        let actor = match &link {
            Some((l, _)) => Actor {
                kind: "link",
                id: Some(l.id.clone()),
                label: Some(l.label.clone()),
                ip: client.audit_ip.clone(),
                user_agent: client.user_agent.clone(),
            },
            None => {
                let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
                    .bind(&user_id)
                    .fetch_optional(&state.db.r)
                    .await?;
                Actor {
                    kind: "user",
                    id: Some(user_id.clone()),
                    label: email,
                    ip: client.audit_ip.clone(),
                    user_agent: client.user_agent.clone(),
                }
            }
        };
        let mut tx = state.db.w.begin().await?;
        if let Some((l, nonce)) = &link {
            // The first document an opening loads counts the view, in the same
            // transaction as its audit event. Later pages of that opening don't.
            let first = sqlx::query(
                "INSERT INTO share_link_views (link_id, nonce, first_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(&l.id)
            .bind(nonce)
            .bind(now())
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
            if first {
                let counted = sqlx::query(
                    "UPDATE share_links SET views = views + 1 WHERE id = ? AND revoked_at IS NULL \
                     AND expires_at > unixepoch() AND (max_views IS NULL OR views < max_views)",
                )
                .bind(&l.id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if counted == 0 {
                    tx.rollback().await?;
                    return Ok(used_up());
                }
            }
        }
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

    let policy = crate::web::org::content_policy(&state.db.r, &v.org_id).await?;
    let mut res = Response::new(body);
    *res.status_mut() = if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
    let h = res.headers_mut();
    if !document {
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    match range {
        Some((a, b)) => {
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(b - a + 1));
            h.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {a}-{b}/{size}")).map_err(anyhow::Error::from)?,
            );
        }
        None => {
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
        }
    }
    match content_type(&path) {
        Some(ct) => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
        }
        None => {
            // A neutral name, so a publisher can't hand readers `invoice.exe`
            // from this site's address.
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"download.bin\""));
        }
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&content_csp(&state, &policy)).map_err(anyhow::Error::from)?,
    );
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // The sandboxed document has an opaque origin, so its own subresource loads and
    // fetches are cross-origin. The capability in the path is the credential, and
    // cookies are never read here, so allowing cross-origin reads grants nothing new.
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("cross-origin"));
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    if link.is_some() {
        h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if document { "private, no-store" } else { "private, max-age=3600, immutable" }),
    );
    Ok(res.into_response())
}

/// Shown inside the report frame when a share link ran out between opening and loading.
fn used_up() -> Response {
    let page = "<!doctype html><meta charset=utf-8><title>View limit reached</title>\
                <body style=\"font:16px system-ui,sans-serif;margin:3rem;color:#333\">\
                <h1 style=\"font-size:1.3rem\">This link has reached its view limit</h1>\
                <p>Ask whoever sent it for a new one.</p></body>";
    let mut r = (StatusCode::GONE, page).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range(None, 100), None);
        assert_eq!(parse_range(Some("bytes=0-9"), 100), Some(Ok((0, 9))));
        assert_eq!(parse_range(Some("bytes=90-"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(Some("bytes=-10"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(Some("bytes=50-500"), 100), Some(Ok((50, 99))));
        assert_eq!(parse_range(Some("bytes=100-"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100), None);
        assert_eq!(parse_range(Some("items=0-1"), 100), None);
    }

    #[test]
    fn unknown_extensions_are_not_typed() {
        assert_eq!(content_type("a/b.HTML"), Some("text/html; charset=utf-8"));
        assert_eq!(content_type("x.exe"), None);
        assert_eq!(content_type("noext"), None);
    }
}
