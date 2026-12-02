//! Sharing: per-report grants and expiring share links. PRD build plan phase 4.
//!
//! Grants add a reader to one report. Links let anyone holding the URL (and the
//! passcode, if set) read one report until the link expires, is revoked, or runs
//! out of views. Both reuse the capability mechanism, so shared content gets the
//! same sandbox, CSP and audit as everything else.

use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng};
use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Event};
use crate::auth::{self, CurrentUser};
use crate::crypto::{ct_eq, random_alnum};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::perm::{SpaceCtx, readable_report, space_ctx};
use crate::state::AppState;
use crate::web::org::sharing;
use crate::web::space::{CAP_TTL_SECS, sandbox};
use crate::web::{CsrfForm, ui};

const PASSCODE_WINDOW: Duration = Duration::from_secs(15 * 60);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/o/{org}/s/{space}/r/{report}/grants", post(add_grant))
        .route("/o/{org}/s/{space}/r/{report}/grants/{user_id}/revoke", post(revoke_grant))
        .route("/o/{org}/s/{space}/r/{report}/links", post(create_link))
        .route("/o/{org}/s/{space}/r/{report}/links/{link_id}/revoke", post(revoke_link))
        .route("/r/{report_id}", get(grantee_view))
        .route("/l/{token}", get(link_view).post(link_passcode))
}

/// URL of a version's entry page under a capability. Absolute when report content
/// has its own origin, otherwise a path on the app's origin.
pub fn content_src(state: &AppState, cap: &str, version_id: &str, entrypoint: &str) -> String {
    let entry: String = entrypoint.split('/').map(encode_segment).collect::<Vec<_>>().join("/");
    let origin = state.cfg.content_origin.as_deref().unwrap_or("");
    format!("{origin}/c/{cap}/{version_id}/{entry}")
}

/// Percent-encodes one path segment. Form encoding would turn spaces into `+`,
/// which a path doesn't decode.
pub(crate) fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// --- Management panel on the report page --------------------------------------

/// The "Sharing" section of the report page, for managers and org admins.
pub async fn panel(
    state: &AppState,
    user: &CurrentUser,
    s: &SpaceCtx,
    report_id: &str,
    base: &str,
) -> AppResult<Markup> {
    if !s.can_manage() {
        return Ok(html! {});
    }
    let sh = sharing(&state.db.r, &s.org.id).await?;
    let grants: Vec<(String, String, Option<i64>, bool)> = sqlx::query_as(
        "SELECT u.id, COALESCE(u.display_name || ' <' || u.email || '>', u.email), g.expires_at, \
           NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = ? AND m.user_id = u.id) \
         FROM report_grants g JOIN users u ON u.id = g.user_id WHERE g.report_id = ? ORDER BY u.email",
    )
    .bind(&s.org.id)
    .bind(report_id)
    .fetch_all(&state.db.r)
    .await?;
    let links: Vec<(String, String, i64, Option<i64>, i64, bool, bool, Option<i64>)> = sqlx::query_as(
        "SELECT id, label, expires_at, max_views, views, passcode_hash IS NOT NULL, version_id IS NOT NULL, revoked_at \
         FROM share_links WHERE report_id = ? ORDER BY created_at DESC",
    )
    .bind(report_id)
    .fetch_all(&state.db.r)
    .await?;
    let t = now();
    Ok(html! {
        h2 { "Sharing" }
        p.muted { "Give one person access to this report without adding them to the space." }
        @if !grants.is_empty() {
            table {
                tr { th { "Person" } th { "Expires" } th { "" } }
                @for (uid, who, exp, external) in &grants {
                    tr {
                        td { (who) @if *external { " " span.badge { "outside" } } }
                        td {
                            @match exp {
                                Some(e) if *e <= t => span.badge.warn { "expired" },
                                Some(e) => (ui::fmt_time(*e)),
                                None => "never",
                            }
                        }
                        td.actions {
                            form method="post" action={ (base) "/grants/" (uid) "/revoke" } {
                                (ui::csrf(user))
                                button.danger type="submit" { "Revoke" }
                            }
                        }
                    }
                }
            }
        }
        form.inline method="post" action={ (base) "/grants" } {
            (ui::csrf(user))
            label { "Email" input type="email" name="email" required; }
            label { "Days (blank for no expiry)" input type="number" name="days" min="1" max="3650"; }
            button.secondary type="submit" { "Share" }
        }
        @if !sh.external_sharing {
            p.muted { "Only members of the organisation can be added. An org admin can allow outside people in settings." }
        }
        @if sh.share_links || !links.is_empty() {
            h2 { "Share links" }
            p.muted { "Anyone with the link can read the report until it expires. Views are recorded against the link, not a person." }
            @if !links.is_empty() {
                table {
                    tr { th { "Label" } th { "Expires" } th { "Views" } th { "" } th { "" } }
                    @for (id, label, exp, max, views, passcode, pinned, revoked) in &links {
                        tr {
                            td { (label) }
                            td { (ui::fmt_time(*exp)) }
                            td { (views) @if let Some(m) = max { " of " (m) } }
                            td {
                                @if *passcode { span.badge { "passcode" } " " }
                                @if *pinned { span.badge { "this version only" } }
                            }
                            td.actions {
                                @if revoked.is_some() { span.badge { "revoked" } }
                                @else if *exp <= t { span.badge { "expired" } }
                                @else {
                                    form method="post" action={ (base) "/links/" (id) "/revoke" } {
                                        (ui::csrf(user))
                                        button.danger type="submit" { "Revoke" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if sh.share_links {
                form.inline method="post" action={ (base) "/links" } {
                    (ui::csrf(user))
                    label { "Label" input type="text" name="label" required maxlength="80" placeholder="Board reviewers"; }
                    label { "Days" input type="number" name="days" min="1" max=(sh.link_max_days) value=(sh.link_max_days.min(7)) required; }
                    label { "Passcode" input type="text" name="passcode" maxlength="64" required[sh.link_passcode_required] placeholder=(if sh.link_passcode_required { "required" } else { "optional" }); }
                    label { "Max views" input type="number" name="max_views" min="1" placeholder="no limit"; }
                    label { "This version only" input type="checkbox" name="pin" value="1"; }
                    button.secondary type="submit" { "Create link" }
                }
            }
        }
    })
}

async fn manageable_report(state: &AppState, s: &SpaceCtx, slug: &str) -> AppResult<(String, String, Option<String>)> {
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    sqlx::query_as("SELECT id, title, current_version_id FROM reports WHERE space_id = ? AND slug = ?")
        .bind(&s.id)
        .bind(slug)
        .fetch_optional(&state.db.r)
        .await?
        .ok_or(AppError::NotFound)
}

// --- Grants ----------------------------------------------------------------------

#[derive(Deserialize)]
struct GrantForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    email: String,
    days: Option<String>,
}

async fn add_grant(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<GrantForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (report_id, _, _) = manageable_report(&state, &s, &report).await?;
    user.check_csrf(&f.csrf)?;
    let email = auth::normalise_email(&f.email).ok_or_else(|| bad("That email doesn't look right."))?;
    let days: Option<i64> = match f.days.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        None => None,
        Some(d) => Some(
            d.parse().ok().filter(|n| (1..=3650).contains(n)).ok_or_else(|| bad("Days must be between 1 and 3650."))?,
        ),
    };
    let sh = sharing(&state.db.r, &s.org.id).await?;

    let mut tx = state.db.w.begin().await?;
    let existing = auth::user_by_email(&mut tx, &email).await?;
    let org_role: Option<String> = match &existing {
        Some(u) => {
            sqlx::query_scalar("SELECT role FROM org_members WHERE org_id = ? AND user_id = ?")
                .bind(&s.org.id)
                .bind(&u.id)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    if org_role.as_deref() == Some("auditor") {
        return Err(bad("Auditors can't be given access to content."));
    }
    let external = org_role.is_none();
    if external && !sh.external_sharing {
        return Err(bad(format!(
            "{email} isn't a member of {}. Sharing with outside people is turned off.",
            s.org.name
        )));
    }
    if external && !sh.domain_allowed(&email) {
        return Err(bad(format!("{email} isn't in a domain this organisation allows outside sharing with.")));
    }
    let (u, created) = auth::ensure_user(&mut tx, &email).await?;
    if u.status == "disabled" {
        return Err(bad(format!("{email} is disabled.")));
    }
    let expires = days.map(|d| now() + d * 86400);
    sqlx::query(
        "INSERT INTO report_grants (report_id, user_id, granted_by, created_at, expires_at) VALUES (?,?,?,?,?) \
         ON CONFLICT (report_id, user_id) DO UPDATE SET expires_at = excluded.expires_at, granted_by = excluded.granted_by",
    )
    .bind(&report_id)
    .bind(&u.id)
    .bind(&user.id)
    .bind(now())
    .bind(expires)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "share.grant_added").target("report", &report_id).detail(json!({
            "user": u.id, "email": email, "expires_at": expires, "external": external, "new_user": created,
        })),
    )
    .await?;
    tx.commit().await?;

    // The email names who shared and the organisation, not the report: titles can be
    // sensitive, and the recipient's mailbox is outside the organisation's control.
    state.mailer.send_in_background(crate::mail::Outgoing {
        to: email.clone(),
        subject: format!("A report was shared with you on PublicServe ({})", s.org.name),
        body: format!(
            "{} shared a report with you in {}.\n\nSign in with this email address to read it:\n{}\n\n\
             No password needed. We'll email you a sign-in link.\n",
            user.email,
            s.org.name,
            state.cfg.url("/login")
        ),
    });
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

async fn revoke_grant(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report, user_id)): Path<(String, String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (report_id, _, _) = manageable_report(&state, &s, &report).await?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("DELETE FROM report_grants WHERE report_id = ? AND user_id = ?")
        .bind(&report_id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "share.grant_revoked").target("report", &report_id).detail(json!({"user": user_id})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

/// Viewer for people who read a report through a grant rather than space membership.
async fn grantee_view(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(report_id): Path<String>,
) -> AppResult<Response> {
    let r = readable_report(&state.db.r, &user.id, &report_id).await?.ok_or(AppError::NotFound)?;
    if r.via_space {
        return Ok(Redirect::to(&format!("/o/{}/s/{}/r/{}", r.org_slug, r.space_slug, r.slug)).into_response());
    }
    let current: Option<(String, String, i64)> = match &r.current_version_id {
        Some(v) => {
            sqlx::query_as("SELECT id, entrypoint, created_at FROM versions WHERE id = ? AND withdrawn_at IS NULL")
                .bind(v)
                .fetch_optional(&state.db.r)
                .await?
        }
        None => None,
    };
    let following = crate::web::notify::is_subscribed(&state.db.r, &user.id, "report", &r.id).await?;
    let popups = crate::web::org::content_policy(&state.db.r, &r.org_id).await?.popups;
    let frame = current
        .as_ref()
        .map(|(v, entry, _)| content_src(&state, &state.keys.mint_cap(&user.id, v, now() + CAP_TTL_SECS), v, entry));
    Ok(ui::shell(&r.title, Some(&user), "wide", html! {
        div.viewer-bar {
            span.crumbs { (r.org_name) " /" }
            h1 { (r.title) }
            span.badge { "shared with you" }
            @if let Some((_, _, at)) = &current { span.muted { "Version of " (ui::fmt_time(*at)) } }
            (crate::web::notify::button(&user, "report", &r.id, following, &format!("/r/{}", r.id)))
        }
        @if let Some(src) = frame {
            iframe.report title=(r.title) sandbox=(sandbox(popups)) allow="fullscreen" referrerpolicy="no-referrer" src=(src) {}
        } @else {
            main { p.muted { "No version has been published yet." } }
        }
    })
    .into_response())
}

// --- Share links -------------------------------------------------------------------

#[derive(Deserialize)]
struct LinkForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    label: String,
    days: i64,
    passcode: Option<String>,
    max_views: Option<String>,
    pin: Option<String>,
}

/// Shortest passcode accepted. Guesses are limited per link, but a passcode is
/// still the only thing between a forwarded link and the report.
pub const MIN_PASSCODE: usize = 8;
/// Wrong passcodes, from any address, before a link locks for `PASSCODE_LOCK_SECS`.
const PASSCODE_FAILURES: i64 = 10;
const PASSCODE_LOCK_SECS: i64 = 15 * 60;

/// Runs Argon2 on a blocking thread, a couple at a time: each run takes about
/// 19 MiB, so a flood of guesses mustn't run them all at once.
async fn argon2_slot<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> anyhow::Result<T> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = SLOTS.acquire().await?;
    Ok(tokio::task::spawn_blocking(f).await?)
}

pub fn hash_passcode(passcode: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default().hash_password(passcode.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

pub fn verify_passcode(passcode: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| Argon2::default().verify_password(passcode.as_bytes(), &h).is_ok())
}

fn link_secret_mac(keys: &crate::crypto::KeyRing, version: i64, secret: &str) -> Option<Vec<u8>> {
    keys.token_mac_for(version, &format!("link:{secret}"))
}

async fn create_link(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<LinkForm>,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (report_id, title, current) = manageable_report(&state, &s, &report).await?;
    user.check_csrf(&f.csrf)?;
    let sh = sharing(&state.db.r, &s.org.id).await?;
    if !sh.share_links {
        return Err(bad("Share links are turned off for this organisation."));
    }
    let label = f.label.trim();
    if label.is_empty() || label.chars().count() > 80 {
        return Err(bad("Give the link a label of up to 80 characters, so you can tell links apart."));
    }
    if !(1..=sh.link_max_days).contains(&f.days) {
        return Err(bad(format!("Links can last between 1 and {} days here.", sh.link_max_days)));
    }
    let passcode = f.passcode.as_deref().map(str::trim).filter(|p| !p.is_empty());
    if sh.link_passcode_required && passcode.is_none() {
        return Err(bad("This organisation requires a passcode on share links."));
    }
    if passcode.is_some_and(|p| p.chars().count() < MIN_PASSCODE) {
        return Err(bad(format!("Passcodes need at least {MIN_PASSCODE} characters.")));
    }
    let max_views: Option<i64> = match f.max_views.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        None => None,
        Some(v) => Some(v.parse().ok().filter(|n| *n >= 1).ok_or_else(|| bad("Max views must be 1 or more."))?),
    };
    let pinned = if f.pin.is_some() {
        Some(current.clone().ok_or_else(|| bad("There's no current version to pin."))?)
    } else {
        None
    };
    let passcode_hash = match passcode.map(str::to_string) {
        Some(p) => Some(argon2_slot(move || hash_passcode(&p)).await??),
        None => None,
    };

    let id = new_id();
    let prefix = random_alnum(8);
    let secret = random_alnum(32);
    let expires = now() + f.days * 86400;
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO share_links (id, report_id, org_id, prefix, secret_mac, label, version_id, passcode_hash, max_views, \
         expires_at, created_by, created_at, key_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&report_id)
    .bind(&s.org.id)
    .bind(&prefix)
    .bind(link_secret_mac(&state.keys, state.keys.version, &secret))
    .bind(label)
    .bind(&pinned)
    .bind(&passcode_hash)
    .bind(max_views)
    .bind(expires)
    .bind(&user.id)
    .bind(now())
    .bind(state.keys.version)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "share.link_created").target("share_link", &id).detail(json!({
            "report": report_id, "label": label, "expires_at": expires, "passcode": passcode.is_some(),
            "max_views": max_views, "pinned_version": pinned,
        })),
    )
    .await?;
    tx.commit().await?;

    let url = state.cfg.url(&format!("/l/{prefix}_{secret}"));
    Ok(ui::page(
        "Share link created",
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " a href=(s.base()) { (s.name) } " / " (title) }
            h1 { "Share link created" }
            div.notice {
                p { "Copy the link now. It won't be shown again." }
                pre { (url) }
                p {
                    "Works until " (ui::fmt_time(expires))
                    @if let Some(m) = max_views { " or " (m) " views, whichever comes first" }
                    "."
                    @if passcode.is_some() { " Send the passcode separately from the link." }
                }
            }
            p { a href={ (s.base()) "/r/" (report) } { "Back to the report" } }
        },
    ))
}

async fn revoke_link(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report, link_id)): Path<(String, String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (report_id, _, _) = manageable_report(&state, &s, &report).await?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("UPDATE share_links SET revoked_at = ? WHERE id = ? AND report_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(&link_id)
        .bind(&report_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "share.link_revoked").target("share_link", &link_id).detail(json!({"report": report_id})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

#[derive(Debug, sqlx::FromRow)]
pub struct LiveLink {
    pub id: String,
    pub label: String,
    pub org_id: String,
    pub report_id: String,
    pub version_id: Option<String>,
    pub passcode_hash: Option<String>,
    pub max_views: Option<i64>,
    pub views: i64,
    pub expires_at: i64,
    pub current_version_id: Option<String>,
}

macro_rules! live_link_sql {
    () => {
        "SELECT l.id, l.label, l.org_id, l.report_id, l.version_id, l.passcode_hash, l.max_views, l.views, \
           l.expires_at, r.current_version_id FROM share_links l \
         JOIN reports r ON r.id = l.report_id AND r.archived_at IS NULL \
         JOIN orgs o ON o.id = l.org_id AND o.status = 'active' \
         WHERE l.revoked_at IS NULL AND l.expires_at > unixepoch()"
    };
}

/// A live link by id: not revoked, not expired, its report not archived, its org active.
pub async fn live_link<'e, E: sqlx::SqliteExecutor<'e>>(db: E, id: &str) -> sqlx::Result<Option<LiveLink>> {
    sqlx::query_as(concat!(live_link_sql!(), " AND l.id = ?")).bind(id).fetch_optional(db).await
}

impl LiveLink {
    /// The version this link shows right now.
    pub fn version(&self) -> Option<&str> {
        self.version_id.as_deref().or(self.current_version_id.as_deref())
    }
    pub fn exhausted(&self) -> bool {
        self.max_views.is_some_and(|m| self.views >= m)
    }
}

async fn resolve_token(state: &AppState, token: &str) -> AppResult<LiveLink> {
    let (prefix, secret) = token.split_once('_').ok_or(AppError::NotFound)?;
    let row: Option<(String, Vec<u8>, i64)> =
        sqlx::query_as("SELECT id, secret_mac, key_version FROM share_links WHERE prefix = ?")
            .bind(prefix)
            .fetch_optional(&state.db.r)
            .await?;
    let (id, mac, version) = row.ok_or(AppError::NotFound)?;
    let expected = link_secret_mac(&state.keys, version, secret).ok_or(AppError::NotFound)?;
    if !ct_eq(&mac, &expected) {
        return Err(AppError::NotFound);
    }
    live_link(&state.db.r, &id).await?.ok_or(AppError::NotFound)
}

fn dead_link() -> Response {
    let mut r = (
        axum::http::StatusCode::NOT_FOUND,
        ui::message_page(
            "This link doesn't work",
            "It may have expired, been revoked, or reached its view limit. Ask whoever sent it for a new one.",
        ),
    )
        .into_response();
    r.headers_mut().insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    r
}

fn noindex(mut r: Response) -> Response {
    r.headers_mut().insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    r.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

async fn render_link(state: &AppState, link: &LiveLink) -> AppResult<Response> {
    if link.exhausted() {
        return Ok(dead_link());
    }
    let Some(version) = link.version() else { return Ok(dead_link()) };
    let (entry, title, org_name): (String, String, String) = sqlx::query_as(
        "SELECT v.entrypoint, r.title, o.name FROM versions v JOIN reports r ON r.id = v.report_id JOIN orgs o ON o.id = r.org_id \
         WHERE v.id = ? AND v.withdrawn_at IS NULL",
    )
    .bind(version)
    .fetch_optional(&state.db.r)
    .await?
    .ok_or(AppError::NotFound)?;
    // Each opening gets its own capability. The first document it loads counts
    // as the view (see serve.rs), so link previews that never load the report
    // don't use one up, and pages within one opening count once. A limited link's
    // opening lasts half an hour rather than two.
    let ttl = if link.max_views.is_some() { 30 * 60 } else { CAP_TTL_SECS };
    let cap_expiry = (now() + ttl).min(link.expires_at);
    let principal = format!("L{}-{}", link.id, crate::crypto::random_alnum(12));
    let src = content_src(state, &state.keys.mint_cap(&principal, version, cap_expiry), version, &entry);
    let popups = crate::web::org::content_policy(&state.db.r, &link.org_id).await?.popups;
    Ok(noindex(
        ui::shell(&title, None, "wide", html! {
            div.viewer-bar {
                span.crumbs { (org_name) " /" }
                h1 { (title) }
                span.badge { "shared link" }
                span.muted { "Available until " (ui::fmt_time(link.expires_at)) ". Views are recorded." }
            }
            iframe.report title=(title) sandbox=(sandbox(popups)) allow="fullscreen" referrerpolicy="no-referrer" src=(src) {}
        })
        .into_response(),
    ))
}

fn locked_out() -> Response {
    let mut r = (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        ui::message_page(
            "Too many wrong passcodes",
            "This link is paused for a few minutes after too many wrong passcodes. Try again later, or ask whoever sent it.",
        ),
    )
        .into_response();
    r.headers_mut().insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    r
}

fn passcode_form(token: &str, wrong: bool) -> Response {
    noindex(
        ui::shell(
            "Passcode needed",
            None,
            "narrow",
            html! {
                div.card {
                    h1 { "Passcode needed" }
                    p { "The person who sent this link should have given you a passcode separately." }
                    @if wrong { div.notice.warn { "That passcode didn't work." } }
                    form.stack method="post" action={ "/l/" (token) } {
                        label for="passcode" { "Passcode" }
                        input #passcode type="password" name="passcode" required autofocus autocomplete="off";
                        button type="submit" { "Open report" }
                    }
                }
            },
        )
        .into_response(),
    )
}

async fn link_view(State(state): State<AppState>, client: Client, Path(token): Path<String>) -> AppResult<Response> {
    let ip = &client.rate_key;
    if !state.limiter.allow(&format!("link-ip:{ip}"), 120, PASSCODE_WINDOW) {
        return Err(AppError::TooManyRequests);
    }
    let Ok(link) = resolve_token(&state, &token).await else { return Ok(dead_link()) };
    if link.passcode_hash.is_some() {
        return Ok(passcode_form(&token, false));
    }
    render_link(&state, &link).await
}

#[derive(Deserialize)]
struct PasscodeForm {
    passcode: String,
}

async fn link_passcode(
    State(state): State<AppState>,
    client: Client,
    Path(token): Path<String>,
    Form(f): Form<PasscodeForm>,
) -> AppResult<Response> {
    let Ok(link) = resolve_token(&state, &token).await else { return Ok(dead_link()) };
    let Some(hash) = link.passcode_hash.as_deref() else { return render_link(&state, &link).await };
    let ip = &client.rate_key;
    if !state.limiter.allow(&format!("link-pass:{}:{ip}", link.id), 5, PASSCODE_WINDOW) {
        return Err(AppError::TooManyRequests);
    }
    let locked: Option<i64> = sqlx::query_scalar("SELECT passcode_locked_until FROM share_links WHERE id = ?")
        .bind(&link.id)
        .fetch_one(&state.db.r)
        .await?;
    if locked.is_some_and(|t| t > now()) {
        return Ok(locked_out());
    }
    let attempt = f.passcode.trim().to_string();
    let phc = hash.to_string();
    let ok = argon2_slot(move || verify_passcode(&attempt, &phc)).await?;
    if ok {
        sqlx::query("UPDATE share_links SET passcode_failures = 0 WHERE id = ? AND passcode_failures > 0")
            .bind(&link.id)
            .execute(&state.db.w)
            .await?;
    }
    if !ok {
        // Counted per link, whatever address the guesses come from.
        sqlx::query(
            "UPDATE share_links SET passcode_locked_until = CASE WHEN passcode_failures + 1 >= ? THEN ? ELSE passcode_locked_until END, \
             passcode_failures = CASE WHEN passcode_failures + 1 >= ? THEN 0 ELSE passcode_failures + 1 END \
             WHERE id = ?",
        )
        .bind(PASSCODE_FAILURES)
        .bind(now() + PASSCODE_LOCK_SECS)
        .bind(PASSCODE_FAILURES)
        .bind(&link.id)
        .execute(&state.db.w)
        .await?;
        let actor = audit::Actor {
            kind: "link",
            id: Some(link.id.clone()),
            label: Some(link.label.clone()),
            ip: client.audit_ip.clone(),
            user_agent: client.user_agent.clone(),
        };
        let mut tx = state.db.w.begin().await?;
        audit::append(
            &mut tx,
            &state.keys,
            &actor,
            Event::denied(&link.org_id, "share.link_passcode").target("share_link", &link.id),
        )
        .await?;
        tx.commit().await?;
        return Ok(passcode_form(&token, true));
    }
    render_link(&state, &link).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passcodes_hash_and_verify() {
        let h = hash_passcode("blue-heron").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_passcode("blue-heron", &h));
        assert!(!verify_passcode("blue-herons", &h));
        assert!(!verify_passcode("x", "not a hash"));
    }
}
