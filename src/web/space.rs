//! Spaces, their members, reports, versions and the viewer. PRD sections 5, 7, 8.1.

use axum::Form;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Event};
use crate::auth::{self, CurrentUser};
use crate::content::ingest::MAX_UPLOAD_BYTES;
use crate::content::publish::{self, Published, Target, Upload};
use crate::db::now;
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::perm::{SpaceCtx, space_ctx};
use crate::state::AppState;
use crate::web::upload::{detect_kind, read_multipart};
use crate::web::{CsrfForm, ui};

pub const SPACE_ROLES: [&str; 3] = ["manager", "publisher", "reader"];
pub const CAP_TTL_SECS: i64 = 2 * 3600;
/// Sandbox tokens for report content. Never `allow-same-origin`. PRD section 8.3.
pub const SANDBOX: &str = "allow-scripts allow-popups allow-downloads";

pub fn routes() -> Router<AppState> {
    let upload_limit = DefaultBodyLimit::max(MAX_UPLOAD_BYTES as usize + 1024 * 1024);
    Router::new()
        .route("/o/{org}/s/{space}", get(index))
        .route("/o/{org}/s/{space}/reports", post(create_report).layer(upload_limit))
        .route("/o/{org}/s/{space}/members", post(add_member))
        .route("/o/{org}/s/{space}/members/{user_id}/remove", post(remove_member))
        .route("/o/{org}/s/{space}/r/{report}", get(view))
        .route("/o/{org}/s/{space}/r/{report}/versions", post(new_version).layer(upload_limit))
        .route("/o/{org}/s/{space}/r/{report}/versions/{version}/promote", post(promote))
        .route("/o/{org}/s/{space}/r/{report}/archive", post(toggle_archive))
}

async fn index(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((org, space)): Path<(String, String)>,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let reports: Vec<(String, String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT r.slug, r.title, v.created_at, r.archived_at FROM reports r \
         LEFT JOIN versions v ON v.id = r.current_version_id WHERE r.space_id = ? \
         ORDER BY r.archived_at IS NOT NULL, COALESCE(v.created_at, r.created_at) DESC",
    )
    .bind(&s.id)
    .fetch_all(&state.db.r)
    .await?;
    let members: Vec<(String, String, String)> = if s.can_manage() {
        sqlx::query_as(
            "SELECT u.id, u.email, sm.role FROM space_members sm JOIN users u ON u.id = sm.user_id \
             WHERE sm.space_id = ? ORDER BY u.email",
        )
        .bind(&s.id)
        .fetch_all(&state.db.r)
        .await?
    } else {
        Vec::new()
    };
    let base = s.base();

    Ok(ui::page(
        &s.name,
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " (s.name) }
            h1 { (s.name) }
            p.muted { "Your access: " span.badge { (s.effective_role()) } }
            @if reports.is_empty() {
                p.muted { "No reports yet." }
            } @else {
                table {
                    tr { th { "Report" } th { "Current version" } th { "" } }
                    @for (slug, title, published, archived) in &reports {
                        tr {
                            td { a href={ (base) "/r/" (slug) } { (title) } " " code { (slug) } }
                            td { (published.map(ui::fmt_time).unwrap_or_else(|| "none".into())) }
                            td { @if archived.is_some() { span.badge { "archived" } } }
                        }
                    }
                }
            }
            @if s.can_publish() {
                div.card {
                    h2 { "Publish a new report" }
                    p.muted { "Upload one self-contained HTML file, or a zip of a rendered site. Quarto: set " code { "embed-resources: true" } " for a single file." }
                    form.stack method="post" action={ (base) "/reports" } enctype="multipart/form-data" {
                        (ui::csrf(&user))
                        label { "Title" } input type="text" name="title" required maxlength="200";
                        label { "Slug" } input type="text" name="slug" required pattern="[a-z0-9][a-z0-9-]{1,39}" placeholder="q3-board-pack";
                        label { "File" } input type="file" name="file" required accept=".html,.htm,.zip";
                        label { "Entry point (only if the zip has several top-level HTML files)" } input type="text" name="entrypoint";
                        button type="submit" { "Publish" }
                    }
                }
            }
            @if s.can_manage() {
                h2 { "Space members" }
                p.muted { "Org admins can see every space without being listed here." }
                @if !members.is_empty() {
                    table {
                        tr { th { "Email" } th { "Role" } th { "" } }
                        @for (uid, email, role) in &members {
                            tr {
                                td { (email) }
                                td { span.badge { (role) } }
                                td.actions {
                                    form method="post" action={ (base) "/members/" (uid) "/remove" } {
                                        (ui::csrf(&user))
                                        button.danger type="submit" { "Remove" }
                                    }
                                }
                            }
                        }
                    }
                }
                div.card {
                    form.inline method="post" action={ (base) "/members" } {
                        (ui::csrf(&user))
                        label { "Email of an org member" input type="email" name="email" required; }
                        label { "Role" select name="role" { @for r in SPACE_ROLES { option value=(r) selected[r == "reader"] { (r) } } } }
                        button type="submit" { "Add or change" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct MemberForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    email: String,
    role: String,
}

async fn add_member(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space)): Path<(String, String)>,
    Form(f): Form<MemberForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    if !SPACE_ROLES.contains(&f.role.as_str()) {
        return Err(bad("Unknown role."));
    }
    let email = auth::normalise_email(&f.email).ok_or_else(|| bad("That email doesn't look right."))?;
    let mut tx = state.db.w.begin().await?;
    let member: Option<(String, String)> = sqlx::query_as(
        "SELECT u.id, m.role FROM users u JOIN org_members m ON m.user_id = u.id AND m.org_id = ? WHERE u.email = ?",
    )
    .bind(&s.org.id)
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((uid, org_role)) = member else {
        return Err(bad(format!("{email} isn't a member of {}. An org admin has to add them first.", s.org.name)));
    };
    if org_role == "auditor" {
        return Err(bad("Auditors can't be given access to content."));
    }
    sqlx::query(
        "INSERT INTO space_members (space_id, user_id, role, added_at, added_by) VALUES (?,?,?,?,?) \
         ON CONFLICT (space_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(&s.id)
    .bind(&uid)
    .bind(&f.role)
    .bind(now())
    .bind(&user.id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "space.member_set").target("user", &uid).detail(json!({"space": s.id, "role": f.role})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&s.base()).into_response())
}

async fn remove_member(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, uid)): Path<(String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("DELETE FROM space_members WHERE space_id = ? AND user_id = ?")
        .bind(&s.id)
        .bind(&uid)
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
        Event::ok(&s.org.id, "space.member_removed").target("user", &uid).detail(json!({"space": s.id})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&s.base()).into_response())
}

fn published_page(user: &CurrentUser, s: &SpaceCtx, slug: &str, p: &Published) -> Markup {
    ui::page(
        "Published",
        Some(user),
        html! {
            div.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " a href=(s.base()) { (s.name) } }
            h1 { "Published" }
            div.card {
                p { (p.file_count) " files, " (ui::fmt_bytes(p.total_bytes as i64)) ". Entry point " code { (p.entrypoint) } "." }
                p { @if p.current { "This version is now current." } @else { "Saved as a new version. The current version is unchanged." } }
                @for w in &p.warnings { div.notice.warn { (w) } }
                p { a href={ (s.base()) "/r/" (slug) "?v=" (p.version_id) } { "Open it" } }
            }
        },
    )
}

async fn upload_version(
    state: &AppState,
    user: &CurrentUser,
    client: &Client,
    s: &SpaceCtx,
    slug: &str,
    mp: Multipart,
) -> AppResult<Markup> {
    let form = read_multipart(state, mp).await?;
    user.check_csrf(form.field("_csrf"))?;
    let entry = form.field("entrypoint").trim().to_string();
    let promote_field = !form.field("promote").is_empty();
    let (file, filename) = form.file.ok_or_else(|| bad("Choose a file to upload."))?;
    let kind = detect_kind(&file, filename.as_deref()).await?;
    let promote = promote_field;
    let p = publish::publish(
        state,
        &user.actor(client),
        Target { org_id: &s.org.id, space_id: &s.id, slug, title: None },
        Upload { file, kind, filename, entrypoint: (!entry.is_empty()).then_some(entry), promote },
    )
    .await?;
    Ok(published_page(user, s, slug, &p))
}

async fn create_report(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space)): Path<(String, String)>,
    mp: Multipart,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_publish() {
        return Err(AppError::NotFound);
    }
    upload_new(&state, &user, &client, &s, mp).await
}

async fn upload_new(
    state: &AppState,
    user: &CurrentUser,
    client: &Client,
    s: &SpaceCtx,
    mp: Multipart,
) -> AppResult<Markup> {
    let form = read_multipart(state, mp).await?;
    user.check_csrf(form.field("_csrf"))?;
    let slug = form.field("slug").trim().to_lowercase();
    let title = form.field("title").trim().to_string();
    if title.is_empty() {
        return Err(bad("Give the report a title."));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM reports WHERE space_id = ? AND slug = ?)")
        .bind(&s.id)
        .bind(&slug)
        .fetch_one(&state.db.r)
        .await?;
    if exists {
        return Err(bad(format!("This space already has a report called {slug}. Upload a new version on its page.")));
    }
    let entry = form.field("entrypoint").trim().to_string();
    let (file, filename) = form.file.ok_or_else(|| bad("Choose a file to upload."))?;
    let kind = detect_kind(&file, filename.as_deref()).await?;
    let p = publish::publish(
        state,
        &user.actor(client),
        Target { org_id: &s.org.id, space_id: &s.id, slug: &slug, title: Some(&title) },
        Upload { file, kind, filename, entrypoint: (!entry.is_empty()).then_some(entry), promote: true },
    )
    .await?;
    Ok(published_page(user, s, &slug, &p))
}

async fn new_version(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    mp: Multipart,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_publish() {
        return Err(AppError::NotFound);
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM reports WHERE space_id = ? AND slug = ?)")
        .bind(&s.id)
        .bind(&report)
        .fetch_one(&state.db.r)
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    upload_version(&state, &user, &client, &s, &report, mp).await
}

#[derive(Deserialize)]
struct ViewQuery {
    v: Option<String>,
}

async fn view(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((org, space, report)): Path<(String, String, String)>,
    Query(q): Query<ViewQuery>,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (report_id, title, current, archived): (String, String, Option<String>, Option<i64>) = sqlx::query_as(
        "SELECT id, title, current_version_id, archived_at FROM reports WHERE space_id = ? AND slug = ?",
    )
    .bind(&s.id)
    .bind(&report)
    .fetch_optional(&state.db.r)
    .await?
    .ok_or(AppError::NotFound)?;
    let versions: Vec<(String, i64, String, i64, i64, String, String)> = sqlx::query_as(
        "SELECT v.id, v.created_at, v.entrypoint, v.file_count, v.total_bytes, v.warnings, COALESCE(u.email, v.created_by) \
         FROM versions v LEFT JOIN users u ON u.id = v.created_by \
         WHERE v.report_id = ? AND v.status = 'committed' ORDER BY v.created_at DESC, v.id DESC",
    )
    .bind(&report_id)
    .fetch_all(&state.db.r)
    .await?;

    let shown = match q.v.as_deref() {
        Some(v) => Some(versions.iter().find(|x| x.0 == v).ok_or(AppError::NotFound)?),
        None => current.as_deref().and_then(|c| versions.iter().find(|x| x.0 == c)),
    };
    let base = format!("{}/r/{}", s.base(), report);
    let frame_src = shown.map(|v| {
        let cap = state.keys.mint_cap(&user.id, &v.0, now() + CAP_TTL_SECS);
        let entry: String =
            v.2.split('/')
                .map(|seg| url::form_urlencoded::byte_serialize(seg.as_bytes()).collect::<String>())
                .collect::<Vec<_>>()
                .join("/");
        format!("/c/{cap}/{}/{entry}", v.0)
    });

    Ok(ui::shell(
        &title,
        Some(&user),
        "wide",
        html! {
            div.viewer-bar {
                span.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " a href=(s.base()) { (s.name) } " /" }
                h1 { (title) }
                @if archived.is_some() { span.badge { "archived" } }
                @if let Some(v) = shown {
                    span.muted { (ui::fmt_time(v.1)) " by " (v.6) }
                    @if Some(&v.0) == current.as_ref() { span.badge.ok { "current" } } @else { span.badge.warn { "not current" } }
                }
                details {
                    summary { (versions.len()) " versions" @if s.can_publish() { " · publish" } }
                    div.card {
                        table {
                            tr { th { "Published" } th { "By" } th { "Files" } th { "" } }
                            @for v in &versions {
                                tr {
                                    td { a href={ (base) "?v=" (v.0) } { (ui::fmt_time(v.1)) } }
                                    td { (v.6) }
                                    td { (v.3) " · " (ui::fmt_bytes(v.4)) @if v.5 != "[]" { " " span.badge.warn { "warnings" } } }
                                    td.actions {
                                        @if Some(&v.0) == current.as_ref() {
                                            span.badge.ok { "current" }
                                        } @else if s.can_publish() {
                                            form method="post" action={ (base) "/versions/" (v.0) "/promote" } {
                                                (ui::csrf(&user))
                                                button.secondary type="submit" { "Make current" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        @if s.can_publish() && archived.is_none() {
                            h2 { "Publish a new version" }
                            form.inline method="post" action={ (base) "/versions" } enctype="multipart/form-data" {
                                (ui::csrf(&user))
                                label { "File" input type="file" name="file" required accept=".html,.htm,.zip"; }
                                label { "Entry point" input type="text" name="entrypoint" placeholder="optional"; }
                                label { "Make current" input type="checkbox" name="promote" value="1" checked; }
                                button type="submit" { "Publish" }
                            }
                        }
                        @if s.can_manage() {
                            form method="post" action={ (base) "/archive" } {
                                (ui::csrf(&user))
                                button.danger type="submit" { @if archived.is_some() { "Unarchive" } @else { "Archive" } }
                            }
                        }
                    }
                }
            }
            @if let Some(src) = frame_src {
                iframe.report title=(title) sandbox=(SANDBOX) allow="fullscreen" referrerpolicy="no-referrer" src=(src) {}
            } @else {
                main { p.muted { "No version has been published yet." } }
            }
        },
    ))
}

async fn report_id_for(state: &AppState, s: &SpaceCtx, slug: &str) -> AppResult<String> {
    sqlx::query_scalar("SELECT id FROM reports WHERE space_id = ? AND slug = ?")
        .bind(&s.id)
        .bind(slug)
        .fetch_optional(&state.db.r)
        .await?
        .ok_or(AppError::NotFound)
}

async fn promote(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report, version)): Path<(String, String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_publish() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let report_id = report_id_for(&state, &s, &report).await?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query(
        "UPDATE reports SET current_version_id = ? WHERE id = ? \
         AND EXISTS (SELECT 1 FROM versions WHERE id = ? AND report_id = ? AND status = 'committed')",
    )
    .bind(&version)
    .bind(&report_id)
    .bind(&version)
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
        Event::ok(&s.org.id, "version.promoted").target("version", &version).detail(json!({"report": report_id})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

async fn toggle_archive(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let report_id = report_id_for(&state, &s, &report).await?;
    let mut tx = state.db.w.begin().await?;
    let archived: Option<i64> =
        sqlx::query_scalar("SELECT archived_at FROM reports WHERE id = ?").bind(&report_id).fetch_one(&mut *tx).await?;
    let (value, action) =
        if archived.is_some() { (None, "report.unarchived") } else { (Some(now()), "report.archived") };
    sqlx::query("UPDATE reports SET archived_at = ? WHERE id = ?")
        .bind(value)
        .bind(&report_id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, action).target("report", &report_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}
