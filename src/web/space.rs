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
/// Sandbox tokens for report content. Never `allow-same-origin`. Popups only
/// where the org allows them, because a new window can carry data anywhere.
/// PRD section 8.3.
pub fn sandbox(popups: bool) -> &'static str {
    if popups { "allow-scripts allow-popups allow-downloads" } else { "allow-scripts allow-downloads" }
}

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
        .route("/o/{org}/s/{space}/r/{report}/title", post(rename_title))
        .route("/o/{org}/s/{space}/r/{report}/slug", post(change_slug))
        .route("/o/{org}/s/{space}/r/{report}/move", get(move_preview).post(move_report))
        .route("/o/{org}/s/{space}/r/{report}/versions/{version}/withdraw", post(withdraw))
        .route("/o/{org}/s/{space}/rename", post(rename_space))
        .route("/o/{org}/s/{space}/retention", post(set_retention))
        .route("/o/{org}/s/{space}/delete", post(delete_space))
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
    let following = crate::web::notify::is_subscribed(&state.db.r, &user.id, "space", &s.id).await?;
    let (keep_versions, keep_days): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT keep_versions, keep_days FROM spaces WHERE id = ?")
            .bind(&s.id)
            .fetch_one(&state.db.r)
            .await?;

    Ok(ui::page(
        &s.name,
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " (s.name) }
            h1 { (s.name) }
            p.muted { "Your access: " span.badge { (s.effective_role()) } }
            (crate::web::notify::button(&user, "space", &s.id, following, &base))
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
                        label { input type="checkbox" name="notify" value="1"; " Email everyone who can read it" }
                        label { "Message for the email (optional)" } input type="text" name="message" maxlength="1000";
                        button type="submit" { "Publish" }
                    }
                }
            }
            @if s.org.is_admin() {
                details {
                    summary { "Space settings" }
                    div.card {
                        form.inline method="post" action={ (base) "/rename" } {
                            (ui::csrf(&user))
                            label { "Name" input type="text" name="name" value=(s.name) required maxlength="100"; }
                            button.secondary type="submit" { "Rename" }
                        }
                        form.inline method="post" action={ (base) "/retention" } {
                            (ui::csrf(&user))
                            label { "Keep the newest versions of each report" input type="number" name="keep_versions" min="1" max="10000" value=[keep_versions] placeholder="all"; }
                            label { "Keep versions for days" input type="number" name="keep_days" min="1" max="36500" value=[keep_days] placeholder="forever"; }
                            button.secondary type="submit" { "Save retention" }
                        }
                        p.muted { "Versions outside these limits are withdrawn by a daily job and the withdrawal is recorded. The current version is always kept." }
                        @if reports.is_empty() {
                            form method="post" action={ (base) "/delete" } {
                                (ui::csrf(&user))
                                button.danger type="submit" { "Delete this space" }
                            }
                        } @else {
                            p.muted { "A space can be deleted once it has no reports." }
                        }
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
    let promote = !form.field("promote").is_empty();
    let notify = (!form.field("notify").is_empty()).then(|| form.field("message").to_string());
    let (file, filename) = form.file.ok_or_else(|| bad("Choose a file to upload."))?;
    let kind = detect_kind(&file, filename.as_deref()).await?;
    let p = publish::publish(
        state,
        &user.actor(client),
        Target { org_id: &s.org.id, space_id: &s.id, slug, title: None, new_only: false },
        Upload { file, kind, filename, entrypoint: (!entry.is_empty()).then_some(entry), promote, notify },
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
    if slug_taken(&state.db.r, &s.id, &slug).await? {
        return Err(bad(format!(
            "The slug {slug} is in use in this space, by a report or as an old name of one. Upload a new version on that report's page."
        )));
    }
    let entry = form.field("entrypoint").trim().to_string();
    let notify = (!form.field("notify").is_empty()).then(|| form.field("message").to_string());
    let (file, filename) = form.file.ok_or_else(|| bad("Choose a file to upload."))?;
    let kind = detect_kind(&file, filename.as_deref()).await?;
    let p = publish::publish(
        state,
        &user.actor(client),
        Target { org_id: &s.org.id, space_id: &s.id, slug: &slug, title: Some(&title), new_only: true },
        Upload { file, kind, filename, entrypoint: (!entry.is_empty()).then_some(entry), promote: true, notify },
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
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let found: Option<(String, String, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT id, title, current_version_id, archived_at FROM reports WHERE space_id = ? AND slug = ?",
    )
    .bind(&s.id)
    .bind(&report)
    .fetch_optional(&state.db.r)
    .await?;
    let Some((report_id, title, current, archived)) = found else {
        // Renamed reports keep their old URLs working.
        let renamed: Option<String> = sqlx::query_scalar(
            "SELECT r.slug FROM report_aliases a JOIN reports r ON r.id = a.report_id WHERE a.space_id = ? AND a.slug = ?",
        )
        .bind(&s.id)
        .bind(&report)
        .fetch_optional(&state.db.r)
        .await?;
        let slug = renamed.ok_or(AppError::NotFound)?;
        let suffix =
            q.v.as_deref()
                .map(|v| format!("?v={}", url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()))
                .unwrap_or_default();
        return Ok(Redirect::permanent(&format!("{}/r/{slug}{suffix}", s.base())).into_response());
    };
    #[derive(sqlx::FromRow)]
    struct VersionRow {
        id: String,
        created_at: i64,
        entrypoint: String,
        file_count: i64,
        total_bytes: i64,
        warnings: String,
        author: String,
        withdrawn_at: Option<i64>,
    }
    let versions: Vec<VersionRow> = sqlx::query_as(
        "SELECT v.id, v.created_at, v.entrypoint, v.file_count, v.total_bytes, v.warnings, \
           COALESCE(u.display_name, u.email, v.created_by) AS author, v.withdrawn_at \
         FROM versions v LEFT JOIN users u ON u.id = v.created_by \
         WHERE v.report_id = ? AND v.status = 'committed' ORDER BY v.created_at DESC, v.id DESC",
    )
    .bind(&report_id)
    .fetch_all(&state.db.r)
    .await?;
    let other_spaces: Vec<(String, String)> = if s.org.is_admin() {
        sqlx::query_as("SELECT slug, name FROM spaces WHERE org_id = ? AND id != ? ORDER BY name")
            .bind(&s.org.id)
            .bind(&s.id)
            .fetch_all(&state.db.r)
            .await?
    } else {
        Vec::new()
    };

    let following = crate::web::notify::is_subscribed(&state.db.r, &user.id, "report", &report_id).await?;
    let readers =
        if s.can_manage() { who_can_read(&state, &s, &report_id, archived.is_some()).await? } else { Vec::new() };
    let share_panel =
        crate::web::share::panel(&state, &user, &s, &report_id, &format!("{}/r/{}", s.base(), report)).await?;
    let shown = match q.v.as_deref() {
        Some(v) => Some(versions.iter().find(|x| x.id == v && x.withdrawn_at.is_none()).ok_or(AppError::NotFound)?),
        None => current.as_deref().and_then(|c| versions.iter().find(|x| x.id == c)),
    };
    let base = format!("{}/r/{}", s.base(), report);
    let popups = crate::web::org::content_policy(&state.db.r, &s.org.id).await?.popups;
    let frame_src = shown.map(|v| {
        let cap = state.keys.mint_cap(&user.id, &v.id, now() + CAP_TTL_SECS);
        crate::web::share::content_src(&state, &cap, &v.id, &v.entrypoint)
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
                    span.muted { (ui::fmt_time(v.created_at)) " by " (v.author) }
                    @if Some(&v.id) == current.as_ref() { span.badge.ok { "current" } } @else { span.badge.warn { "not current" } }
                }
                (crate::web::notify::button(&user, "report", &report_id, following, &base))
                details {
                    summary { (versions.len()) " versions" @if s.can_publish() { " · publish" } }
                    div.card {
                        table {
                            tr { th { "Published" } th { "By" } th { "Files" } th { "" } }
                            @for v in &versions {
                                tr {
                                    td {
                                        @if v.withdrawn_at.is_some() { span.muted { (ui::fmt_time(v.created_at)) } }
                                        @else { a href={ (base) "?v=" (v.id) } { (ui::fmt_time(v.created_at)) } }
                                    }
                                    td { (v.author) }
                                    td { (v.file_count) " · " (ui::fmt_bytes(v.total_bytes)) @if v.warnings != "[]" { " " span.badge.warn { "warnings" } } }
                                    td.actions {
                                        @if v.withdrawn_at.is_some() {
                                            span.badge { "withdrawn" }
                                        } @else if Some(&v.id) == current.as_ref() {
                                            span.badge.ok { "current" }
                                        } @else {
                                            @if s.can_publish() {
                                                form method="post" action={ (base) "/versions/" (v.id) "/promote" } {
                                                    (ui::csrf(&user))
                                                    button.secondary type="submit" { "Make current" }
                                                }
                                            }
                                            @if s.can_manage() {
                                                " "
                                                form method="post" action={ (base) "/versions/" (v.id) "/withdraw" } {
                                                    (ui::csrf(&user))
                                                    button.danger type="submit" { "Withdraw" }
                                                }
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
                                label { "Email readers" input type="checkbox" name="notify" value="1"; }
                                label { "Message" input type="text" name="message" maxlength="1000" placeholder="optional"; }
                                button type="submit" { "Publish" }
                            }
                        }
                        @if s.can_publish() {
                            h2 { "Manage" }
                            form.inline method="post" action={ (base) "/title" } {
                                (ui::csrf(&user))
                                label { "Title" input type="text" name="title" value=(title) required maxlength="200"; }
                                button.secondary type="submit" { "Rename" }
                            }
                        }
                        @if s.can_manage() {
                            form.inline method="post" action={ (base) "/slug" } {
                                (ui::csrf(&user))
                                label { "Slug" input type="text" name="slug" value=(report) required pattern="[a-z0-9][a-z0-9-]{1,39}"; }
                                button.secondary type="submit" { "Change" }
                                span.muted { "The old slug keeps working for links and the publish API." }
                            }
                        }
                        @if !other_spaces.is_empty() {
                            form.inline method="get" action={ (base) "/move" } {
                                label { "Move to space" select name="to" { @for (sl, nm) in &other_spaces { option value=(sl) { (nm) } } } }
                                button.secondary type="submit" { "Review move" }
                            }
                        }
                        @if s.can_manage() {
                            h2 { "Who can read this right now" }
                            table {
                                tr { th { "Who" } th { "Why" } }
                                @for (who, why) in &readers { tr { td { (who) } td.muted { (why) } } }
                            }
                        }
                        (share_panel)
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
                iframe.report title=(title) sandbox=(sandbox(popups)) allow="fullscreen" referrerpolicy="no-referrer" src=(src) {}
            } @else {
                main { p.muted { "No version has been published yet." } }
            }
        },
    )
    .into_response())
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
         AND EXISTS (SELECT 1 FROM versions WHERE id = ? AND report_id = ? AND status = 'committed' AND withdrawn_at IS NULL)",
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
    crate::web::notify::enqueue(&mut tx, &report_id, &version, Some(&user.id), Some(&user.email), None).await?;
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

/// A slug is taken if a report uses it or keeps it as an alias.
pub async fn slug_taken<'e, E: sqlx::SqliteExecutor<'e>>(db: E, space_id: &str, slug: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM reports WHERE space_id = ?1 AND slug = ?2) \
         OR EXISTS (SELECT 1 FROM report_aliases WHERE space_id = ?1 AND slug = ?2)",
    )
    .bind(space_id)
    .bind(slug)
    .fetch_one(db)
    .await
}

#[derive(Deserialize)]
struct TitleForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    title: String,
}

async fn rename_title(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<TitleForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_publish() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let title = f.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(bad("Titles need 1 to 200 characters."));
    }
    let report_id = report_id_for(&state, &s, &report).await?;
    let mut tx = state.db.w.begin().await?;
    let old: String =
        sqlx::query_scalar("SELECT title FROM reports WHERE id = ?").bind(&report_id).fetch_one(&mut *tx).await?;
    sqlx::query("UPDATE reports SET title = ? WHERE id = ?").bind(title).bind(&report_id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "report.renamed").target("report", &report_id).detail(json!({"from": old, "to": title})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

#[derive(Deserialize)]
struct SlugForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    slug: String,
}

async fn change_slug(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<SlugForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let new = f.slug.trim().to_lowercase();
    if !crate::web::valid_slug(&new) {
        return Err(bad("Slugs need 2 to 40 lowercase letters, digits or hyphens."));
    }
    let report_id = report_id_for(&state, &s, &report).await?;
    if new == report {
        return Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response());
    }
    let mut tx = state.db.w.begin().await?;
    // Taking back one of this report's own old slugs is fine.
    sqlx::query("DELETE FROM report_aliases WHERE space_id = ? AND slug = ? AND report_id = ?")
        .bind(&s.id)
        .bind(&new)
        .bind(&report_id)
        .execute(&mut *tx)
        .await?;
    if slug_taken(&mut *tx, &s.id, &new).await? {
        return Err(bad(format!("The slug {new} is in use in this space, by a report or as an old name of one.")));
    }
    sqlx::query("UPDATE reports SET slug = ? WHERE id = ?").bind(&new).bind(&report_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO report_aliases (space_id, slug, report_id, created_at) VALUES (?,?,?,?)")
        .bind(&s.id)
        .bind(&report)
        .bind(&report_id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "report.slug_changed")
            .target("report", &report_id)
            .detail(json!({"from": report, "to": new})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("{}/r/{new}", s.base())).into_response())
}

async fn withdraw(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report, version)): Path<(String, String, String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    if !s.can_manage() {
        return Err(AppError::NotFound);
    }
    user.check_csrf(&f.csrf)?;
    let report_id = report_id_for(&state, &s, &report).await?;
    let mut tx = state.db.w.begin().await?;
    let current: Option<String> = sqlx::query_scalar("SELECT current_version_id FROM reports WHERE id = ?")
        .bind(&report_id)
        .fetch_one(&mut *tx)
        .await?;
    if current.as_deref() == Some(version.as_str()) {
        return Err(bad("That's the current version. Make another version current first."));
    }
    let n = sqlx::query(
        "UPDATE versions SET withdrawn_at = ? WHERE id = ? AND report_id = ? AND status = 'committed' AND withdrawn_at IS NULL",
    )
    .bind(now())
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
        Event::ok(&s.org.id, "version.withdrawn").target("version", &version).detail(json!({"report": report_id})),
    )
    .await?;
    tx.commit().await?;
    // Rows stay so audit references resolve; the content goes.
    crate::governance::remove_withdrawn_files(&state, &version).await?;
    Ok(Redirect::to(&format!("{}/r/{report}", s.base())).into_response())
}

#[derive(Deserialize)]
struct MoveQuery {
    to: String,
}

/// Who can read the report now versus after the move. Org admins see every space
/// either way, so only space members differ.
async fn access_change(state: &AppState, from_space: &str, to_space: &str) -> sqlx::Result<(Vec<String>, Vec<String>)> {
    let q = "SELECT COALESCE(u.display_name, u.email) FROM space_members sm JOIN users u ON u.id = sm.user_id \
             WHERE sm.space_id = ?1 AND sm.user_id NOT IN (SELECT user_id FROM space_members WHERE space_id = ?2) \
             AND sm.user_id NOT IN (SELECT user_id FROM org_members m JOIN spaces s ON s.org_id = m.org_id \
                                     WHERE s.id = ?1 AND m.role = 'admin') ORDER BY 1";
    let lose = sqlx::query_scalar(q).bind(from_space).bind(to_space).fetch_all(&state.db.r).await?;
    let gain = sqlx::query_scalar(q).bind(to_space).bind(from_space).fetch_all(&state.db.r).await?;
    Ok((gain, lose))
}

async fn target_space(state: &AppState, s: &SpaceCtx, to: &str) -> AppResult<(String, String)> {
    if !s.org.is_admin() || to == s.slug {
        return Err(AppError::NotFound);
    }
    sqlx::query_as("SELECT id, name FROM spaces WHERE org_id = ? AND slug = ?")
        .bind(&s.org.id)
        .bind(to)
        .fetch_optional(&state.db.r)
        .await?
        .ok_or(AppError::NotFound)
}

async fn move_preview(
    State(state): State<AppState>,
    user: CurrentUser,
    Path((org, space, report)): Path<(String, String, String)>,
    Query(q): Query<MoveQuery>,
) -> AppResult<Markup> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    let (to_id, to_name) = target_space(&state, &s, &q.to).await?;
    let report_id = report_id_for(&state, &s, &report).await?;
    let title: String =
        sqlx::query_scalar("SELECT title FROM reports WHERE id = ?").bind(&report_id).fetch_one(&state.db.r).await?;
    let (gain, lose) = access_change(&state, &s.id, &to_id).await?;
    let clash = slug_taken(&state.db.r, &to_id, &report).await?;
    let tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_tokens WHERE space_id = ? AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(&s.id)
    .bind(now())
    .fetch_one(&state.db.r)
    .await?;
    Ok(ui::page(
        "Move report",
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (s.org.slug) } { (s.org.name) } " / " a href=(s.base()) { (s.name) } " / move" }
            h1 { "Move " (title) " to " (to_name) }
            @if clash {
                div.notice.warn { (to_name) " already uses the slug " code { (report) } ". Change this report's slug first." }
            } @else {
                div.card {
                    h2 { "Will gain access" }
                    @if gain.is_empty() { p.muted { "Nobody." } } @else { ul { @for g in &gain { li { (g) } } } }
                    h2 { "Will lose access" }
                    @if lose.is_empty() { p.muted { "Nobody." } } @else { ul { @for l in &lose { li { (l) } } } }
                    p.muted { "Org admins keep access either way. Old links to this report stop working, because the space is part of the URL." }
                    @if tokens > 0 {
                        div.notice.warn { (tokens) " publish tokens are bound to " (s.name) ". Pipelines using them will create a new report there instead of updating this one." }
                    }
                    form method="post" action={ (s.base()) "/r/" (report) "/move" } {
                        (ui::csrf(&user))
                        input type="hidden" name="to" value=(q.to);
                        button.danger type="submit" { "Move it" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct MoveForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    to: String,
}

async fn move_report(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space, report)): Path<(String, String, String)>,
    Form(f): Form<MoveForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    user.check_csrf(&f.csrf)?;
    let (to_id, _) = target_space(&state, &s, &f.to).await?;
    let report_id = report_id_for(&state, &s, &report).await?;
    let (gain, lose) = access_change(&state, &s.id, &to_id).await?;
    let mut tx = state.db.w.begin().await?;
    if slug_taken(&mut *tx, &to_id, &report).await? {
        return Err(bad("The target space already uses this slug. Change the slug first."));
    }
    sqlx::query("DELETE FROM report_aliases WHERE report_id = ?").bind(&report_id).execute(&mut *tx).await?;
    sqlx::query("UPDATE reports SET space_id = ? WHERE id = ?").bind(&to_id).bind(&report_id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "report.moved").target("report", &report_id).detail(json!({
            "from": s.id, "to": to_id, "gained": gain, "lost": lose,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/s/{}/r/{report}", s.org.slug, f.to)).into_response())
}

#[derive(Deserialize)]
struct SpaceNameForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
}

async fn rename_space(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space)): Path<(String, String)>,
    Form(f): Form<SpaceNameForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    s.org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("Space names need 1 to 100 characters."));
    }
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE spaces SET name = ? WHERE id = ?").bind(name).bind(&s.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "space.renamed").target("space", &s.id).detail(json!({"from": s.name, "to": name})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&s.base()).into_response())
}

async fn delete_space(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    s.org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let reports: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM reports WHERE space_id = ?").bind(&s.id).fetch_one(&mut *tx).await?;
    if reports > 0 {
        return Err(bad("Only empty spaces can be deleted. Move or archive its reports elsewhere first."));
    }
    sqlx::query("DELETE FROM spaces WHERE id = ?").bind(&s.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "space.deleted").target("space", &s.id).detail(json!({"slug": s.slug, "name": s.name})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}", s.org.slug)).into_response())
}

#[derive(Deserialize)]
struct RetentionForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    keep_versions: Option<String>,
    keep_days: Option<String>,
}

fn opt_num(v: &Option<String>, range: std::ops::RangeInclusive<i64>, what: &str) -> AppResult<Option<i64>> {
    match v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(x) => x
            .parse()
            .ok()
            .filter(|n| range.contains(n))
            .map(Some)
            .ok_or_else(|| bad(format!("{what} must be between {} and {}.", range.start(), range.end()))),
    }
}

async fn set_retention(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((org, space)): Path<(String, String)>,
    Form(f): Form<RetentionForm>,
) -> AppResult<Response> {
    let s = space_ctx(&state.db.r, &user.id, &org, &space).await?;
    s.org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let keep_versions = opt_num(&f.keep_versions, 1..=10_000, "Versions to keep")?;
    let keep_days = opt_num(&f.keep_days, 1..=36_500, "Days to keep")?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE spaces SET keep_versions = ?, keep_days = ? WHERE id = ?")
        .bind(keep_versions)
        .bind(keep_days)
        .bind(&s.id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&s.org.id, "space.retention_changed").target("space", &s.id).detail(json!({
            "keep_versions": keep_versions, "keep_days": keep_days,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&s.base()).into_response())
}

/// Everyone who can read a report and why, from the same rules the server
/// enforces: org admins, space members, unexpired grants, live share links.
async fn who_can_read(
    state: &AppState,
    s: &SpaceCtx,
    report_id: &str,
    archived: bool,
) -> AppResult<Vec<(String, String)>> {
    let pool = &state.db.r;
    let mut out: Vec<(String, String)> = sqlx::query_as(
        "SELECT COALESCE(u.display_name || ' <' || u.email || '>', u.email) || CASE WHEN u.status = 'invited' THEN ' (not signed in yet)' ELSE '' END, 'org admin' \
         FROM org_members m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ? AND m.role = 'admin' AND u.status != 'disabled' ORDER BY u.email",
    )
    .bind(&s.org.id)
    .fetch_all(pool)
    .await?;
    out.extend(
        sqlx::query_as::<_, (String, String)>(
            "SELECT COALESCE(u.display_name || ' <' || u.email || '>', u.email) || CASE WHEN u.status = 'invited' THEN ' (not signed in yet)' ELSE '' END, 'space ' || sm.role \
             FROM space_members sm JOIN users u ON u.id = sm.user_id \
             JOIN org_members m ON m.user_id = u.id AND m.org_id = ? AND m.role != 'admin' \
             WHERE sm.space_id = ? AND u.status != 'disabled' ORDER BY u.email",
        )
        .bind(&s.org.id)
        .bind(&s.id)
        .fetch_all(pool)
        .await?,
    );
    // Grants and links stop working while a report is archived.
    if !archived {
        let grants: Vec<(String, Option<i64>)> = sqlx::query_as(
            "SELECT COALESCE(u.display_name || ' <' || u.email || '>', u.email) || CASE WHEN u.status = 'invited' THEN ' (not signed in yet)' ELSE '' END, g.expires_at \
             FROM report_grants g JOIN users u ON u.id = g.user_id \
             WHERE g.report_id = ? AND u.status != 'disabled' AND (g.expires_at IS NULL OR g.expires_at > unixepoch()) ORDER BY u.email",
        )
        .bind(report_id)
        .fetch_all(pool)
        .await?;
        out.extend(grants.into_iter().map(|(who, exp)| {
            (
                who,
                match exp {
                    Some(e) => format!("shared until {}", ui::fmt_time(e)),
                    None => "shared".into(),
                },
            )
        }));
        let links: Vec<(String, i64, Option<i64>, i64)> = sqlx::query_as(
            "SELECT label, expires_at, max_views, views FROM share_links \
             WHERE report_id = ? AND revoked_at IS NULL AND expires_at > unixepoch() AND (max_views IS NULL OR views < max_views)",
        )
        .bind(report_id)
        .fetch_all(pool)
        .await?;
        out.extend(links.into_iter().map(|(label, exp, max, views)| {
            let left = max.map(|m| format!(", {} views left", m - views)).unwrap_or_default();
            (format!("Anyone with the link \"{label}\""), format!("share link until {}{left}", ui::fmt_time(exp)))
        }));
    }
    Ok(out)
}
