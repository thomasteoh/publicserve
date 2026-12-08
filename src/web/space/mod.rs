//! Spaces and their members and settings. Reports within a space are in
//! `report`. PRD sections 5, 7, 8.1.

mod report;

pub use report::slug_taken;
use report::*;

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
