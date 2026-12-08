//! Platform admin: organisations, their admins, other platform admins, platform audit.
//! Platform admins see counts, never spaces, reports or ordinary members. PRD section 5.
//! Organisations are in `orgs`, people in `users`.

mod orgs;
mod users;

use orgs::*;
use users::*;

use axum::Form;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;
use sqlx::SqliteConnection;

use crate::audit::{self, Actor, Event, PLATFORM};
use crate::auth::{self, CurrentUser};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult, bad};
use crate::net::Client;
use crate::state::AppState;
use crate::web::{BeforeQuery, ui, valid_slug};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(index))
        .route("/admin/orgs", post(create_org))
        .route("/admin/orgs/{id}", get(org_detail))
        .route("/admin/orgs/{id}/rename", post(rename_org))
        .route("/admin/orgs/{id}/status", post(set_status))
        .route("/admin/orgs/{id}/deletion", post(set_deletion))
        .route("/admin/orgs/{id}/admins", post(add_admin))
        .route("/admin/orgs/{id}/admins/{user_id}/remove", post(remove_admin))
        .route("/admin/platform-admins", post(add_platform_admin))
        .route("/admin/platform-admins/{user_id}/remove", post(remove_platform_admin))
        .route("/admin/audit", get(audit_page))
        .route("/admin/users", get(find_user))
        .route("/admin/users/{user_id}/status", post(set_user_status))
        .route("/admin/users/{user_id}/erase", post(erase_user))
        .route("/admin/users/{user_id}/reset-mfa", post(reset_mfa))
        .route("/admin/jobs/{name}/run", post(run_job))
}

async fn index(State(state): State<AppState>, user: CurrentUser) -> AppResult<Markup> {
    user.require_platform_admin()?;
    let orgs: Vec<(String, String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT o.id, o.slug, o.name, o.status, \
           (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id), \
           (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id AND m.role = 'admin') \
         FROM orgs o ORDER BY o.name",
    )
    .fetch_all(&state.db.r)
    .await?;
    let admins: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, email, status FROM users WHERE is_platform_admin = 1 ORDER BY email")
            .fetch_all(&state.db.r)
            .await?;
    let jobs = crate::jobs::status(&state.db.r).await?;
    let audit_broken = crate::jobs::audit_broken(&state.db.r).await?;
    let undelivered: i64 = sqlx::query_scalar(concat!(
        "SELECT COUNT(*) FROM mail_queue WHERE sent_at IS NULL AND attempts >= ",
        crate::web::notify::max_attempts!()
    ))
    .fetch_one(&state.db.r)
    .await?;

    Ok(ui::page(
        "Platform admin",
        Some(&user),
        html! {
            @if audit_broken {
                div.notice.warn {
                    strong { "Audit verification failed. " }
                    "An audit chain no longer verifies, which means the database was changed outside PublicServe. "
                    "See the job error below and run " code { "publicserve audit-verify" } " on the host."
                }
            }
            h1 { "Platform admin" }
            p.muted { "You manage organisations and their admins here. You can't see their spaces or reports unless an org admin adds you." }
            h2 { "Organisations" }
            @if orgs.is_empty() { p.muted { "None yet." } } @else {
                table {
                    tr { th { "Name" } th { "Slug" } th { "Members" } th { "Admins" } th { "Status" } }
                    @for (id, slug, name, status, members, admin_count) in &orgs {
                        tr {
                            td { a href={ "/admin/orgs/" (id) } { (name) } }
                            td { code { (slug) } }
                            td { (members) }
                            td { (admin_count) }
                            td { @if status == "active" { span.badge.ok { "active" } } @else { span.badge.warn { (status) } } }
                        }
                    }
                }
            }
            div.card {
                h2 { "Create an organisation" }
                form.inline method="post" action="/admin/orgs" {
                    (ui::csrf(&user))
                    label { "Name" input type="text" name="name" required maxlength="100"; }
                    label { "Slug" input type="text" name="slug" required pattern="[a-z0-9][a-z0-9-]{1,39}" placeholder="acme"; }
                    label { "First admin's email" input type="email" name="admin_email" required; }
                    button type="submit" { "Create and invite" }
                }
            }
            h2 { "Platform admins" }
            table {
                tr { th { "Email" } th { "Status" } th { "" } }
                @for (id, email, status) in &admins {
                    tr {
                        td { (email) }
                        td { span.badge { (status) } }
                        td.actions {
                            @if *id != user.id {
                                form method="post" action={ "/admin/platform-admins/" (id) "/remove" } {
                                    (ui::csrf(&user))
                                    button.danger type="submit" { "Remove" }
                                }
                            }
                        }
                    }
                }
            }
            div.card {
                form.inline method="post" action="/admin/platform-admins" {
                    (ui::csrf(&user))
                    label { "Add platform admin" input type="email" name="email" required; }
                    button type="submit" { "Add" }
                }
            }
            h2 { "Find a user" }
            div.card {
                p.muted { "Look up one person by exact email to disable or re-enable their account everywhere. There's deliberately no list of every user." }
                form.inline method="get" action="/admin/users" {
                    label { "Email" input type="email" name="email" required; }
                    button.secondary type="submit" { "Look up" }
                }
            }
            h2 { "Background jobs" }
            @if undelivered > 0 {
                div.notice.warn {
                    (undelivered) " update notification(s) couldn't be delivered after a day of retries. "
                    "Check the mail server settings; the notify job's last error says what went wrong."
                }
            }
            table {
                tr { th { "Job" } th { "Last run" } th { "Result" } th { "Next run" } th { "" } }
                @for j in &jobs {
                    tr {
                        td { code { (j.name) } }
                        td { (j.last_run_at.map(ui::fmt_time).unwrap_or_else(|| "never".into())) }
                        td {
                            @match j.last_ok {
                                Some(true) => span.badge.ok { "ok" },
                                Some(false) => { span.badge.warn { "failed" } " " span.muted { (j.last_error.as_deref().unwrap_or("")) } },
                                None => span.badge { "not run" },
                            }
                        }
                        td { @if state.jobs.is_running(&j.name) { span.badge { "running" } } @else { (ui::fmt_time(j.next_run_at)) } }
                        td.actions {
                            form method="post" action={ "/admin/jobs/" (j.name) "/run" } {
                                (ui::csrf(&user))
                                button.secondary type="submit" { "Run now" }
                            }
                        }
                    }
                }
            }
            p { a href="/admin/audit" { "Platform audit log" } }
        },
    ))
}

#[derive(Deserialize)]
struct CsrfOnly {
    #[serde(rename = "_csrf")]
    csrf: String,
}

async fn run_job(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(name): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if !crate::jobs::JOBS.iter().any(|j| j.name == name) {
        return Err(AppError::NotFound);
    }
    let mut tx = state.db.w.begin().await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "platform.job_run").detail(json!({"job": name})),
    )
    .await?;
    tx.commit().await?;
    crate::jobs::request(&state, &name).await?;
    Ok(Redirect::to("/admin").into_response())
}

/// Platform admins who can sign in. Read inside the write transaction, so two
/// admins removing each other at once can't both succeed.
pub(crate) async fn active_platform_admins(conn: &mut SqliteConnection) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_platform_admin = 1 AND status = 'active'")
        .fetch_one(conn)
        .await
}

#[derive(Deserialize)]
struct EmailForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    email: String,
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

async fn add_platform_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Form(f): Form<EmailForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let email = auth::normalise_email(&f.email).ok_or_else(|| bad("That email doesn't look right."))?;
    let mut tx = state.db.w.begin().await?;
    let (u, _) = auth::ensure_user(&mut tx, &email).await?;
    if u.status == "disabled" {
        return Err(bad(format!("{email} is disabled. Enable the account first.")));
    }
    sqlx::query("UPDATE users SET is_platform_admin = 1 WHERE id = ?").bind(&u.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "platform.admin_added").target("user", &u.id).detail(json!({"email": email})),
    )
    .await?;
    tx.commit().await?;
    state.mailer.send_in_background(auth::invite_mail(&state, &email, "PublicServe (as platform admin)"));
    Ok(Redirect::to("/admin").into_response())
}

async fn remove_platform_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(user_id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if user_id == user.id {
        return Err(bad("You can't remove yourself. Ask another platform admin."));
    }
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("UPDATE users SET is_platform_admin = 0 WHERE id = ? AND is_platform_admin = 1")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    if active_platform_admins(&mut tx).await? == 0 {
        return Err(bad("That would leave no platform admin who can sign in."));
    }
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "platform.admin_removed").target("user", &user_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/admin").into_response())
}

async fn audit_page(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Query(q): Query<BeforeQuery>,
) -> AppResult<Markup> {
    user.require_platform_admin()?;
    let rows = audit::page(&state.db.r, PLATFORM, q.before, 100).await?;
    let names = audit::target_names(&state.db.r, &rows, None).await?;
    let checked = q.fingerprint_result(&state.db.r, PLATFORM).await?;
    let mut tx = state.db.w.begin().await?;
    audit::append(&mut tx, &state.keys, &user.actor(&client), Event::ok(PLATFORM, "audit.read")).await?;
    tx.commit().await?;
    Ok(ui::page(
        "Platform audit",
        Some(&user),
        html! {
            div.crumbs { a href="/admin" { "Platform admin" } " / audit" }
            h1 { "Platform audit log" }
            p.muted { "Sign-ins, organisation changes and platform admin changes. Organisation activity is in each organisation's own log." }
            (ui::fingerprint_check("/admin/audit", checked))
            (ui::audit_table(&rows, &names, "/admin/audit"))
        },
    ))
}
