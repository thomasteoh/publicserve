//! Platform admin: organisations, their admins, other platform admins, platform audit.
//! Platform admins see counts, never spaces, reports or ordinary members. PRD section 5.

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
struct EmailQuery {
    email: String,
}

async fn find_user(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EmailQuery>) -> AppResult<Markup> {
    user.require_platform_admin()?;
    let email = auth::normalise_email(&q.email).ok_or_else(|| bad("That email doesn't look right."))?;
    let found: Option<(String, String, String, bool, Option<i64>, i64)> = sqlx::query_as(
        "SELECT id, email, status, is_platform_admin, last_login_at, \
           (SELECT COUNT(*) FROM org_members m WHERE m.user_id = users.id) FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.db.r)
    .await?;
    Ok(ui::page(
        "Find a user",
        Some(&user),
        html! {
            div.crumbs { a href="/admin" { "Platform admin" } " / users" }
            h1 { "Find a user" }
            @match &found {
                None => div.card { p { "No account for " strong { (email) } "." } },
                Some((id, email, status, is_admin, last, orgs)) => div.card {
                    p { strong { (email) } " " span.badge { (status) } @if *is_admin { " " span.badge { "platform admin" } } }
                    p.muted { "Member of " (orgs) " organisations. Last sign-in " (last.map(ui::fmt_time).unwrap_or_else(|| "never".into())) "." }
                    @if *id != user.id {
                        form.inline method="post" action={ "/admin/users/" (id) "/status" } {
                            (ui::csrf(&user))
                            @if status == "disabled" {
                                input type="hidden" name="status" value="active";
                                button type="submit" { "Re-enable" }
                            } @else {
                                input type="hidden" name="status" value="disabled";
                                span.muted { "Disabling signs them out everywhere and blocks sign-in. Memberships are kept." }
                                button.danger type="submit" { "Disable" }
                            }
                        }
                        form.inline method="post" action={ "/admin/users/" (id) "/reset-mfa" } {
                            (ui::csrf(&user))
                            span.muted { "For a lost phone: removes their authenticator and recovery codes and signs them out. They set it up again at next sign-in if their role requires it." }
                            button.secondary type="submit" { "Reset two-step sign-in" }
                        }
                        form.inline method="post" action={ "/admin/users/" (id) "/erase" } {
                            (ui::csrf(&user))
                            span.muted { "Erasing removes their email, name, memberships and shares for good. Their past audit events stay until retention removes them." }
                            button.danger type="submit" { "Erase" }
                        }
                    }
                },
            }
        },
    ))
}

#[derive(Deserialize)]
struct UserStatusForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    status: String,
}

async fn set_user_status(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(user_id): Path<String>,
    Form(f): Form<UserStatusForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if user_id == user.id {
        return Err(bad("You can't change your own status."));
    }
    let mut tx = state.db.w.begin().await?;
    let row: Option<(String, String, Option<i64>)> =
        sqlx::query_as("SELECT email, status, last_login_at FROM users WHERE id = ?")
            .bind(&user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (email, current, last_login) = row.ok_or(AppError::NotFound)?;
    if email.ends_with("@erased.invalid") {
        return Err(bad("That account was erased and can't be used again."));
    }
    let (new_status, action) = match f.status.as_str() {
        "disabled" => ("disabled", "platform.user_disabled"),
        // A re-enabled account goes back to invited if they never signed in.
        "active" => (if last_login.is_some() { "active" } else { "invited" }, "platform.user_enabled"),
        _ => return Err(bad("Unknown status.")),
    };
    if current == new_status {
        let q: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
        return Ok(Redirect::to(&format!("/admin/users?email={q}")).into_response());
    }
    sqlx::query("UPDATE users SET status = ? WHERE id = ?").bind(new_status).bind(&user_id).execute(&mut *tx).await?;
    if new_status == "disabled" && active_platform_admins(&mut tx).await? == 0 {
        return Err(bad("That would leave no platform admin who can sign in."));
    }
    if new_status == "disabled" {
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
            .bind(now())
            .bind(&user_id)
            .execute(&mut *tx)
            .await?;
    }
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, action).target("user", &user_id).detail(json!({"email": email})),
    )
    .await?;
    tx.commit().await?;
    let q: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
    Ok(Redirect::to(&format!("/admin/users?email={q}")).into_response())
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

#[derive(Deserialize)]
struct CreateOrg {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    slug: String,
    admin_email: String,
}

async fn create_org(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Form(f): Form<CreateOrg>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("Give the organisation a name of up to 100 characters."));
    }
    let slug = f.slug.trim().to_lowercase();
    if !valid_slug(&slug) {
        return Err(bad(
            "The slug needs 2 to 40 lowercase letters, digits or hyphens, starting with a letter or digit.",
        ));
    }
    let email = auth::normalise_email(&f.admin_email).ok_or_else(|| bad("The admin email doesn't look right."))?;

    let mut tx = state.db.w.begin().await?;
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM orgs WHERE slug = ?)").bind(&slug).fetch_one(&mut *tx).await?;
    if taken {
        return Err(bad(format!("The slug {slug} is taken.")));
    }
    let org_id = new_id();
    sqlx::query("INSERT INTO orgs (id, slug, name, status, dek_wrapped, key_version, created_at, created_by) VALUES (?,?,?,'active',?,?,?,?)")
        .bind(&org_id)
        .bind(&slug)
        .bind(name)
        .bind(state.keys.new_wrapped_dek(&org_id))
        .bind(state.keys.version)
        .bind(now())
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    let actor = user.actor(&client);
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, "platform.org_created").target("org", &org_id).detail(json!({"slug": slug, "name": name})),
    )
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(&org_id, "org.created").target("org", &org_id).detail(json!({"slug": slug, "name": name})),
    )
    .await?;
    grant_admin(&mut tx, &state, &actor, &org_id, &email).await?;
    tx.commit().await?;

    state.mailer.send_in_background(auth::invite_mail(&state, &email, &format!("{name} (as organisation admin)")));
    Ok(Redirect::to(&format!("/admin/orgs/{org_id}")).into_response())
}

/// Makes `email` an admin of the org, creating the user if needed. Audits in both chains.
async fn grant_admin(
    conn: &mut SqliteConnection,
    state: &AppState,
    actor: &Actor,
    org_id: &str,
    email: &str,
) -> AppResult<()> {
    let (u, created) = auth::ensure_user(&mut *conn, email).await?;
    if u.status == "disabled" {
        return Err(bad(format!("{email} is disabled.")));
    }
    // Platform admins run the instance, not the organisations on it. Only an
    // org's own admins can let one in, from the org's members page.
    let platform_admin: bool = sqlx::query_scalar("SELECT is_platform_admin = 1 FROM users WHERE id = ?")
        .bind(&u.id)
        .fetch_one(&mut *conn)
        .await?;
    if platform_admin {
        return Err(bad("Platform admins can't make themselves or each other organisation admins. \
             An admin of the organisation can add them from its members page."));
    }
    let prior: Option<String> = sqlx::query_scalar("SELECT role FROM org_members WHERE org_id = ? AND user_id = ?")
        .bind(org_id)
        .bind(&u.id)
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(role) = prior {
        return Err(bad(format!(
            "{email} is already in this organisation as {role}. Its admins can change their role."
        )));
    }
    sqlx::query("INSERT INTO org_members (org_id, user_id, role, added_at, added_by) VALUES (?, ?, 'admin', ?, ?)")
        .bind(org_id)
        .bind(&u.id)
        .bind(now())
        .bind(actor.id.as_deref().unwrap_or("system"))
        .execute(&mut *conn)
        .await?;
    let detail = json!({"email": email, "role": "admin", "new_user": created});
    audit::append(
        &mut *conn,
        &state.keys,
        actor,
        Event::ok(PLATFORM, "platform.org_admin_added")
            .target("user", &u.id)
            .detail(json!({"org": org_id, "email": email})),
    )
    .await?;
    audit::append(
        &mut *conn,
        &state.keys,
        actor,
        Event::ok(org_id, "member.added").target("user", &u.id).detail(detail),
    )
    .await?;
    Ok(())
}

/// Platform admins who can sign in. Read inside the write transaction, so two
/// admins removing each other at once can't both succeed.
pub(crate) async fn active_platform_admins(conn: &mut SqliteConnection) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_platform_admin = 1 AND status = 'active'")
        .fetch_one(conn)
        .await
}

async fn load_org(state: &AppState, id: &str) -> AppResult<(String, String, String)> {
    sqlx::query_as("SELECT slug, name, status FROM orgs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db.r)
        .await?
        .ok_or(AppError::NotFound)
}

async fn org_detail(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Markup> {
    user.require_platform_admin()?;
    let (slug, name, status) = load_org(&state, &id).await?;
    let admins: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT u.id, u.email, u.status FROM org_members m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ? AND m.role = 'admin' ORDER BY u.email",
    )
    .bind(&id)
    .fetch_all(&state.db.r)
    .await?;
    let members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM org_members WHERE org_id = ?")
        .bind(&id)
        .fetch_one(&state.db.r)
        .await?;
    let spaces: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM spaces WHERE org_id = ?").bind(&id).fetch_one(&state.db.r).await?;
    let delete_after: Option<i64> =
        sqlx::query_scalar("SELECT delete_after FROM orgs WHERE id = ?").bind(&id).fetch_one(&state.db.r).await?;

    Ok(ui::page(
        &name,
        Some(&user),
        html! {
            div.crumbs { a href="/admin" { "Platform admin" } " / " (name) }
            h1 { (name) " " @if status != "active" { span.badge.warn { (status) } } }
            div.card {
                p { "Slug " code { (slug) } ". " (members) " members, " (spaces) " spaces." }
                form.inline method="post" action={ "/admin/orgs/" (id) "/rename" } {
                    (ui::csrf(&user))
                    label { "Rename" input type="text" name="name" value=(name) required maxlength="100"; }
                    button.secondary type="submit" { "Save" }
                }
            }
            h2 { "Organisation admins" }
            table {
                tr { th { "Email" } th { "Status" } th { "" } }
                @for (uid, email, ustatus) in &admins {
                    tr {
                        td { (email) }
                        td { span.badge { (ustatus) } }
                        td.actions {
                            @if admins.len() > 1 {
                                form method="post" action={ "/admin/orgs/" (id) "/admins/" (uid) "/remove" } {
                                    (ui::csrf(&user))
                                    button.danger type="submit" { "Remove from org" }
                                }
                            }
                        }
                    }
                }
            }
            div.card {
                form.inline method="post" action={ "/admin/orgs/" (id) "/admins" } {
                    (ui::csrf(&user))
                    label { "Invite another admin" input type="email" name="email" required; }
                    button type="submit" { "Invite" }
                }
            }
            h2 { "Deletion" }
            div.card {
                form.inline method="post" action={ "/admin/orgs/" (id) "/deletion" } {
                    (ui::csrf(&user))
                    @if let Some(at) = delete_after {
                        span { "Scheduled for " strong { (ui::fmt_time(at)) } ". Its admins have been emailed and see a warning." }
                        input type="hidden" name="action" value="cancel";
                        button type="submit" { "Cancel deletion" }
                    } @else {
                        span.muted { "Deletes the organisation, its reports and its audit log after a 14-day grace period. Its admins are emailed and can export the audit log meanwhile." }
                        input type="hidden" name="action" value="schedule";
                        button.danger type="submit" { "Schedule deletion" }
                    }
                }
            }
            h2 { "Status" }
            div.card {
                form.inline method="post" action={ "/admin/orgs/" (id) "/status" } {
                    (ui::csrf(&user))
                    @if status == "active" {
                        input type="hidden" name="status" value="suspended";
                        span.muted { "Suspending blocks members from the org and stops its tokens publishing. Nothing is deleted." }
                        button.danger type="submit" { "Suspend" }
                    } @else {
                        input type="hidden" name="status" value="active";
                        button type="submit" { "Reactivate" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct NameForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
}

async fn rename_org(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(id): Path<String>,
    Form(f): Form<NameForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("Give the organisation a name of up to 100 characters."));
    }
    let (_, old, _) = load_org(&state, &id).await?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE orgs SET name = ? WHERE id = ?").bind(name).bind(&id).execute(&mut *tx).await?;
    let actor = user.actor(&client);
    let detail = json!({"from": old, "to": name});
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, "platform.org_renamed").target("org", &id).detail(detail.clone()),
    )
    .await?;
    audit::append(&mut tx, &state.keys, &actor, Event::ok(&id, "org.renamed").target("org", &id).detail(detail))
        .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/admin/orgs/{id}")).into_response())
}

#[derive(Deserialize)]
struct StatusForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    status: String,
}

async fn set_status(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(id): Path<String>,
    Form(f): Form<StatusForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if f.status != "active" && f.status != "suspended" {
        return Err(bad("Unknown status."));
    }
    load_org(&state, &id).await?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE orgs SET status = ? WHERE id = ?").bind(&f.status).bind(&id).execute(&mut *tx).await?;
    let actor = user.actor(&client);
    let action = if f.status == "active" { "reactivated" } else { "suspended" };
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, &format!("platform.org_{action}")).target("org", &id),
    )
    .await?;
    audit::append(&mut tx, &state.keys, &actor, Event::ok(&id, &format!("org.{action}")).target("org", &id)).await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/admin/orgs/{id}")).into_response())
}

#[derive(Deserialize)]
struct EmailForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    email: String,
}

async fn add_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(id): Path<String>,
    Form(f): Form<EmailForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let email = auth::normalise_email(&f.email).ok_or_else(|| bad("That email doesn't look right."))?;
    let (_, name, _) = load_org(&state, &id).await?;
    let mut tx = state.db.w.begin().await?;
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT u.email FROM org_members m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ? AND m.role = 'admin' AND u.status <> 'disabled'",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await?;
    grant_admin(&mut tx, &state, &user.actor(&client), &id, &email).await?;
    tx.commit().await?;
    state.mailer.send_in_background(auth::invite_mail(&state, &email, &format!("{name} (as organisation admin)")));
    // Admins added from the platform side are worth a second look by the people
    // who already run the org.
    for to in existing {
        state.mailer.send_in_background(crate::mail::Outgoing {
            to,
            subject: format!("A new admin was added to {name} on PublicServe"),
            body: format!(
                "A platform admin ({}) made {email} an admin of {name}.\n\n\
                 If you didn't expect this, check the organisation's members and audit log:\n{}\n",
                user.email,
                state.cfg.url("/")
            ),
        });
    }
    Ok(Redirect::to(&format!("/admin/orgs/{id}")).into_response())
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

async fn remove_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((id, user_id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let admins = super::org::admin_count(&mut tx, &id).await?;
    let is_admin: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ? AND role = 'admin')",
    )
    .bind(&id)
    .bind(&user_id)
    .fetch_one(&mut *tx)
    .await?;
    if !is_admin {
        return Err(AppError::NotFound);
    }
    if admins <= 1 {
        return Err(bad("That's the organisation's last admin. Invite another admin first."));
    }
    let (spaces, grants) = super::org::drop_content_access(&mut tx, &id, &user_id).await?;
    sqlx::query("DELETE FROM org_members WHERE org_id = ? AND user_id = ?")
        .bind(&id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    let actor = user.actor(&client);
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, "platform.org_admin_removed").target("user", &user_id).detail(json!({"org": id})),
    )
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(&id, "member.removed")
            .target("user", &user_id)
            .detail(json!({"role": "admin", "spaces_removed": spaces, "shares_removed": grants})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/admin/orgs/{id}")).into_response())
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

#[derive(Deserialize)]
struct DeletionForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    action: String,
}

async fn set_deletion(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(id): Path<String>,
    Form(f): Form<DeletionForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let (_, name, _) = load_org(&state, &id).await?;
    let when = match f.action.as_str() {
        "schedule" => Some(now() + crate::governance::DELETION_GRACE_DAYS * 86400),
        "cancel" => None,
        _ => return Err(bad("Unknown action.")),
    };
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE orgs SET delete_after = ? WHERE id = ?").bind(when).bind(&id).execute(&mut *tx).await?;
    let actor = user.actor(&client);
    let (p, o) = if when.is_some() {
        ("platform.org_deletion_scheduled", "org.deletion_scheduled")
    } else {
        ("platform.org_deletion_cancelled", "org.deletion_cancelled")
    };
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, p).target("org", &id).detail(json!({"delete_after": when})),
    )
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(&id, o).target("org", &id).detail(json!({"delete_after": when})),
    )
    .await?;
    let admins: Vec<String> = sqlx::query_scalar(
        "SELECT u.email FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.role = 'admin' AND u.status = 'active'",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    for to in admins {
        let body = match when {
            Some(at) => format!(
                "{name} is scheduled to be deleted from PublicServe on {}.\n\nEverything in it, including reports and the audit log, \
                 will be removed then. If you need the audit log, export it from the organisation's audit page before that date.\n\n\
                 If this is a mistake, contact your PublicServe administrator.\n",
                ui::fmt_time(at)
            ),
            None => {
                format!("The scheduled deletion of {name} from PublicServe has been cancelled. Nothing was removed.\n")
            }
        };
        state.mailer.send_in_background(crate::mail::Outgoing {
            to,
            subject: format!("{name}: scheduled deletion on PublicServe"),
            body,
        });
    }
    Ok(Redirect::to(&format!("/admin/orgs/{id}")).into_response())
}

async fn erase_user(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(user_id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if user_id == user.id {
        return Err(bad("Erase your own account from your account page."));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = ?)")
        .bind(&user_id)
        .fetch_one(&state.db.r)
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    if let Some(why) = crate::governance::erase_user(&state, &user.actor(&client), &user_id).await? {
        return Err(bad(why));
    }
    Ok(ui::message_page("Erased", "The account's email, name, memberships, shares and sessions are gone.")
        .into_response())
}

async fn reset_mfa(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(user_id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    if user_id == user.id {
        return Err(bad("Ask another platform admin to reset yours."));
    }
    let mut tx = state.db.w.begin().await?;
    let n =
        sqlx::query("DELETE FROM user_totp WHERE user_id = ?").bind(&user_id).execute(&mut *tx).await?.rows_affected();
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(&user_id).execute(&mut *tx).await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    if n == 0 {
        return Err(bad("They don't have two-step sign-in set up."));
    }
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "platform.mfa_reset").target("user", &user_id),
    )
    .await?;
    tx.commit().await?;
    Ok(ui::message_page(
        "Two-step sign-in reset",
        "Their authenticator and recovery codes are removed and they've been signed out.",
    )
    .into_response())
}
