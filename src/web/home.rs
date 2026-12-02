//! Landing page and account page.

use axum::Form;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use serde::Deserialize;

use crate::audit::{self, Event, PLATFORM};
use crate::auth::CurrentUser;
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::net::Client;
use crate::state::AppState;
use crate::web::ui;

pub async fn index(State(state): State<AppState>, user: CurrentUser) -> AppResult<Markup> {
    let orgs: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT o.slug, o.name, m.role, o.status FROM org_members m JOIN orgs o ON o.id = m.org_id \
         WHERE m.user_id = ? ORDER BY o.name",
    )
    .bind(&user.id)
    .fetch_all(&state.db.r)
    .await?;
    // Reports shared directly, outside any space the user belongs to.
    let shared: Vec<(String, String, String, Option<i64>)> = sqlx::query_as(
        "SELECT r.id, r.title, o.name, g.expires_at FROM report_grants g \
         JOIN reports r ON r.id = g.report_id AND r.archived_at IS NULL \
         JOIN orgs o ON o.id = r.org_id AND o.status = 'active' \
         WHERE g.user_id = ? AND (g.expires_at IS NULL OR g.expires_at > unixepoch()) \
           AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = r.org_id AND m.user_id = g.user_id \
                AND (m.role = 'admin' OR EXISTS (SELECT 1 FROM space_members sm WHERE sm.space_id = r.space_id AND sm.user_id = g.user_id))) \
         ORDER BY g.created_at DESC",
    )
    .bind(&user.id)
    .fetch_all(&state.db.r)
    .await?;

    Ok(ui::page(
        "Home",
        Some(&user),
        html! {
            @if !orgs.is_empty() || !shared.is_empty() { (crate::web::search::search_box("")) }
            @if !shared.is_empty() {
                h1 { "Shared with you" }
                table {
                    tr { th { "Report" } th { "From" } th { "Access until" } }
                    @for (id, title, org, exp) in &shared {
                        tr {
                            td { a href={ "/r/" (id) } { (title) } }
                            td { (org) }
                            td { (exp.map(ui::fmt_time).unwrap_or_else(|| "no expiry".into())) }
                        }
                    }
                }
                @if orgs.is_empty() { p.muted { "You're not a member of any organisation; you can read only what's been shared with you." } }
            }
            @if !orgs.is_empty() || shared.is_empty() { h1 { "Organisations" } }
            @if orgs.is_empty() && shared.is_empty() {
                div.card {
                    p { "You're not a member of any organisation yet." }
                    @if user.is_platform_admin {
                        p { "As platform admin you can " a href="/admin" { "create one" } " and invite its admin." }
                    } @else {
                        p.muted { "Ask an organisation admin to add you." }
                    }
                }
            } @else if !orgs.is_empty() {
                table {
                    tr { th { "Organisation" } th { "Your role" } th { "" } }
                    @for (slug, name, role, status) in &orgs {
                        tr {
                            td {
                                @if status == "active" { a href={ "/o/" (slug) } { (name) } } @else { (name) }
                            }
                            td { span.badge { (role) } }
                            td { @if status != "active" { span.badge.warn { "suspended" } } }
                        }
                    }
                }
            }
        },
    ))
}

pub async fn account(State(state): State<AppState>, user: CurrentUser) -> AppResult<Markup> {
    let mfa_section = crate::web::mfa::account_section(&state, &user).await?;
    let display_name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE id = ?").bind(&user.id).fetch_one(&state.db.r).await?;
    let sessions: Vec<(String, i64, i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, created_at, last_seen_at, ip, user_agent FROM sessions \
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_seen_at DESC",
    )
    .bind(&user.id)
    .bind(now())
    .fetch_all(&state.db.r)
    .await?;
    let linked: Vec<String> = sqlx::query_scalar("SELECT provider FROM user_identities WHERE user_id = ?")
        .bind(&user.id)
        .fetch_all(&state.db.r)
        .await?;

    Ok(ui::page(
        "Account",
        Some(&user),
        html! {
            h1 { "Account" }
            div.card {
                p { "Signed in as " strong { (user.email) } }
                form.inline method="post" action="/account/name" {
                    (ui::csrf(&user))
                    label { "Display name" input type="text" name="display_name" value=(display_name.as_deref().unwrap_or("")) maxlength="80" placeholder="Shown instead of your email"; }
                    button.secondary type="submit" { "Save" }
                }
            }
            (mfa_section)
            @if !state.cfg.oidc.is_empty() {
                h2 { "Sign-in providers" }
                div.card {
                    p.muted { "Link a provider to sign in with it. Once linked, it reaches this account whatever email it reports." }
                    @for p in state.cfg.oidc.iter() {
                        @if linked.contains(&p.id) {
                            form.inline method="post" action={ "/account/identities/" (p.id) "/unlink" } {
                                (ui::csrf(&user))
                                span { (p.label) " " span.badge.ok { "linked" } }
                                button.secondary type="submit" { "Unlink" }
                            }
                        } @else {
                            form.inline method="post" action={ "/account/link/" (p.id) } {
                                (ui::csrf(&user))
                                span { (p.label) }
                                button.secondary type="submit" { "Link" }
                            }
                        }
                    }
                }
            }
            h2 { "Your data" }
            div.card {
                p { a href="/account/export.json" { "Download everything PublicServe holds about you" } " as JSON: your account, memberships, shares, sessions and the activity recorded against you." }
                details {
                    summary { "Delete my account" }
                    form.stack method="post" action="/account/delete" {
                        (ui::csrf(&user))
                        p.muted { "This removes your email, name, memberships, shares and sessions, and signs you out everywhere. It can't be undone. Records of what you did stay in organisations' audit logs until their retention period removes them." }
                        label for="confirm" { "Type your email address to confirm" }
                        input #confirm type="email" name="confirm" required autocomplete="off";
                        button.danger type="submit" { "Delete my account" }
                    }
                }
            }
            h2 { "Active sessions" }
            table {
                tr { th { "Started" } th { "Last seen" } th { "IP" } th { "Browser" } th { "" } }
                @for (id, created, seen, ip, ua) in &sessions {
                    tr {
                        td { (ui::fmt_time(*created)) }
                        td { (ui::fmt_time(*seen)) }
                        td { (ip.as_deref().unwrap_or("")) }
                        td.muted { (ua.as_deref().unwrap_or("")) }
                        td.actions {
                            @if *id == user.session_id {
                                span.badge.ok { "this session" }
                            } @else {
                                form method="post" action={ "/account/sessions/" (id) "/revoke" } {
                                    (ui::csrf(&user))
                                    button.danger type="submit" { "Revoke" }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

pub async fn revoke_session(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(&id)
        .bind(&user.id)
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
        Event::ok(PLATFORM, "auth.session_revoked").target("session", &id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/account").into_response())
}

#[derive(Deserialize)]
pub struct NameForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    display_name: String,
}

pub async fn set_name(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Form(f): Form<NameForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let name = f.display_name.trim();
    if name.chars().count() > 80 || name.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("Display names can be up to 80 characters.".into()));
    }
    let value = (!name.is_empty()).then_some(name);
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE users SET display_name = ? WHERE id = ?").bind(value).bind(&user.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "user.display_name_changed")
            .target("user", &user.id)
            .detail(serde_json::json!({"to": value})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/account").into_response())
}

pub async fn export(State(state): State<AppState>, user: CurrentUser, client: Client) -> AppResult<Response> {
    let data = crate::governance::export_user(&state, &user.id).await?;
    let mut tx = state.db.w.begin().await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "user.data_exported").target("user", &user.id),
    )
    .await?;
    tx.commit().await?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/json".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, "attachment; filename=\"publicserve-my-data.json\"".to_string()),
        ],
        serde_json::to_string_pretty(&data).map_err(anyhow::Error::from)?,
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DeleteForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    confirm: String,
}

pub async fn unlink_identity(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(provider): Path<String>,
    Form(f): Form<crate::web::CsrfForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("DELETE FROM user_identities WHERE user_id = ? AND provider = ?")
        .bind(&user.id)
        .bind(&provider)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n > 0 {
        crate::audit::append(
            &mut tx,
            &state.keys,
            &user.actor(&client),
            crate::audit::Event::ok(crate::audit::PLATFORM, "auth.identity_unlinked")
                .target("user", &user.id)
                .detail(serde_json::json!({"provider": provider})),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(axum::response::Redirect::to("/account").into_response())
}

pub async fn delete_account(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    jar: axum_extra::extract::cookie::CookieJar,
    Form(f): Form<DeleteForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    if !f.confirm.trim().eq_ignore_ascii_case(&user.email) {
        return Err(AppError::BadRequest("That isn't your email address, so nothing was deleted.".into()));
    }
    if let Some(why) = crate::governance::erase_user(&state, &user.actor(&client), &user.id).await? {
        return Err(AppError::BadRequest(why));
    }
    let jar = jar.add(crate::auth::removal(&state, crate::auth::session_cookie_name(&state)));
    Ok((jar, ui::message_page("Account deleted", "Your account details have been removed and you've been signed out."))
        .into_response())
}
