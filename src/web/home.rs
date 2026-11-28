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

    Ok(ui::page(
        "Home",
        Some(&user),
        html! {
            h1 { "Organisations" }
            @if orgs.is_empty() {
                div.card {
                    p { "You're not a member of any organisation yet." }
                    @if user.is_platform_admin {
                        p { "As platform admin you can " a href="/admin" { "create one" } " and invite its admin." }
                    } @else {
                        p.muted { "Ask an organisation admin to add you." }
                    }
                }
            } @else {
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
    let sessions: Vec<(String, i64, i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, created_at, last_seen_at, ip, user_agent FROM sessions \
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_seen_at DESC",
    )
    .bind(&user.id)
    .bind(now())
    .fetch_all(&state.db.r)
    .await?;

    Ok(ui::page(
        "Account",
        Some(&user),
        html! {
            h1 { "Account" }
            div.card { p { "Signed in as " strong { (user.email) } } }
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
