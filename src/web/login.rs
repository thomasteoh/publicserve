//! Magic-link sign-in. PRD section 6.

use std::time::Duration;

use axum::Form;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use maud::html;
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Actor, Event, PLATFORM};
use crate::auth::{self, CurrentUser, LOGIN_TTL_SECS, MaybeUser};
use crate::crypto::{ct_eq, random_token, sha256};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult};
use crate::mail::Outgoing;
use crate::net::Client;
use crate::state::AppState;
use crate::web::ui;

const WINDOW: Duration = Duration::from_secs(15 * 60);

fn login_cookie_name(state: &AppState) -> String {
    state.cfg.cookie_name("ps_login")
}

fn anon(client: &Client, label: Option<&str>) -> Actor {
    Actor {
        kind: "anonymous",
        id: None,
        label: label.map(str::to_string),
        ip: client.audit_ip.clone(),
        user_agent: client.user_agent.clone(),
    }
}

pub async fn form(State(state): State<AppState>, MaybeUser(user): MaybeUser, jar: CookieJar) -> AppResult<Response> {
    if user.is_some() {
        return Ok(Redirect::to("/").into_response());
    }
    let admin_exists = auth::active_platform_admin_exists(&state.db.r).await?;
    let unconfigured = !admin_exists && state.cfg.bootstrap_admin_email.is_none();
    let jar = jar.add(auth::cookie(&state, login_cookie_name(&state), random_token(), Some(LOGIN_TTL_SECS)));
    let body = ui::shell(
        "Sign in",
        None,
        "narrow",
        html! {
            div.card {
                h1 { "Sign in" }
                @if unconfigured {
                    div.notice.warn {
                        "No platform admin exists yet and PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL isn't set, so nobody can sign in. "
                        "Set it and restart the container."
                    }
                } @else if !admin_exists {
                    div.notice { "First start. Sign in with the bootstrap admin address to become the platform admin." }
                }
                form.stack method="post" action="/login" {
                    label for="email" { "Email address" }
                    input #email type="email" name="email" required autocomplete="email" autofocus;
                    button type="submit" { "Email me a sign-in link" }
                }
            }
        },
    );
    Ok((jar, body).into_response())
}

#[derive(Deserialize)]
pub struct LoginForm {
    email: String,
}

pub async fn request(
    State(state): State<AppState>,
    client: Client,
    jar: CookieJar,
    Form(f): Form<LoginForm>,
) -> AppResult<Response> {
    let ip_key = format!("login-ip:{}", client.ip.map(|i| i.to_string()).unwrap_or_default());
    if !state.limiter.allow(&ip_key, 20, WINDOW) {
        return Err(AppError::TooManyRequests);
    }
    let Some(email) = auth::normalise_email(&f.email) else {
        return Err(AppError::BadRequest("That doesn't look like an email address.".into()));
    };

    // Past this point every branch shows the same page, so the response says
    // nothing about whether the address has an account.
    let sent = ui::shell(
        "Check your email",
        None,
        "narrow",
        html! {
            div.card {
                h1 { "Check your email" }
                p { "If " strong { (email) } " can sign in here, a link is on its way. It works once and expires in 15 minutes." }
                p.muted { "Nothing arrived? Check spam, or " a href="/login" { "try again" } "." }
            }
        },
    );

    if !state.limiter.allow(&format!("login-email:{email}"), 5, WINDOW) {
        return Ok(sent.into_response());
    }

    let mut tx = state.db.w.begin().await?;
    let admin_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE is_platform_admin = 1 AND status = 'active')")
            .fetch_one(&mut *tx)
            .await?;
    let eligible = if admin_exists {
        auth::user_by_email(&mut tx, &email).await?.is_some_and(|u| u.status != "disabled")
    } else {
        state.cfg.bootstrap_admin_email.as_deref() == Some(email.as_str())
    };
    if !eligible {
        tx.rollback().await?;
        return Ok(sent.into_response());
    }

    let t = now();
    sqlx::query("UPDATE login_tokens SET used_at = ? WHERE email = ? AND used_at IS NULL")
        .bind(t)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    let token = random_token();
    let browser_hash = jar.get(&login_cookie_name(&state)).map(|c| sha256(c.value().as_bytes()));
    sqlx::query(
        "INSERT INTO login_tokens (id, token_hash, email, browser_hash, request_ip, created_at, expires_at) VALUES (?,?,?,?,?,?,?)",
    )
    .bind(new_id())
    .bind(sha256(token.as_bytes()))
    .bind(&email)
    .bind(browser_hash)
    .bind(client.audit_ip.as_deref())
    .bind(t)
    .bind(t + LOGIN_TTL_SECS)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &state.keys, &anon(&client, Some(&email)), Event::ok(PLATFORM, "auth.link_requested"))
        .await?;
    tx.commit().await?;

    let link = state.cfg.url(&format!("/auth/verify?t={token}"));
    state.mailer.send_in_background(Outgoing {
        to: email.clone(),
        subject: "Your PublicServe sign-in link".into(),
        body: format!(
            "Use this link to sign in to PublicServe:\n\n{link}\n\nIt works once and expires in 15 minutes.\n\
             If you didn't ask for it, ignore this email.\n"
        ),
    });
    Ok(sent.into_response())
}

#[derive(Deserialize)]
pub struct TokenQuery {
    t: Option<String>,
}

/// GET shows a button rather than signing in, so mail scanners that prefetch
/// links can't consume the token.
pub async fn confirm(Query(q): Query<TokenQuery>) -> AppResult<Response> {
    let Some(t) = q.t.filter(|t| !t.is_empty() && t.len() < 100) else {
        return Err(AppError::BadRequest("This sign-in link is incomplete.".into()));
    };
    Ok(ui::shell(
        "Sign in",
        None,
        "narrow",
        html! {
            div.card {
                h1 { "Sign in to PublicServe" }
                form.stack method="post" action="/auth/verify" {
                    input type="hidden" name="t" value=(t);
                    button type="submit" { "Sign in" }
                }
            }
        },
    )
    .into_response())
}

#[derive(Deserialize)]
pub struct VerifyForm {
    t: String,
}

pub async fn verify(
    State(state): State<AppState>,
    client: Client,
    jar: CookieJar,
    Form(f): Form<VerifyForm>,
) -> AppResult<Response> {
    let ip_key = format!("verify-ip:{}", client.ip.map(|i| i.to_string()).unwrap_or_default());
    if !state.limiter.allow(&ip_key, 30, WINDOW) {
        return Err(AppError::TooManyRequests);
    }
    let failed = || {
        ui::message_page(
            "That link didn't work",
            "Sign-in links work once and expire after 15 minutes. Request a new one from the sign-in page.",
        )
        .into_response()
    };

    let t = now();
    let mut tx = state.db.w.begin().await?;
    let row: Option<(String, String, Option<Vec<u8>>, i64)> = sqlx::query_as(
        "SELECT id, email, browser_hash, expires_at FROM login_tokens WHERE token_hash = ? AND used_at IS NULL",
    )
    .bind(sha256(f.t.as_bytes()))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((token_id, email, browser_hash, expires_at)) = row.filter(|r| r.3 > t) else {
        audit::append(
            &mut tx,
            &state.keys,
            &anon(&client, None),
            Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "invalid_or_expired_link"})),
        )
        .await?;
        tx.commit().await?;
        return Ok(failed());
    };
    let _ = expires_at;
    sqlx::query("UPDATE login_tokens SET used_at = ? WHERE id = ?").bind(t).bind(&token_id).execute(&mut *tx).await?;

    let admin_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE is_platform_admin = 1 AND status = 'active')")
            .fetch_one(&mut *tx)
            .await?;
    let bootstrap = !admin_exists && state.cfg.bootstrap_admin_email.as_deref() == Some(email.as_str());

    let user = if bootstrap {
        let (u, _) = auth::ensure_user(&mut tx, &email).await?;
        sqlx::query("UPDATE users SET is_platform_admin = 1, status = 'active' WHERE id = ?")
            .bind(&u.id)
            .execute(&mut *tx)
            .await?;
        let actor = Actor {
            kind: "user",
            id: Some(u.id.clone()),
            label: Some(email.clone()),
            ip: client.audit_ip.clone(),
            user_agent: client.user_agent.clone(),
        };
        audit::append(&mut tx, &state.keys, &actor, Event::ok(PLATFORM, "platform.bootstrap").target("user", &u.id))
            .await?;
        u
    } else {
        match auth::user_by_email(&mut tx, &email).await? {
            Some(u) if u.status != "disabled" => u,
            _ => {
                audit::append(
                    &mut tx,
                    &state.keys,
                    &anon(&client, Some(&email)),
                    Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "no_active_user"})),
                )
                .await?;
                tx.commit().await?;
                return Ok(failed());
            }
        }
    };

    sqlx::query("UPDATE users SET status = 'active', last_login_at = ? WHERE id = ?")
        .bind(t)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    let same_browser = match (&browser_hash, jar.get(&login_cookie_name(&state))) {
        (Some(h), Some(c)) => ct_eq(h, &sha256(c.value().as_bytes())),
        _ => false,
    };
    let cookie = auth::create_session(&mut tx, &state, &user.id, &client).await?;
    let actor = Actor {
        kind: "user",
        id: Some(user.id.clone()),
        label: Some(email.clone()),
        ip: client.audit_ip.clone(),
        user_agent: client.user_agent.clone(),
    };
    audit::append(
        &mut tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, "auth.login").target("user", &user.id).detail(json!({"same_browser": same_browser})),
    )
    .await?;
    tx.commit().await?;

    let jar = jar.add(cookie).add(auth::removal(&state, login_cookie_name(&state)));
    Ok((jar, Redirect::to("/")).into_response())
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

pub async fn logout(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    jar: CookieJar,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ?")
        .bind(now())
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "auth.logout").target("user", &user.id),
    )
    .await?;
    tx.commit().await?;
    let jar = jar.add(auth::removal(&state, auth::session_cookie_name(&state)));
    Ok((jar, Redirect::to("/login")).into_response())
}
