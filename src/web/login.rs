//! Magic-link sign-in. PRD section 6.

use std::time::Duration;

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use maud::html;
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, Actor, Event, PLATFORM};
use crate::auth::{self, LOGIN_TTL_SECS, MaybeUser};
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
    let pending = auth::bootstrap_pending(&state.db.r).await?;
    let unconfigured = pending && state.cfg.bootstrap_admin_email.is_none();
    // Keep an existing nonce: a second tab or "try again" mustn't orphan a link
    // already sent to this browser, which strict binding would then refuse.
    let nonce = jar.get(&login_cookie_name(&state)).map(|c| c.value().to_string()).unwrap_or_else(random_token);
    let jar = jar.add(auth::cookie(&state, login_cookie_name(&state), nonce, Some(LOGIN_TTL_SECS)));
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
                } @else if pending {
                    div.notice { "First start. Sign in with the bootstrap admin address to become the platform admin." }
                }
                @for provider in &state.cfg.oidc {
                    p { a.btn-provider href={ "/auth/oidc/" (provider.id) } { "Sign in with " (provider.label) } }
                }
                @if !state.cfg.oidc.is_empty() { p.muted { "Or sign in with a link sent to your email:" } }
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
    let ip_key = format!("login-ip:{}", client.rate_key);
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
    let eligible = if bootstrap_open(&mut tx).await? {
        state.cfg.bootstrap_admin_email.as_deref() == Some(email.as_str())
    } else {
        auth::user_by_email(&mut tx, &email).await?.is_some_and(|u| u.status != "disabled")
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
    let ip_key = format!("verify-ip:{}", client.rate_key);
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
    let Some((token_id, email, browser_hash, _)) = row.filter(|r| r.3 > t) else {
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

    // Strict binding: if any of the person's organisations requires it, the link
    // only works in the browser that asked for it. Checked before the link is
    // used up, so the right browser can still open it.
    let same_browser = match (&browser_hash, jar.get(&login_cookie_name(&state))) {
        (Some(h), Some(c)) => ct_eq(h, &sha256(c.value().as_bytes())),
        _ => false,
    };
    if !same_browser {
        let strict: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users u JOIN org_members m ON m.user_id = u.id \
             JOIN org_settings s ON s.org_id = m.org_id WHERE u.email = ? AND s.strict_link_browser = 1)",
        )
        .bind(&email)
        .fetch_one(&mut *tx)
        .await?;
        if strict {
            audit::append(
                &mut tx,
                &state.keys,
                &anon(&client, Some(&email)),
                Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "different_browser"})),
            )
            .await?;
            tx.commit().await?;
            return Ok(ui::message_page(
                "Open this link where you asked for it",
                "Your organisation requires sign-in links to be opened in the same browser that requested them. \
                 Open the link in that browser, or request a new link from this one.",
            )
            .into_response());
        }
    }
    sqlx::query("UPDATE login_tokens SET used_at = ? WHERE id = ?").bind(t).bind(&token_id).execute(&mut *tx).await?;

    let Some(user) = resolve_user(&mut tx, &state, &client, &email).await? else {
        audit::append(
            &mut tx,
            &state.keys,
            &anon(&client, Some(&email)),
            Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "no_active_user"})),
        )
        .await?;
        tx.commit().await?;
        return Ok(failed());
    };
    let cookie =
        finish_login(&mut tx, &state, &client, &user, "email", false, json!({"same_browser": same_browser})).await?;
    tx.commit().await?;
    let jar = jar.add(cookie).add(auth::removal(&state, login_cookie_name(&state)));
    Ok((jar, Redirect::to("/")).into_response())
}

/// Whether the instance is still waiting for its first platform admin. Once the
/// bootstrap email has signed in, it never works that way again, even if every
/// platform admin is later removed: `publicserve add-platform-admin` recovers.
async fn bootstrap_open(tx: &mut sqlx::SqliteConnection) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT bootstrapped_at IS NULL FROM instance WHERE id = 1").fetch_one(tx).await
}

/// The account an authenticated email belongs to: existing and not disabled,
/// or the bootstrap admin before the instance has one. Nobody else gets in
/// until then, by any sign-in method.
async fn resolve_user(
    tx: &mut sqlx::SqliteConnection,
    state: &AppState,
    client: &Client,
    email: &str,
) -> AppResult<Option<auth::UserRow>> {
    if bootstrap_open(&mut *tx).await? {
        if state.cfg.bootstrap_admin_email.as_deref() != Some(email) {
            return Ok(None);
        }
        let (u, _) = auth::ensure_user(&mut *tx, email).await?;
        sqlx::query("UPDATE users SET is_platform_admin = 1, status = 'active' WHERE id = ?")
            .bind(&u.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE instance SET bootstrapped_at = ? WHERE id = 1").bind(now()).execute(&mut *tx).await?;
        let actor = Actor {
            kind: "user",
            id: Some(u.id.clone()),
            label: Some(email.to_string()),
            ip: client.audit_ip.clone(),
            user_agent: client.user_agent.clone(),
        };
        audit::append(&mut *tx, &state.keys, &actor, Event::ok(PLATFORM, "platform.bootstrap").target("user", &u.id))
            .await?;
        return Ok(Some(u));
    }
    Ok(auth::user_by_email(&mut *tx, email).await?.filter(|u| u.status != "disabled"))
}

/// Activates the account, creates the session and records the sign-in. If the
/// account needs a second factor, the session asks for it on the next page.
async fn finish_login(
    tx: &mut sqlx::SqliteConnection,
    state: &AppState,
    client: &Client,
    user: &auth::UserRow,
    method: &str,
    mfa_done: bool,
    detail: serde_json::Value,
) -> AppResult<axum_extra::extract::cookie::Cookie<'static>> {
    sqlx::query("UPDATE users SET status = 'active', last_login_at = ? WHERE id = ?")
        .bind(now())
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    let cookie = auth::create_session(&mut *tx, state, &user.id, client, method, mfa_done).await?;
    let actor = Actor {
        kind: "user",
        id: Some(user.id.clone()),
        label: Some(user.email.clone()),
        ip: client.audit_ip.clone(),
        user_agent: client.user_agent.clone(),
    };
    let mut detail = detail;
    detail["method"] = json!(method);
    audit::append(
        &mut *tx,
        &state.keys,
        &actor,
        Event::ok(PLATFORM, "auth.login").target("user", &user.id).detail(detail),
    )
    .await?;
    Ok(cookie)
}

// --- OpenID Connect ------------------------------------------------------------------

const OIDC_TTL_SECS: i64 = 600;

fn oidc_cookie_name(state: &AppState) -> String {
    state.cfg.cookie_name("ps_oidc")
}

fn provider<'a>(state: &'a AppState, id: &str) -> AppResult<&'a crate::oidc::Provider> {
    state.cfg.oidc.iter().find(|p| p.id == id).ok_or(AppError::NotFound)
}

fn redirect_uri(state: &AppState, id: &str) -> String {
    state.cfg.url(&format!("/auth/oidc/{id}/callback"))
}

pub async fn oidc_start(
    State(state): State<AppState>,
    client: Client,
    jar: CookieJar,
    Path(id): Path<String>,
) -> AppResult<Response> {
    begin_oidc(&state, &client, jar, &id, None).await
}

/// Links a provider to the signed-in account, so later sign-ins through it
/// reach this account whatever email the provider reports.
pub async fn oidc_link(
    State(state): State<AppState>,
    user: crate::auth::CurrentUser,
    client: Client,
    jar: CookieJar,
    Path(id): Path<String>,
    axum::Form(f): axum::Form<CsrfForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    begin_oidc(&state, &client, jar, &id, Some(&user.id)).await
}

async fn begin_oidc(
    state: &AppState,
    client: &Client,
    jar: CookieJar,
    id: &str,
    link_user: Option<&str>,
) -> AppResult<Response> {
    let id = id.to_string();
    let p = provider(state, &id)?;
    let ip_key = format!("oidc-ip:{}", client.rate_key);
    if !state.limiter.allow(&ip_key, 30, WINDOW) {
        return Err(AppError::TooManyRequests);
    }
    let d = crate::oidc::discover(p).await.map_err(|e| {
        tracing::warn!(error = %e, provider = %id, "provider discovery failed");
        AppError::BadRequest(format!(
            "{} isn't answering right now. Try again, or sign in with an email link.",
            p.label
        ))
    })?;
    let (state_token, nonce, verifier, binding) = (random_token(), random_token(), random_token(), random_token());
    let t = now();
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < ?").bind(t - OIDC_TTL_SECS).execute(&state.db.w).await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state_hash, provider, nonce, verifier, browser_hash, created_at, link_user_id) \
         VALUES (?,?,?,?,?,?,?)",
    )
    .bind(sha256(state_token.as_bytes()))
    .bind(&id)
    .bind(&nonce)
    .bind(&verifier)
    .bind(sha256(binding.as_bytes()))
    .bind(t)
    .bind(link_user)
    .execute(&state.db.w)
    .await?;
    let url = crate::oidc::authorize_url(p, &d, &redirect_uri(state, &id), &state_token, &nonce, &verifier);
    let jar = jar.add(auth::cookie(state, oidc_cookie_name(state), binding, Some(OIDC_TTL_SECS)));
    Ok((jar, Redirect::to(&url)).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    client: Client,
    jar: CookieJar,
    crate::auth::MaybeUser(current): crate::auth::MaybeUser,
    Path(id): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> AppResult<Response> {
    let p = provider(&state, &id)?.clone();
    let fail = |msg: &str| ui::message_page("Sign-in didn't work", msg).into_response();
    if q.error.is_some() {
        return Ok(fail(&format!(
            "{} didn't complete the sign-in. Try again, or sign in with an email link.",
            p.label
        )));
    }
    let (Some(code), Some(st)) = (q.code, q.state) else { return Ok(fail("The sign-in response was incomplete.")) };

    let row: Option<(String, String, Vec<u8>, i64, Option<String>)> = sqlx::query_as(
        "DELETE FROM oidc_logins WHERE state_hash = ? AND provider = ? \
         RETURNING nonce, verifier, browser_hash, created_at, link_user_id",
    )
    .bind(sha256(st.as_bytes()))
    .bind(&id)
    .fetch_optional(&state.db.w)
    .await?;
    let Some((nonce, verifier, browser_hash, created, link_user)) = row.filter(|r| r.3 > now() - OIDC_TTL_SECS) else {
        return Ok(fail("That sign-in attempt expired or was already used. Start again from the sign-in page."));
    };
    let same_browser =
        jar.get(&oidc_cookie_name(&state)).is_some_and(|c| ct_eq(&browser_hash, &sha256(c.value().as_bytes())));
    if !same_browser {
        return Ok(fail("Finish signing in in the same browser you started in."));
    }
    let _ = created;

    let claims = match crate::oidc::complete(&p, &code, &verifier, &redirect_uri(&state, &id), &nonce).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, provider = %id, "oidc sign-in failed");
            let mut tx = state.db.w.begin().await?;
            audit::append(
                &mut tx,
                &state.keys,
                &anon(&client, None),
                Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "oidc_failed", "provider": id})),
            )
            .await?;
            tx.commit().await?;
            return Ok(fail(&format!(
                "{} couldn't confirm who you are. Try again, or sign in with an email link.",
                p.label
            )));
        }
    };

    let mut tx = state.db.w.begin().await?;
    let linked: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM user_identities WHERE issuer = ? AND subject = ?")
            .bind(&claims.issuer)
            .bind(&claims.subject)
            .fetch_optional(&mut *tx)
            .await?;

    // Linking from the account page: attach this provider account to the person
    // who's signed in, then go back. Their own session is the consent.
    if let Some(uid) = link_user {
        let Some(me) = current.filter(|u| u.id == uid) else {
            tx.rollback().await?;
            return Ok(fail("Sign in to PublicServe first, then link the provider from your account page."));
        };
        match linked {
            Some(other) if other != me.id => {
                tx.rollback().await?;
                return Ok(fail(&format!(
                    "That {} account is already linked to another PublicServe account.",
                    p.label
                )));
            }
            Some(_) => {}
            None => {
                sqlx::query(
                    "INSERT INTO user_identities (issuer, subject, user_id, provider, created_at) VALUES (?,?,?,?,?)",
                )
                .bind(&claims.issuer)
                .bind(&claims.subject)
                .bind(&me.id)
                .bind(&id)
                .bind(now())
                .execute(&mut *tx)
                .await?;
                audit::append(
                    &mut tx,
                    &state.keys,
                    &me.actor(&client),
                    Event::ok(PLATFORM, "auth.identity_linked")
                        .target("user", &me.id)
                        .detail(json!({"provider": id, "from": "account page"})),
                )
                .await?;
            }
        }
        tx.commit().await?;
        let jar = jar.add(auth::removal(&state, oidc_cookie_name(&state)));
        return Ok((jar, Redirect::to("/account")).into_response());
    }
    if linked.is_none() && auth::bootstrap_pending(&state.db.r).await? {
        tx.rollback().await?;
        return Ok(fail("The first sign-in to a new PublicServe has to use an email link."));
    }
    let user = match linked {
        Some(uid) => {
            sqlx::query_as::<_, auth::UserRow>("SELECT id, email, status, is_platform_admin FROM users WHERE id = ?")
                .bind(&uid)
                .fetch_optional(&mut *tx)
                .await?
                .filter(|u| u.status != "disabled")
        }
        None => {
            // First time with this provider account: match by email, but only an
            // email the provider vouches for (or one from a directory the operator
            // trusts). Then remember the provider's own id for this account.
            let email = claims.email.clone().filter(|_| claims.email_verified || p.trust_email);
            let Some(email) = email.and_then(|e| auth::normalise_email(&e)).filter(|e| p.may_vouch_for(e)) else {
                tx.rollback().await?;
                return Ok(fail(&format!(
                    "{} didn't confirm an email address PublicServe accepts from it, so it can't be matched to an account.",
                    p.label
                )));
            };
            let found = resolve_user(&mut tx, &state, &client, &email).await?;
            // Accounts that matter most aren't linked on the provider's word alone:
            // platform admins, and anyone with their own authenticator. They link
            // from their account page after signing in the usual way.
            if let Some(u) = &found {
                let protected: bool = sqlx::query_scalar(
                    "SELECT is_platform_admin = 1 OR EXISTS (SELECT 1 FROM user_totp WHERE user_id = ?1 AND enabled_at IS NOT NULL) \
                     FROM users WHERE id = ?1",
                )
                .bind(&u.id)
                .fetch_one(&mut *tx)
                .await?;
                if protected {
                    audit::append(
                        &mut tx,
                        &state.keys,
                        &anon(&client, Some(&email)),
                        Event::denied(PLATFORM, "auth.login")
                            .target("user", &u.id)
                            .detail(json!({"reason": "link_needs_account_page", "provider": id})),
                    )
                    .await?;
                    tx.commit().await?;
                    return Ok(fail(&format!(
                        "To use {} with this account, sign in with an email link first, then link it from your account page.",
                        p.label
                    )));
                }
            }
            if let Some(u) = &found {
                sqlx::query(
                    "INSERT INTO user_identities (issuer, subject, user_id, provider, created_at) VALUES (?,?,?,?,?)",
                )
                .bind(&claims.issuer)
                .bind(&claims.subject)
                .bind(&u.id)
                .bind(&id)
                .bind(now())
                .execute(&mut *tx)
                .await?;
                let actor = Actor {
                    kind: "user",
                    id: Some(u.id.clone()),
                    label: Some(u.email.clone()),
                    ip: client.audit_ip.clone(),
                    user_agent: client.user_agent.clone(),
                };
                audit::append(
                    &mut tx,
                    &state.keys,
                    &actor,
                    Event::ok(PLATFORM, "auth.identity_linked").target("user", &u.id).detail(json!({"provider": id})),
                )
                .await?;
            }
            found
        }
    };
    let Some(user) = user else {
        audit::append(
            &mut tx,
            &state.keys,
            &anon(&client, claims.email.as_deref()),
            Event::denied(PLATFORM, "auth.login").detail(json!({"reason": "no_active_user", "provider": id})),
        )
        .await?;
        tx.commit().await?;
        return Ok(fail("There's no PublicServe account for you yet. Ask an administrator to add you."));
    };
    sqlx::query("UPDATE user_identities SET last_used_at = ? WHERE issuer = ? AND subject = ?")
        .bind(now())
        .bind(&claims.issuer)
        .bind(&claims.subject)
        .execute(&mut *tx)
        .await?;
    // A provider's own second factor stands in only for people without one here.
    let own_factor: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ? AND enabled_at IS NOT NULL)")
            .bind(&user.id)
            .fetch_one(&mut *tx)
            .await?;
    let cookie = finish_login(
        &mut tx,
        &state,
        &client,
        &user,
        &format!("oidc:{id}"),
        p.satisfies_mfa && !own_factor,
        json!({"provider": id}),
    )
    .await?;
    tx.commit().await?;
    let jar = jar.add(cookie).add(auth::removal(&state, oidc_cookie_name(&state)));
    Ok((jar, Redirect::to("/")).into_response())
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

pub async fn logout(
    State(state): State<AppState>,
    auth::PendingUser(user, _): auth::PendingUser,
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
