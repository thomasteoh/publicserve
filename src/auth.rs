//! Sessions, the signed-in user extractor, and user helpers. PRD section 6.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use sqlx::{FromRow, SqliteConnection};

use crate::audit::Actor;
use crate::crypto::{ct_eq, random_token, sha256};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult};
use crate::net::Client;
use crate::state::AppState;

pub const SESSION_IDLE_SECS: i64 = 8 * 3600;
pub const SESSION_MAX_SECS: i64 = 30 * 86400;
pub const LOGIN_TTL_SECS: i64 = 15 * 60;

#[derive(Clone, Debug, FromRow)]
pub struct CurrentUser {
    pub id: String,
    pub email: String,
    pub is_platform_admin: bool,
    pub session_id: String,
    pub csrf: String,
}

impl CurrentUser {
    pub fn actor(&self, c: &Client) -> Actor {
        Actor {
            kind: "user",
            id: Some(self.id.clone()),
            label: Some(self.email.clone()),
            ip: c.audit_ip.clone(),
            user_agent: c.user_agent.clone(),
        }
    }

    pub fn check_csrf(&self, token: &str) -> AppResult<()> {
        if ct_eq(self.csrf.as_bytes(), token.as_bytes()) {
            Ok(())
        } else {
            Err(AppError::BadRequest("The form expired. Go back, reload the page and try again.".into()))
        }
    }

    pub fn require_platform_admin(&self) -> AppResult<()> {
        if self.is_platform_admin { Ok(()) } else { Err(AppError::NotFound) }
    }
}

pub fn session_cookie_name(state: &AppState) -> String {
    state.cfg.cookie_name("ps_session")
}

/// A signed-in session, and whether it still owes a second factor.
pub async fn load_session(state: &AppState, token: &str) -> anyhow::Result<Option<(CurrentUser, bool)>> {
    let t = now();
    let row: Option<(String, String, bool, String, String, i64, bool)> = sqlx::query_as(
        "SELECT u.id, u.email, u.is_platform_admin, s.id, s.csrf_token, s.last_seen_at, \
           s.mfa_at IS NULL AND ( \
             EXISTS (SELECT 1 FROM user_totp tt WHERE tt.user_id = u.id AND tt.enabled_at IS NOT NULL) \
             OR (u.is_platform_admin = 1 AND ?4) \
             OR EXISTS (SELECT 1 FROM org_members m JOIN org_settings os ON os.org_id = m.org_id \
                        WHERE m.user_id = u.id AND m.role = 'admin' AND os.require_mfa_admins = 1)) \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2 AND s.last_seen_at > ?3 \
           AND u.status = 'active'",
    )
    .bind(sha256(token.as_bytes()))
    .bind(t)
    .bind(t - SESSION_IDLE_SECS)
    .bind(state.cfg.require_mfa_platform_admins)
    .fetch_optional(&state.db.r)
    .await?;

    let Some((id, email, is_platform_admin, session_id, csrf, last_seen, pending)) = row else { return Ok(None) };
    if t - last_seen > 60 {
        sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
            .bind(t)
            .bind(&session_id)
            .execute(&state.db.w)
            .await?;
    }
    Ok(Some((CurrentUser { id, email, is_platform_admin, session_id, csrf }, pending)))
}

#[allow(clippy::result_large_err)] // axum rejections are Responses by design
async fn session_from_parts(parts: &Parts, state: &AppState) -> Result<Option<(CurrentUser, bool)>, Response> {
    let jar = CookieJar::from_headers(&parts.headers);
    let Some(token) = jar.get(&session_cookie_name(state)).map(|c| c.value().to_string()) else {
        return Ok(None);
    };
    load_session(state, &token).await.map_err(|e| AppError::Internal(e).into_response())
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match session_from_parts(parts, state).await? {
            Some((u, false)) => Ok(u),
            Some((_, true)) => Err(Redirect::to("/auth/mfa").into_response()),
            None => Err(Redirect::to("/login").into_response()),
        }
    }
}

/// A session that may still owe its second factor. Only the second-factor
/// pages and sign-out accept it.
pub struct PendingUser(pub CurrentUser, pub bool);

impl FromRequestParts<AppState> for PendingUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match session_from_parts(parts, state).await? {
            Some((u, pending)) => Ok(PendingUser(u, pending)),
            None => Err(Redirect::to("/login").into_response()),
        }
    }
}

pub struct MaybeUser(pub Option<CurrentUser>);

impl FromRequestParts<AppState> for MaybeUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(MaybeUser(session_from_parts(parts, state).await?.filter(|(_, pending)| !pending).map(|(u, _)| u)))
    }
}

/// Creates a session and returns the cookie to set.
/// Creates a session. `mfa_done` marks it as having satisfied a second factor,
/// for providers trusted to have checked one.
pub async fn create_session(
    conn: &mut SqliteConnection,
    state: &AppState,
    user_id: &str,
    client: &Client,
    method: &str,
    mfa_done: bool,
) -> sqlx::Result<Cookie<'static>> {
    let token = random_token();
    let t = now();
    sqlx::query(
        "INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent, method, mfa_at) \
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(new_id())
    .bind(sha256(token.as_bytes()))
    .bind(user_id)
    .bind(random_token())
    .bind(t)
    .bind(t)
    .bind(t + SESSION_MAX_SECS)
    .bind(client.audit_ip.as_deref())
    .bind(client.user_agent.as_deref())
    .bind(method)
    .bind(mfa_done.then_some(t))
    .execute(conn)
    .await?;
    Ok(cookie(state, session_cookie_name(state), token, Some(SESSION_MAX_SECS)))
}

pub fn cookie(state: &AppState, name: String, value: String, max_age_secs: Option<i64>) -> Cookie<'static> {
    let mut c = Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .secure(state.cfg.secure_cookies())
        .same_site(SameSite::Lax)
        .build();
    if let Some(s) = max_age_secs {
        c.set_max_age(time::Duration::seconds(s));
    }
    c
}

pub fn removal(state: &AppState, name: String) -> Cookie<'static> {
    let mut c = cookie(state, name, String::new(), Some(0));
    c.make_removal();
    c
}

// --- Users -------------------------------------------------------------------

pub fn normalise_email(raw: &str) -> Option<String> {
    // ASCII only: Unicode case folding maps some characters (the Kelvin sign,
    // for one) onto ASCII letters, which would let a look-alike match an account.
    if !raw.is_ascii() {
        return None;
    }
    let e = raw.trim().to_ascii_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>' || c == ',')
        && !domain.contains('@');
    ok.then_some(e)
}

#[derive(Debug, Clone, FromRow)]
pub struct UserRow {
    pub id: String,
    pub email: String,
    pub status: String,
    pub is_platform_admin: bool,
}

pub async fn user_by_email(conn: &mut SqliteConnection, email: &str) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as("SELECT id, email, status, is_platform_admin FROM users WHERE email = ?")
        .bind(email)
        .fetch_optional(conn)
        .await
}

/// Finds a user by email, creating them as `invited` if they don't exist.
/// Returns the user and whether they were created.
pub async fn ensure_user(conn: &mut SqliteConnection, email: &str) -> sqlx::Result<(UserRow, bool)> {
    if let Some(u) = user_by_email(&mut *conn, email).await? {
        return Ok((u, false));
    }
    let id = new_id();
    sqlx::query("INSERT INTO users (id, email, status, created_at) VALUES (?, ?, 'invited', ?)")
        .bind(&id)
        .bind(email)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    Ok((UserRow { id, email: email.into(), status: "invited".into(), is_platform_admin: false }, true))
}

/// True until the bootstrap admin has signed in for the first time.
pub async fn bootstrap_pending(pool: &sqlx::SqlitePool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT bootstrapped_at IS NULL FROM instance WHERE id = 1").fetch_one(pool).await
}

pub fn invite_mail(state: &AppState, to: &str, what: &str) -> crate::mail::Outgoing {
    crate::mail::Outgoing {
        to: to.into(),
        subject: format!("You've been given access to {what} on PublicServe"),
        body: format!(
            "You've been given access to {what}.\n\nSign in with this email address at:\n{}\n\n\
             No password needed. We'll email you a sign-in link.\n",
            state.cfg.url("/login")
        ),
    }
}
