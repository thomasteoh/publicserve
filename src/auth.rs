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

pub async fn load_session(state: &AppState, token: &str) -> anyhow::Result<Option<CurrentUser>> {
    let t = now();
    let row: Option<(CurrentUser, i64)> = sqlx::query_as::<_, (String, String, bool, String, String, i64)>(
        "SELECT u.id, u.email, u.is_platform_admin, s.id, s.csrf_token, s.last_seen_at \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND s.last_seen_at > ? \
           AND u.status = 'active'",
    )
    .bind(sha256(token.as_bytes()))
    .bind(t)
    .bind(t - SESSION_IDLE_SECS)
    .fetch_optional(&state.db.r)
    .await?
    .map(|(id, email, is_platform_admin, session_id, csrf, last_seen)| {
        (CurrentUser { id, email, is_platform_admin, session_id, csrf }, last_seen)
    });

    let Some((user, last_seen)) = row else { return Ok(None) };
    if t - last_seen > 60 {
        sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
            .bind(t)
            .bind(&user.session_id)
            .execute(&state.db.w)
            .await?;
    }
    Ok(Some(user))
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match MaybeUser::from_request_parts(parts, state).await? {
            MaybeUser(Some(u)) => Ok(u),
            MaybeUser(None) => Err(Redirect::to("/login").into_response()),
        }
    }
}

pub struct MaybeUser(pub Option<CurrentUser>);

impl FromRequestParts<AppState> for MaybeUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(token) = jar.get(&session_cookie_name(state)).map(|c| c.value().to_string()) else {
            return Ok(MaybeUser(None));
        };
        load_session(state, &token).await.map(MaybeUser).map_err(|e| AppError::Internal(e).into_response())
    }
}

/// Creates a session and returns the cookie to set.
pub async fn create_session(
    conn: &mut SqliteConnection,
    state: &AppState,
    user_id: &str,
    client: &Client,
) -> sqlx::Result<Cookie<'static>> {
    let token = random_token();
    let t = now();
    sqlx::query(
        "INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent) \
         VALUES (?,?,?,?,?,?,?,?,?)",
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
    let e = raw.trim().to_lowercase();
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

pub async fn active_platform_admin_exists(pool: &sqlx::SqlitePool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE is_platform_admin = 1 AND status = 'active')")
        .fetch_one(pool)
        .await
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
