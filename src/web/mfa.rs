//! Second-factor pages: the sign-in challenge, enrolment, recovery codes, and
//! turning it off.

use std::time::Duration;

use axum::Form;
use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::{Markup, PreEscaped, html};
use serde::Deserialize;
use serde_json::json;
use sqlx::SqliteConnection;

use crate::audit::{self, Event, PLATFORM};
use crate::auth::{CurrentUser, PendingUser};
use crate::crypto::sha256;
use crate::db::now;
use crate::error::{AppError, AppResult, bad};
use crate::mfa;
use crate::net::Client;
use crate::state::AppState;
use crate::web::ui;

const WINDOW: Duration = Duration::from_secs(15 * 60);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/mfa", get(challenge).post(check))
        .route("/auth/mfa/enroll", post(confirm_enrolment))
        .route("/account/mfa", get(enrol_page))
        .route("/account/mfa/disable", post(disable))
        .route("/account/mfa/recovery", post(new_codes))
}

/// Whether the person has a confirmed authenticator, and whether policy requires one.
pub async fn status(state: &AppState, user_id: &str) -> sqlx::Result<(bool, bool)> {
    sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ?1 AND enabled_at IS NOT NULL), \
           (SELECT (is_platform_admin = 1 AND ?2) FROM users WHERE id = ?1) \
           OR EXISTS (SELECT 1 FROM org_members m JOIN org_settings s ON s.org_id = m.org_id \
                      WHERE m.user_id = ?1 AND m.role = 'admin' AND s.require_mfa_admins = 1)",
    )
    .bind(user_id)
    .bind(state.cfg.require_mfa_platform_admins)
    .fetch_one(&state.db.r)
    .await
}

/// Second-step guesses are limited per session, so one stolen link can't lock
/// the real person out, and per person, so many sessions can't add up to a
/// brute force.
fn mfa_allowed(state: &AppState, user: &CurrentUser) -> bool {
    state.limiter.allow(&format!("mfa-session:{}", user.session_id), 6, WINDOW)
        && state.limiter.allow(&format!("mfa:{}", user.id), 30, WINDOW)
}

/// How long a secret shown for enrolment stays confirmable.
const ENROL_TTL_SECS: i64 = 15 * 60;

/// A fresh secret for enrolment, owned by this session. Every view of the page
/// replaces the last one, so a secret someone else saw (from a stolen link, say)
/// can never become the one the person ends up enrolling.
async fn pending_secret(state: &AppState, user: &CurrentUser) -> AppResult<Vec<u8>> {
    let secret = mfa::new_secret().to_vec();
    let n = sqlx::query(
        "INSERT INTO user_totp (user_id, secret_ct, key_version, created_at, session_id) VALUES (?1,?2,?3,?4,?5) \
         ON CONFLICT (user_id) DO UPDATE SET secret_ct = ?2, key_version = ?3, created_at = ?4, session_id = ?5, last_step = 0 \
         WHERE user_totp.enabled_at IS NULL",
    )
    .bind(&user.id)
    .bind(state.keys.seal_mfa(&user.id, &secret))
    .bind(state.keys.version)
    .bind(now())
    .bind(&user.session_id)
    .execute(&state.db.w)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(bad("An authenticator is already set up."));
    }
    Ok(secret)
}

fn enrolment(user: &CurrentUser, secret: &[u8], required: bool) -> Markup {
    let uri = mfa::otpauth_uri(secret, &user.email, "PublicServe");
    html! {
        h1 { "Set up two-step sign-in" }
        @if required { div.notice { "Your organisation requires a second step when you sign in. Set it up to continue." } }
        div.card {
            p { "Scan this with an authenticator app such as Microsoft Authenticator, Google Authenticator or 1Password." }
            div.qr { (PreEscaped(mfa::qr_svg(&uri))) }
            p.muted { "Can't scan it? Enter this key instead: " code { (mfa::base32(secret)) } }
            form.stack method="post" action="/auth/mfa/enroll" {
                (ui::csrf(user))
                label for="code" { "Then enter the 6-digit code it shows" }
                input #code type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9 ]{6,7}" autofocus;
                button type="submit" { "Confirm" }
            }
        }
    }
}

async fn challenge(State(state): State<AppState>, PendingUser(user, pending): PendingUser) -> AppResult<Response> {
    if !pending {
        return Ok(Redirect::to("/").into_response());
    }
    let (enrolled, required) = status(&state, &user.id).await?;
    if !enrolled {
        let secret = pending_secret(&state, &user).await?;
        return Ok(ui::shell("Set up two-step sign-in", Some(&user), "narrow", enrolment(&user, &secret, required))
            .into_response());
    }
    Ok(ui::shell(
        "Two-step sign-in",
        Some(&user),
        "narrow",
        html! {
            div.card {
                h1 { "Enter your code" }
                form.stack method="post" action="/auth/mfa" {
                    (ui::csrf(&user))
                    label for="code" { "6-digit code from your authenticator app" }
                    input #code type="text" name="code" inputmode="numeric" autocomplete="one-time-code" autofocus;
                    details {
                        summary { "Lost your device?" }
                        label for="recovery" { "Use a recovery code instead" }
                        input #recovery type="text" name="recovery" autocomplete="off";
                    }
                    button type="submit" { "Continue" }
                }
            }
        },
    )
    .into_response())
}

/// Checks a TOTP code (moving `last_step` on) or burns a recovery code.
async fn accept(
    tx: &mut SqliteConnection,
    state: &AppState,
    user_id: &str,
    code: &str,
    recovery: &str,
) -> AppResult<Option<&'static str>> {
    if !recovery.trim().is_empty() {
        return Ok(burn_recovery(&mut *tx, state, user_id, recovery).await?.then_some("recovery_code"));
    }
    // Only a confirmed authenticator counts. A secret still being set up
    // proves nothing until confirm_enrolment accepts it.
    let row: Option<(Vec<u8>, i64)> =
        sqlx::query_as("SELECT secret_ct, last_step FROM user_totp WHERE user_id = ? AND enabled_at IS NOT NULL")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((ct, last)) = row else { return Ok(None) };
    let secret = state.keys.open_mfa(user_id, &ct)?;
    let Some(step) = mfa::verify(&secret, code, now() as u64, last as u64) else { return Ok(None) };
    sqlx::query("UPDATE user_totp SET last_step = ? WHERE user_id = ?")
        .bind(step as i64)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    Ok(Some("authenticator"))
}

#[derive(Deserialize)]
struct CodeForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    recovery: String,
}

async fn check(
    State(state): State<AppState>,
    PendingUser(user, pending): PendingUser,
    client: Client,
    Form(f): Form<CodeForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    if !pending {
        return Ok(Redirect::to("/").into_response());
    }
    if !mfa_allowed(&state, &user) {
        return Err(AppError::TooManyRequests);
    }
    let mut tx = state.db.w.begin().await?;
    let via = accept(&mut tx, &state, &user.id, &f.code, &f.recovery).await?;
    let Some(via) = via else {
        audit::append(
            &mut tx,
            &state.keys,
            &user.actor(&client),
            Event::denied(PLATFORM, "auth.mfa").target("user", &user.id),
        )
        .await?;
        tx.commit().await?;
        return Err(bad("That code didn't work. Check your device's clock, or wait for the next code."));
    };
    sqlx::query("UPDATE sessions SET mfa_at = ? WHERE id = ?")
        .bind(now())
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "auth.mfa").target("user", &user.id).detail(json!({"via": via})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/").into_response())
}

/// Shows a new set of recovery codes, storing only their hashes.
async fn issue_codes(tx: &mut SqliteConnection, state: &AppState, user_id: &str) -> sqlx::Result<Vec<String>> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    let codes = mfa::new_recovery_codes();
    let version = state.keys.version;
    for c in &codes {
        let mac = state.keys.recovery_mac_for(version, user_id, &mfa::normalise_recovery(c)).expect("current version");
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash, key_version) VALUES (?, ?, ?)")
            .bind(user_id)
            .bind(mac)
            .bind(version)
            .execute(&mut *tx)
            .await?;
    }
    Ok(codes)
}

/// Burns a recovery code if it's one of the user's unused ones.
async fn burn_recovery(tx: &mut SqliteConnection, state: &AppState, user_id: &str, code: &str) -> sqlx::Result<bool> {
    let code = mfa::normalise_recovery(code);
    let versions: Vec<Option<i64>> =
        sqlx::query_scalar("SELECT DISTINCT key_version FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
    for v in versions {
        let hash = match v {
            Some(v) => match state.keys.recovery_mac_for(v, user_id, &code) {
                Some(h) => h,
                None => continue,
            },
            // Codes issued before keyed hashing.
            None => sha256(code.as_bytes()),
        };
        let used = sqlx::query(
            "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND key_version IS ? AND used_at IS NULL",
        )
        .bind(now())
        .bind(user_id)
        .bind(hash)
        .bind(v)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if used == 1 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn codes_page(user: &CurrentUser, codes: &[String], heading: &str) -> Markup {
    ui::shell(
        heading,
        Some(user),
        "narrow",
        html! {
            div.card {
                h1 { (heading) }
                p { "Keep these recovery codes somewhere safe, such as a password manager. Each one works once if you lose your device. They won't be shown again." }
                pre { @for c in codes { (c) "\n" } }
                p { a href="/" { "Continue" } }
            }
        },
    )
}

async fn confirm_enrolment(
    State(state): State<AppState>,
    PendingUser(user, _): PendingUser,
    client: Client,
    Form(f): Form<CodeForm>,
) -> AppResult<Markup> {
    user.check_csrf(&f.csrf)?;
    if !mfa_allowed(&state, &user) {
        return Err(AppError::TooManyRequests);
    }
    let mut tx = state.db.w.begin().await?;
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT secret_ct FROM user_totp WHERE user_id = ? AND enabled_at IS NULL AND session_id = ? AND created_at > ?",
    )
    .bind(&user.id)
    .bind(&user.session_id)
    .bind(now() - ENROL_TTL_SECS)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(ct) = row else {
        return Err(bad("That setup has expired or was restarted somewhere else. Start again from your account page."));
    };
    let secret = state.keys.open_mfa(&user.id, &ct)?;
    let Some(step) = mfa::verify(&secret, &f.code, now() as u64, 0) else {
        return Err(bad("That code didn't match. Scan the code again and enter the newest 6 digits."));
    };
    sqlx::query("UPDATE user_totp SET enabled_at = ?, last_step = ? WHERE user_id = ?")
        .bind(now())
        .bind(step as i64)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    // This session has just proved the factor; other sessions will be asked.
    sqlx::query("UPDATE sessions SET mfa_at = ? WHERE id = ?")
        .bind(now())
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    let codes = issue_codes(&mut tx, &state, &user.id).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "user.mfa_enabled").target("user", &user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(codes_page(&user, &codes, "Two-step sign-in is on"))
}

async fn enrol_page(State(state): State<AppState>, user: CurrentUser) -> AppResult<Markup> {
    let (enrolled, required) = status(&state, &user.id).await?;
    if enrolled {
        return Err(bad("Two-step sign-in is already on."));
    }
    let secret = pending_secret(&state, &user).await?;
    Ok(ui::shell("Set up two-step sign-in", Some(&user), "narrow", enrolment(&user, &secret, required)))
}

async fn disable(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Form(f): Form<CodeForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let (_, required) = status(&state, &user.id).await?;
    if required {
        return Err(bad("Your organisation requires two-step sign-in for your role, so it can't be turned off."));
    }
    if !mfa_allowed(&state, &user) {
        return Err(AppError::TooManyRequests);
    }
    let mut tx = state.db.w.begin().await?;
    if accept(&mut tx, &state, &user.id, &f.code, &f.recovery).await?.is_none() {
        return Err(bad("Enter a current code to turn two-step sign-in off."));
    }
    sqlx::query("DELETE FROM user_totp WHERE user_id = ?").bind(&user.id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(&user.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "user.mfa_disabled").target("user", &user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/account").into_response())
}

async fn new_codes(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Form(f): Form<CodeForm>,
) -> AppResult<Markup> {
    user.check_csrf(&f.csrf)?;
    if !mfa_allowed(&state, &user) {
        return Err(AppError::TooManyRequests);
    }
    let mut tx = state.db.w.begin().await?;
    if accept(&mut tx, &state, &user.id, &f.code, "").await?.is_none() {
        return Err(bad("Enter a current code to get new recovery codes."));
    }
    let codes = issue_codes(&mut tx, &state, &user.id).await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(PLATFORM, "user.recovery_codes_renewed").target("user", &user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(codes_page(&user, &codes, "New recovery codes"))
}

/// Account page section.
pub async fn account_section(state: &AppState, user: &CurrentUser) -> AppResult<Markup> {
    let (enrolled, required) = status(state, &user.id).await?;
    let unused: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
        .bind(&user.id)
        .fetch_one(&state.db.r)
        .await?;
    let providers: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT provider, last_used_at FROM user_identities WHERE user_id = ? ORDER BY provider")
            .bind(&user.id)
            .fetch_all(&state.db.r)
            .await?;
    Ok(html! {
        h2 { "Sign-in" }
        div.card {
            @if enrolled {
                p { span.badge.ok { "on" } " Two-step sign-in with an authenticator app. " (unused) " unused recovery codes." }
                form.inline method="post" action="/account/mfa/recovery" {
                    (ui::csrf(user))
                    label { "Current code" input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required; }
                    button.secondary type="submit" { "Get new recovery codes" }
                }
                @if !required {
                    form.inline method="post" action="/account/mfa/disable" {
                        (ui::csrf(user))
                        label { "Current code" input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required; }
                        button.danger type="submit" { "Turn off" }
                    }
                } @else {
                    p.muted { "Your organisation requires it for your role." }
                }
            } @else {
                p { "Two-step sign-in is off. With it on, signing in needs a code from an app on your phone as well as the email link." }
                p { a href="/account/mfa" { "Turn on two-step sign-in" } }
            }
            @if !providers.is_empty() {
                p.muted {
                    "Linked sign-in providers: "
                    @for (p, last) in &providers { (p) " (last used " (last.map(ui::fmt_time).unwrap_or_else(|| "never".into())) ") " }
                }
            }
        }
    })
}
