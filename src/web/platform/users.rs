//! Platform admin: looking up one person, disabling, erasing, and resetting
//! their second factor.

use super::*;

#[derive(Deserialize)]
pub(super) struct EmailQuery {
    email: String,
}

pub(super) async fn find_user(
    State(state): State<AppState>,
    user: CurrentUser,
    Query(q): Query<EmailQuery>,
) -> AppResult<Markup> {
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
pub(super) struct UserStatusForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    status: String,
}

pub(super) async fn set_user_status(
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

pub(super) async fn erase_user(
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

pub(super) async fn reset_mfa(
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
