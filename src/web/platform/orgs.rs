//! Platform admin: creating, renaming, suspending and deleting organisations, and
//! their admins.

use super::*;

#[derive(Deserialize)]
pub(super) struct CreateOrg {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    slug: String,
    admin_email: String,
}

pub(super) async fn create_org(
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
pub(super) async fn grant_admin(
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

pub(super) async fn load_org(state: &AppState, id: &str) -> AppResult<(String, String, String)> {
    sqlx::query_as("SELECT slug, name, status FROM orgs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db.r)
        .await?
        .ok_or(AppError::NotFound)
}

pub(super) async fn org_detail(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> AppResult<Markup> {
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
pub(super) struct NameForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
}

pub(super) async fn rename_org(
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
pub(super) struct StatusForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    status: String,
}

pub(super) async fn set_status(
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

pub(super) async fn add_admin(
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

pub(super) async fn remove_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path((id, user_id)): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    user.require_platform_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let admins = crate::web::org::admin_count(&mut tx, &id).await?;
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
    let (spaces, grants) = crate::web::org::drop_content_access(&mut tx, &id, &user_id).await?;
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

#[derive(Deserialize)]
pub(super) struct DeletionForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    action: String,
}

pub(super) async fn set_deletion(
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
