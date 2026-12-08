//! Organisation settings: hosts report content may load from and popups,
//! sharing policy, records (audit retention and the digest), and sign-in policy.

use super::*;

/// What an org's report content may do beyond the sandbox's defaults.
#[derive(Debug, Default)]
pub struct ContentPolicy {
    /// Extra origins report content may load from and send requests to.
    pub hosts: Vec<String>,
    /// Whether report code may open new windows.
    pub popups: bool,
}

pub async fn content_policy(pool: &sqlx::SqlitePool, org_id: &str) -> sqlx::Result<ContentPolicy> {
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT content_hosts, allow_popups FROM org_settings WHERE org_id = ?")
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    let (raw, popups) = row.unwrap_or_default();
    // Re-check stored hosts too, so anything saved before the rules tightened
    // can't widen the policy.
    let hosts = raw.split_whitespace().filter(|h| parse_hosts(h).is_ok()).map(str::to_string).collect();
    Ok(ContentPolicy { hosts, popups })
}

/// A DNS name: letters, digits and hyphens in dot-separated labels.
pub(super) fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Parses one https origin per line. Rejects anything that isn't a bare origin.
pub fn parse_hosts(raw: &str) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let u: url::Url = line.parse().map_err(|_| bad(format!("{line} isn't a URL.")))?;
        if u.scheme() != "https"
            || !u.host_str().is_some_and(valid_hostname)
            || u.path() != "/"
            || u.query().is_some()
            || !u.username().is_empty()
        {
            return Err(bad(format!("{line} must be a bare https origin, like https://cdn.plot.ly")));
        }
        let origin = crate::config::origin_of(&u);
        if !out.contains(&origin) {
            out.push(origin);
        }
    }
    if out.len() > 20 {
        return Err(bad("Up to 20 hosts."));
    }
    Ok(out)
}

pub(super) async fn settings_page(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(slug): Path<String>,
) -> AppResult<Markup> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    let ContentPolicy { hosts, popups } = content_policy(&state.db.r, &org.id).await?;
    let global = &state.cfg.content_allowed_hosts;
    let sh = sharing(&state.db.r, &org.id).await?;
    let (live_grants, live_links) = live_shares(&state.db.r, &org.id).await?;
    let (retention, digest) = records(&state.db.r, &org.id).await?;
    let (strict, require_mfa) = signin(&state.db.r, &org.id).await?;
    Ok(ui::page(
        "Settings",
        Some(&user),
        html! {
            div.crumbs { a href={ "/o/" (org.slug) } { (org.name) } " / settings" }
            h1 { "Organisation settings" }
            div.card {
                h2 { "Hosts report content may load from" }
                p.muted {
                    "Reports run sandboxed and can't contact other sites unless they're listed here. "
                    "List a host only if your reports load scripts, styles or fonts from it. Self-contained reports need nothing. "
                    "Reports can send requests to listed hosts too, so keep the list short."
                }
                @if !global.is_empty() {
                    p.muted { "Allowed for every organisation by the operator: " @for h in global { code { (h) } " " } }
                }
                form.stack method="post" action={ "/o/" (org.slug) "/settings" } {
                    (ui::csrf(&user))
                    label for="hosts" { "One https origin per line" }
                    textarea #hosts name="content_hosts" rows="5" placeholder="https://cdn.plot.ly" { (hosts.join("\n")) }
                    label { input type="checkbox" name="allow_popups" value="1" checked[popups]; " Reports may open new windows" }
                    p.muted {
                        "Some reports open links in a new tab. Allowing that also lets report code open any website "
                        "and pass it whatever the report can see, so only turn it on if you trust everyone who publishes here."
                    }
                    button type="submit" { "Save" }
                }
            }
            div.card {
                h2 { "Sign-in" }
                form.stack method="post" action={ "/o/" (org.slug) "/settings/signin" } {
                    (ui::csrf(&user))
                    label { input type="checkbox" name="require_mfa_admins" value="1" checked[require_mfa]; " Org admins must use two-step sign-in (an authenticator app)" }
                    p.muted { "Admins without it set up are asked to set it up the next time they use PublicServe, including you." }
                    label { input type="checkbox" name="strict_link_browser" value="1" checked[strict]; " Sign-in links only work in the browser that asked for them" }
                    p.muted { "Stops a forwarded or intercepted link from being used elsewhere. People who ask on a laptop and open the email on their phone will need to ask again from the phone." }
                    button type="submit" { "Save sign-in settings" }
                }
            }
            div.card {
                h2 { "Records" }
                form.stack method="post" action={ "/o/" (org.slug) "/settings/records" } {
                    (ui::csrf(&user))
                    label for="retention" { "Keep the audit log for this many days (at least 90, or 0 to keep everything)" }
                    input #retention type="number" name="audit_retention_days" min="0" value=(retention);
                    p.muted { "Older events are removed by a daily job, which first records a signed checkpoint so the remaining log still verifies. Shortening this is itself recorded." }
                    label { input type="checkbox" name="daily_digest" value="1" checked[digest]; " Email org admins a daily summary with the audit log's latest fingerprint" }
                    button type="submit" { "Save records settings" }
                }
            }
            div.card {
                h2 { "Sharing" }
                p.muted {
                    "Sharing widens access, so it's off until you turn it on. Space managers and org admins do the sharing. "
                    "Turning an option off stops new shares; existing ones keep working until they expire or you revoke them below."
                }
                form.stack method="post" action={ "/o/" (org.slug) "/settings/sharing" } {
                    (ui::csrf(&user))
                    label { input type="checkbox" name="external_sharing" value="1" checked[sh.external_sharing]; " Allow sharing a report with people outside the organisation" }
                    label for="domains" { "Limit outside people to these email domains (blank for any)" }
                    input #domains type="text" name="external_domains" value=(sh.external_domains) placeholder="partner.com, gov.au";
                    label { input type="checkbox" name="share_links" value="1" checked[sh.share_links]; " Allow share links" }
                    label for="maxdays" { "Longest a share link can last, in days" }
                    input #maxdays type="number" name="link_max_days" min="1" max="365" value=(sh.link_max_days);
                    label { input type="checkbox" name="link_passcode_required" value="1" checked[sh.link_passcode_required]; " Require a passcode on every share link" }
                    button type="submit" { "Save sharing settings" }
                }
                @if live_grants > 0 || live_links > 0 {
                    h2 { "Live shares" }
                    p { (live_grants) " people outside a report's space have access through a grant. " (live_links) " share links are live." }
                    @if live_grants > 0 {
                        form method="post" action={ "/o/" (org.slug) "/settings/revoke-grants" } {
                            (ui::csrf(&user))
                            button.danger type="submit" { "Revoke every grant" }
                        }
                    }
                    @if live_links > 0 {
                        form method="post" action={ "/o/" (org.slug) "/settings/revoke-links" } {
                            (ui::csrf(&user))
                            button.danger type="submit" { "Revoke every share link" }
                        }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
pub(super) struct SettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    content_hosts: String,
    allow_popups: Option<String>,
}

pub(super) async fn save_settings(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<SettingsForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let new = parse_hosts(&f.content_hosts)?;
    let popups = f.allow_popups.is_some();
    let old = content_policy(&state.db.r, &org.id).await?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO org_settings (org_id, content_hosts, allow_popups) VALUES (?, ?, ?) \
         ON CONFLICT (org_id) DO UPDATE SET content_hosts = excluded.content_hosts, allow_popups = excluded.allow_popups",
    )
    .bind(&org.id)
    .bind(new.join(" "))
    .bind(popups)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "org.settings_changed").target("org", &org.id).detail(json!({
            "setting": "content_hosts", "from": old.hosts, "to": new,
        })),
    )
    .await?;
    if popups != old.popups {
        audit::append(
            &mut tx,
            &state.keys,
            &user.actor(&client),
            Event::ok(&org.id, "org.settings_changed").target("org", &org.id).detail(json!({
                "setting": "allow_popups", "from": old.popups, "to": popups,
                "severity": if popups { "high" } else { "normal" },
            })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}

// --- Sharing policy ----------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct Sharing {
    pub external_sharing: bool,
    pub external_domains: String,
    pub share_links: bool,
    pub link_max_days: i64,
    pub link_passcode_required: bool,
}

impl Default for Sharing {
    fn default() -> Self {
        Sharing {
            external_sharing: false,
            external_domains: String::new(),
            share_links: false,
            link_max_days: 30,
            link_passcode_required: false,
        }
    }
}

impl Sharing {
    /// Whether an outside person with this email may be granted access.
    pub fn domain_allowed(&self, email: &str) -> bool {
        let domains: Vec<&str> = self.external_domains.split_whitespace().collect();
        domains.is_empty() || email.rsplit_once('@').is_some_and(|(_, d)| domains.contains(&d))
    }
}

pub async fn sharing(pool: &sqlx::SqlitePool, org_id: &str) -> sqlx::Result<Sharing> {
    Ok(sqlx::query_as(
        "SELECT external_sharing, external_domains, share_links, link_max_days, link_passcode_required \
         FROM org_settings WHERE org_id = ?",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// Grants to people outside the report's space, and unexpired unrevoked links.
pub(super) async fn live_shares(pool: &sqlx::SqlitePool, org_id: &str) -> sqlx::Result<(i64, i64)> {
    let grants = sqlx::query_scalar(
        "SELECT COUNT(*) FROM report_grants g JOIN reports r ON r.id = g.report_id \
         WHERE r.org_id = ? AND (g.expires_at IS NULL OR g.expires_at > unixepoch())",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await?;
    let links = sqlx::query_scalar(
        "SELECT COUNT(*) FROM share_links WHERE org_id = ? AND revoked_at IS NULL AND expires_at > unixepoch()",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await?;
    Ok((grants, links))
}

#[derive(Deserialize)]
pub(super) struct SharingForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    external_sharing: Option<String>,
    external_domains: String,
    share_links: Option<String>,
    link_max_days: i64,
    link_passcode_required: Option<String>,
}

pub fn parse_domains(raw: &str) -> AppResult<String> {
    let mut out: Vec<String> = Vec::new();
    for d in
        raw.split([',', ' ', '\n']).map(|d| d.trim().trim_start_matches('@').to_lowercase()).filter(|d| !d.is_empty())
    {
        let ok = d.contains('.')
            && !d.starts_with('.')
            && !d.ends_with('.')
            && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !ok {
            return Err(bad(format!("{d} isn't a domain name.")));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out.join(" "))
}

pub(super) async fn save_sharing(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<SharingForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    if !(1..=365).contains(&f.link_max_days) {
        return Err(bad("Share links can last between 1 and 365 days."));
    }
    let new = Sharing {
        external_sharing: f.external_sharing.is_some(),
        external_domains: parse_domains(&f.external_domains)?,
        share_links: f.share_links.is_some(),
        link_max_days: f.link_max_days,
        link_passcode_required: f.link_passcode_required.is_some(),
    };
    let old = sharing(&state.db.r, &org.id).await?;
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO org_settings (org_id, external_sharing, external_domains, share_links, link_max_days, link_passcode_required) \
         VALUES (?,?,?,?,?,?) ON CONFLICT (org_id) DO UPDATE SET external_sharing = excluded.external_sharing, \
         external_domains = excluded.external_domains, share_links = excluded.share_links, \
         link_max_days = excluded.link_max_days, link_passcode_required = excluded.link_passcode_required",
    )
    .bind(&org.id)
    .bind(new.external_sharing)
    .bind(&new.external_domains)
    .bind(new.share_links)
    .bind(new.link_max_days)
    .bind(new.link_passcode_required)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "org.settings_changed")
            .target("org", &org.id)
            .detail(json!({"setting": "sharing", "from": old, "to": new})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}

pub(super) async fn revoke_all_grants(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("DELETE FROM report_grants WHERE report_id IN (SELECT id FROM reports WHERE org_id = ?)")
        .bind(&org.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "share.all_grants_revoked").detail(json!({"count": n})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}

pub(super) async fn revoke_all_links(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let mut tx = state.db.w.begin().await?;
    let n = sqlx::query("UPDATE share_links SET revoked_at = ? WHERE org_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(&org.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "share.all_links_revoked").detail(json!({"count": n})),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}

// --- Records -------------------------------------------------------------------

pub(super) async fn records(pool: &sqlx::SqlitePool, org_id: &str) -> sqlx::Result<(i64, bool)> {
    Ok(sqlx::query_as("SELECT audit_retention_days, daily_digest FROM org_settings WHERE org_id = ?")
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .unwrap_or((730, true)))
}

#[derive(Deserialize)]
pub(super) struct RecordsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    audit_retention_days: i64,
    daily_digest: Option<String>,
}

pub(super) async fn save_records(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<RecordsForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let days = f.audit_retention_days;
    if days != 0 && !(crate::governance::MIN_RETENTION_DAYS..=36_500).contains(&days) {
        return Err(bad("Keep the audit log for at least 90 days, or 0 to keep everything."));
    }
    let (old_days, old_digest) = records(&state.db.r, &org.id).await?;
    let digest = f.daily_digest.is_some();
    // Less history kept, or a digest turned off, weakens the record.
    let weakened =
        (old_days == 0 && days != 0) || (days != 0 && old_days != 0 && days < old_days) || (old_digest && !digest);
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO org_settings (org_id, audit_retention_days, daily_digest) VALUES (?,?,?) \
         ON CONFLICT (org_id) DO UPDATE SET audit_retention_days = excluded.audit_retention_days, daily_digest = excluded.daily_digest",
    )
    .bind(&org.id)
    .bind(days)
    .bind(digest)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "org.settings_changed").target("org", &org.id).detail(json!({
            "setting": "records",
            "from": {"audit_retention_days": old_days, "daily_digest": old_digest},
            "to": {"audit_retention_days": days, "daily_digest": digest},
            "severity": if weakened { "high" } else { "normal" },
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}

// --- Sign-in policy --------------------------------------------------------------

pub(super) async fn signin(pool: &sqlx::SqlitePool, org_id: &str) -> sqlx::Result<(bool, bool)> {
    Ok(sqlx::query_as("SELECT strict_link_browser, require_mfa_admins FROM org_settings WHERE org_id = ?")
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .unwrap_or((false, false)))
}

#[derive(Deserialize)]
pub(super) struct SigninForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    strict_link_browser: Option<String>,
    require_mfa_admins: Option<String>,
}

pub(super) async fn save_signin(
    State(state): State<AppState>,
    user: CurrentUser,
    client: Client,
    Path(slug): Path<String>,
    Form(f): Form<SigninForm>,
) -> AppResult<Response> {
    let org = org_ctx(&state.db.r, &user.id, &slug).await?;
    org.require_admin()?;
    user.check_csrf(&f.csrf)?;
    let (old_strict, old_mfa) = signin(&state.db.r, &org.id).await?;
    let (strict, require) = (f.strict_link_browser.is_some(), f.require_mfa_admins.is_some());
    let mut tx = state.db.w.begin().await?;
    sqlx::query(
        "INSERT INTO org_settings (org_id, strict_link_browser, require_mfa_admins) VALUES (?,?,?) \
         ON CONFLICT (org_id) DO UPDATE SET strict_link_browser = excluded.strict_link_browser, require_mfa_admins = excluded.require_mfa_admins",
    )
    .bind(&org.id)
    .bind(strict)
    .bind(require)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &state.keys,
        &user.actor(&client),
        Event::ok(&org.id, "org.settings_changed").target("org", &org.id).detail(json!({
            "setting": "signin",
            "from": {"strict_link_browser": old_strict, "require_mfa_admins": old_mfa},
            "to": {"strict_link_browser": strict, "require_mfa_admins": require},
            "severity": if (old_strict && !strict) || (old_mfa && !require) { "high" } else { "normal" },
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/o/{}/settings", org.slug)).into_response())
}
