//! Page layout and shared fragments. No JavaScript; the app CSP forbids it.

use maud::{DOCTYPE, Markup, html};

use crate::audit::Row;
use crate::auth::CurrentUser;

pub fn page(title: &str, user: Option<&CurrentUser>, body: Markup) -> Markup {
    shell(title, user, "", body)
}

pub fn shell(title: &str, user: Option<&CurrentUser>, main_class: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="referrer" content="same-origin";
                title { (title) " · PublicServe" }
                link rel="stylesheet" href="/static/app.css";
            }
            body {
                header.top {
                    a.brand href="/" { "PublicServe" }
                    @if let Some(u) = user {
                        nav {
                            a href="/search" { "Search" }
                            @if u.is_platform_admin { a href="/admin" { "Platform admin" } }
                            a href="/account" { (u.email) }
                            form method="post" action="/logout" {
                                (csrf(u))
                                button.link type="submit" { "Sign out" }
                            }
                        }
                    }
                }
                main class=(main_class) { (body) }
            }
        }
    }
}

pub fn message_page(title: &str, msg: &str) -> Markup {
    shell(
        title,
        None,
        "narrow",
        html! {
            div.card {
                h1 { (title) }
                p { (msg) }
                p { a href="/" { "Back to PublicServe" } }
            }
        },
    )
}

pub fn csrf(u: &CurrentUser) -> Markup {
    html! { input type="hidden" name="_csrf" value=(u.csrf); }
}

pub fn fmt_time(unix: i64) -> String {
    const F: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    time::OffsetDateTime::from_unix_timestamp(unix).ok().and_then(|d| d.format(F).ok()).unwrap_or_default()
}

pub fn fmt_time_ms(ms: i64) -> String {
    const F: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");
    time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .ok()
        .and_then(|d| d.format(F).ok())
        .unwrap_or_default()
}

pub fn fmt_bytes(n: i64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.0} KB", n as f64 / (1 << 10) as f64),
        n => format!("{n} B"),
    }
}

/// Audit table with "older" paging. `base` is the page URL without a query.
/// The "Check a fingerprint" form for an audit page, with the last result.
pub fn fingerprint_check(base: &str, result: Option<(i64, bool)>) -> Markup {
    html! {
        details.card open[result.is_some()] {
            summary { "Check a fingerprint" }
            p.muted {
                "The daily digest email gives the latest event's number and fingerprint. "
                "Enter one from an old email: if the log has been cut back or rewritten since, it won't match."
            }
            form.inline method="get" action=(base) {
                label { "Event number" input type="number" name="check_seq" min="1" required; }
                label { "Fingerprint" input type="text" name="check_fp" required minlength="16" maxlength="64" autocomplete="off"; }
                button.secondary type="submit" { "Check" }
            }
            @match result {
                Some((seq, true)) => div.notice { "Event " (seq) " matches. The log holds the same history it did when that fingerprint was taken." },
                Some((seq, false)) => div.notice.warn {
                    "Event " (seq) " doesn't match or is missing. The log has been changed since that fingerprint was taken, "
                    "or the number or fingerprint was copied wrongly. Check the email again, then tell your platform operator."
                },
                None => {},
            }
        }
    }
}

pub fn audit_table(rows: &[Row], names: &std::collections::HashMap<String, String>, base: &str) -> Markup {
    html! {
        @if rows.is_empty() {
            p.muted { "No events." }
        } @else {
            div.scroll { table.audit {
                tr { th { "No." } th { "Time" } th { "Actor" } th { "Action" } th { "Outcome" } th { "Target" } th { "Detail" } th { "IP" } }
                @for r in rows {
                    tr {
                        td.nowrap title={ "Fingerprint " (crate::audit::fingerprint(&r.mac)) } { (r.seq) }
                        td.nowrap { (fmt_time_ms(r.ts_ms)) }
                        td {
                            @if r.actor_type == "link" { span.badge { "share link" } " " }
                            @if r.actor_type == "token" { span.badge { "token" } " " }
                            (r.actor_label.as_deref().or(r.actor_id.as_deref()).unwrap_or(&r.actor_type))
                        }
                        td { code { (r.action) } }
                        td {
                            @if r.outcome == "ok" { span.badge.ok { "ok" } } @else { span.badge.warn { (r.outcome) } }
                        }
                        td {
                            @if let (Some(t), Some(id)) = (&r.target_type, &r.target_id) {
                                @match names.get(id) {
                                    Some(n) => { (n) br; span.muted { (t.replace('_', " ")) } },
                                    None => { (t.replace('_', " ")) br; code.id { (id) } },
                                }
                            }
                        }
                        td.detail {
                            @if r.detail != "{}" {
                                details { summary { "details" } code { (r.detail) } }
                            }
                        }
                        td.nowrap { (r.ip.as_deref().unwrap_or("")) }
                    }
                }
            } }
            @if let Some(last) = rows.last() {
                p { a href={ (base) "?before=" (last.seq) } { "Older events" } }
            }
        }
    }
}
