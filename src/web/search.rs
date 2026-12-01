//! Search report titles and slugs across everything the person can read. The
//! same access condition as every other read decides what appears, so search
//! can't reveal a report someone couldn't open. Report content isn't searched:
//! snippets would leak.

use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use maud::{Markup, html};
use serde::Deserialize;

use crate::auth::CurrentUser;
use crate::error::AppResult;
use crate::state::AppState;
use crate::web::ui;

pub fn routes() -> Router<AppState> {
    Router::new().route("/search", get(search))
}

#[derive(Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    q: String,
}

/// Escapes LIKE wildcards so a search for "50%" means the characters.
fn like_pattern(q: &str) -> String {
    let escaped: String =
        q.chars().flat_map(|c| if matches!(c, '%' | '_' | '\\') { vec!['\\', c] } else { vec![c] }).collect();
    format!("%{escaped}%")
}

pub fn search_box(q: &str) -> Markup {
    html! {
        form.inline.search method="get" action="/search" role="search" {
            label { "Find a report" input type="search" name="q" value=(q) minlength="2" maxlength="100" placeholder="Title or address"; }
            button.secondary type="submit" { "Search" }
        }
    }
}

async fn search(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<SearchQuery>) -> AppResult<Markup> {
    let q = sq.q.trim().chars().take(100).collect::<String>();
    let results: Vec<(String, String, String, String, String, Option<i64>)> = if q.chars().count() < 2 {
        Vec::new()
    } else {
        sqlx::query_as(concat!(
            "SELECT r.id, r.title, r.slug, s.name, o.name, v.created_at FROM reports r \
             JOIN spaces s ON s.id = r.space_id \
             JOIN orgs o ON o.id = r.org_id AND o.status = 'active' \
             JOIN users u ON u.id = ?1 AND u.status = 'active' \
             LEFT JOIN versions v ON v.id = r.current_version_id \
             WHERE r.archived_at IS NULL AND (r.title LIKE ?2 ESCAPE '\\' OR r.slug LIKE ?2 ESCAPE '\\') AND ",
            crate::can_read_report!(),
            " ORDER BY v.created_at DESC NULLS LAST LIMIT 50"
        ))
        .bind(&user.id)
        .bind(like_pattern(&q))
        .fetch_all(&state.db.r)
        .await?
    };
    Ok(ui::page(
        "Search",
        Some(&user),
        html! {
            h1 { "Find a report" }
            (search_box(&q))
            @if q.chars().count() >= 2 {
                @if results.is_empty() {
                    p.muted { "No reports you can read match " strong { (q) } "." }
                } @else {
                    table {
                        tr { th { "Report" } th { "Where" } th { "Current version" } }
                        @for (id, title, slug, space, org, at) in &results {
                            tr {
                                td { a href={ "/r/" (id) } { (title) } " " code { (slug) } }
                                td { (org) " / " (space) }
                                td { (at.map(ui::fmt_time).unwrap_or_else(|| "none".into())) }
                            }
                        }
                    }
                    @if results.len() == 50 { p.muted { "Showing the 50 most recently updated. Search for something more specific to narrow it down." } }
                }
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn wildcards_are_literal() {
        assert_eq!(super::like_pattern("50%_a\\b"), "%50\\%\\_a\\\\b%");
    }
}
