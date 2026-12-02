//! The one publish pipeline behind browser upload and the API. PRD section 7.1.
//!
//! Files are encrypted into the store first. The version only becomes visible in
//! the single transaction that inserts its rows, so a crash leaves orphaned files
//! that the start-up sweep deletes, never a half-published version.

use serde::Serialize;
use serde_json::json;

use super::TempPath;
use super::ingest::{self, IngestError, Kind};
use crate::audit::{self, Actor, Event};
use crate::db::{new_id, now};
use crate::error::{AppError, AppResult, bad};
use crate::state::AppState;
use crate::web::valid_slug;

pub struct Target<'a> {
    pub org_id: &'a str,
    pub space_id: &'a str,
    pub slug: &'a str,
    /// Required when the report doesn't exist yet. Ignored otherwise.
    pub title: Option<&'a str>,
    /// Only create: refuse if the slug already belongs to a report. Callers that
    /// checked the slug earlier set this, so a report created in between isn't
    /// silently given their upload as a new version.
    pub new_only: bool,
}

pub struct Upload {
    pub file: TempPath,
    pub kind: Kind,
    pub filename: Option<String>,
    pub entrypoint: Option<String>,
    pub promote: bool,
    /// Email everyone who can read the report, with this optional message.
    pub notify: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Published {
    pub report_id: String,
    pub version_id: String,
    pub entrypoint: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub current: bool,
    pub report_created: bool,
    pub warnings: Vec<String>,
    /// Emails queued for followers and, if asked, every reader.
    pub notified: u64,
}

pub async fn publish(state: &AppState, actor: &Actor, target: Target<'_>, upload: Upload) -> AppResult<Published> {
    if !valid_slug(target.slug) {
        return Err(bad("Report slugs need 2 to 40 lowercase letters, digits or hyphens."));
    }
    if let Some(t) = target.title
        && t.chars().count() > 200
    {
        return Err(bad("Titles can be up to 200 characters."));
    }
    // Each publish can hold several times the upload size on disk while it
    // extracts and encrypts, so only a few run at once; the rest wait their turn.
    let _slot = state.publish_slots.acquire().await.map_err(anyhow::Error::from)?;

    let workdir = state.store.temp_path();
    let Upload { file, kind, filename, entrypoint, promote, notify } = upload;
    let prepared = tokio::task::spawn_blocking(move || {
        let r = ingest::prepare(&file.0, kind, filename.as_deref(), entrypoint.as_deref(), workdir);
        (r, file)
    })
    .await
    .map_err(anyhow::Error::from)?;
    let (prepared, _upload_file) = prepared;
    let prepared = prepared.map_err(|e| match e {
        IngestError::Invalid(m) => AppError::BadRequest(m),
        IngestError::Io(e) => AppError::Internal(e.into()),
    })?;

    let dek = state.org_dek(target.org_id).await?;

    let version_id = new_id();
    // Recorded before any file is written, so a crash or a dropped request
    // leaves something the sweep can find (see content::sweep_pending).
    sqlx::query("INSERT INTO pending_uploads (version_id, started_at) VALUES (?, ?)")
        .bind(&version_id)
        .bind(now())
        .execute(&state.db.w)
        .await?;
    let result = async {
        for (n, f) in prepared.files.iter().enumerate() {
            state.store.put_file(&dek, &crate::content::Store::version_key(&version_id, n), &f.src).await?;
        }
        commit(state, actor, &target, &version_id, &prepared, promote, notify.as_deref()).await
    }
    .await;
    if result.is_err() {
        state.store.delete_version(&version_id).await;
        sqlx::query("DELETE FROM pending_uploads WHERE version_id = ?").bind(&version_id).execute(&state.db.w).await?;
    }
    result
}

async fn commit(
    state: &AppState,
    actor: &Actor,
    target: &Target<'_>,
    version_id: &str,
    prepared: &ingest::Prepared,
    promote: bool,
    notify: Option<&str>,
) -> AppResult<Published> {
    let t = now();
    let total_bytes: u64 = prepared.files.iter().map(|f| f.size).sum();
    let mut tx = state.db.w.begin().await?;
    sqlx::query("DELETE FROM pending_uploads WHERE version_id = ?").bind(version_id).execute(&mut *tx).await?;

    let existing: Option<(String, Option<String>, Option<i64>)> =
        // An old slug kept as an alias publishes to the renamed report, so CI keeps working.
        sqlx::query_as(
            "SELECT id, current_version_id, archived_at FROM reports WHERE space_id = ?1 \
             AND (slug = ?2 OR id = (SELECT report_id FROM report_aliases WHERE space_id = ?1 AND slug = ?2))",
        )
        .bind(target.space_id)
        .bind(target.slug)
            .fetch_optional(&mut *tx)
            .await?;
    let (report_id, has_current, created) = match existing {
        Some(_) if target.new_only => {
            return Err(bad(format!("The slug {} was taken a moment ago. Choose another.", target.slug)));
        }
        Some((_, _, Some(_))) => return Err(bad("That report is archived. Unarchive it before publishing.")),
        Some((id, current, None)) => (id, current.is_some(), false),
        None => {
            let title = target.title.map(str::trim).filter(|t| !t.is_empty()).unwrap_or(target.slug);
            let id = new_id();
            sqlx::query(
                "INSERT INTO reports (id, space_id, org_id, slug, title, created_at, created_by) VALUES (?,?,?,?,?,?,?)",
            )
            .bind(&id)
            .bind(target.space_id)
            .bind(target.org_id)
            .bind(target.slug)
            .bind(title)
            .bind(t)
            .bind(actor.id.as_deref().unwrap_or("system"))
            .execute(&mut *tx)
            .await?;
            audit::append(
                &mut tx,
                &state.keys,
                actor,
                Event::ok(target.org_id, "report.created")
                    .target("report", &id)
                    .detail(json!({"slug": target.slug, "title": title, "space": target.space_id})),
            )
            .await?;
            (id, false, true)
        }
    };

    sqlx::query(
        "INSERT INTO versions (id, report_id, org_id, status, entrypoint, file_count, total_bytes, warnings, created_at, created_by) \
         VALUES (?,?,?,'committed',?,?,?,?,?,?)",
    )
    .bind(version_id)
    .bind(&report_id)
    .bind(target.org_id)
    .bind(&prepared.entrypoint)
    .bind(prepared.files.len() as i64)
    .bind(total_bytes as i64)
    .bind(serde_json::to_string(&prepared.warnings)?)
    .bind(t)
    .bind(actor.id.as_deref().unwrap_or("system"))
    .execute(&mut *tx)
    .await?;
    for (n, f) in prepared.files.iter().enumerate() {
        sqlx::query("INSERT INTO version_files (version_id, path, storage_key, size, sha256) VALUES (?,?,?,?,?)")
            .bind(version_id)
            .bind(&f.path)
            .bind(crate::content::Store::version_key(version_id, n))
            .bind(f.size as i64)
            .bind(&f.sha256)
            .execute(&mut *tx)
            .await?;
    }
    let current = promote || !has_current;
    if current {
        sqlx::query("UPDATE reports SET current_version_id = ? WHERE id = ?")
            .bind(version_id)
            .bind(&report_id)
            .execute(&mut *tx)
            .await?;
    }
    audit::append(
        &mut tx,
        &state.keys,
        actor,
        Event::ok(target.org_id, "version.published").target("version", version_id).detail(json!({
            "report": report_id,
            "entrypoint": prepared.entrypoint,
            "files": prepared.files.len(),
            "bytes": total_bytes,
            "current": current,
        })),
    )
    .await?;
    let notified = if current {
        let sender_id = (actor.kind == "user").then_some(actor.id.as_deref()).flatten();
        let n = crate::web::notify::enqueue(&mut tx, &report_id, version_id, sender_id, actor.label.as_deref(), notify)
            .await?;
        if notify.is_some() {
            crate::web::notify::audit_notified(&mut tx, state, actor, target.org_id, version_id, n).await?;
        }
        n
    } else {
        0
    };
    tx.commit().await?;

    Ok(Published {
        report_id,
        version_id: version_id.to_string(),
        entrypoint: prepared.entrypoint.clone(),
        file_count: prepared.files.len(),
        total_bytes,
        current,
        report_created: created,
        warnings: prepared.warnings.clone(),
        notified,
    })
}
