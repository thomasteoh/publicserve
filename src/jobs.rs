//! In-process scheduler for periodic jobs. One instance, so no locking: the `jobs`
//! table only records when each job last ran and how it went.

use std::time::Duration;

use crate::db::now;
use crate::state::AppState;

pub struct Job {
    pub name: &'static str,
    pub every_secs: i64,
}

pub const JOBS: &[Job] = &[
    Job { name: "housekeeping", every_secs: 3600 },
    Job { name: "audit-verify", every_secs: 86400 },
    Job { name: "notify", every_secs: 60 },
    Job { name: "sources", every_secs: 60 },
    Job { name: "retention", every_secs: 86400 },
    Job { name: "digest", every_secs: 86400 },
];

const LOGIN_TOKEN_KEEP_SECS: i64 = 86400;
const SESSION_KEEP_SECS: i64 = 7 * 86400;
const TEMP_MAX_AGE: Duration = Duration::from_secs(86400);

/// Runs forever, checking once a minute for due jobs.
pub async fn run_scheduler(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        if let Err(e) = run_due(&state).await {
            tracing::error!(error = ?e, "scheduler tick failed");
        }
    }
}

pub async fn run_due(state: &AppState) -> anyhow::Result<()> {
    for job in JOBS {
        let next: Option<i64> = sqlx::query_scalar("SELECT next_run_at FROM jobs WHERE name = ?")
            .bind(job.name)
            .fetch_optional(&state.db.r)
            .await?;
        if next.is_none_or(|n| n <= now()) {
            run(state, job.name).await?;
        }
    }
    Ok(())
}

/// Runs one job now and records the outcome.
pub async fn run(state: &AppState, name: &str) -> anyhow::Result<()> {
    let job = JOBS.iter().find(|j| j.name == name).ok_or_else(|| anyhow::anyhow!("no job {name}"))?;
    let started = now();
    let result = match name {
        "housekeeping" => housekeeping(state).await,
        "audit-verify" => audit_verify(state).await,
        "notify" => crate::web::notify::drain(state).await,
        "sources" => crate::sources::run_due(state).await,
        "retention" => crate::governance::retention_job(state).await,
        "digest" => crate::governance::digest(state).await,
        _ => unreachable!(),
    };
    let (ok, error) = match &result {
        Ok(summary) => {
            tracing::info!(job = name, %summary, "job finished");
            (true, None)
        }
        Err(e) => {
            tracing::error!(job = name, error = %e, "job failed");
            (false, Some(e.to_string()))
        }
    };
    sqlx::query(
        "INSERT INTO jobs (name, next_run_at, last_run_at, last_ok, last_error) VALUES (?,?,?,?,?) \
         ON CONFLICT (name) DO UPDATE SET next_run_at = excluded.next_run_at, last_run_at = excluded.last_run_at, \
         last_ok = excluded.last_ok, last_error = excluded.last_error",
    )
    .bind(name)
    .bind(started + job.every_secs)
    .bind(started)
    .bind(ok)
    .bind(error)
    .execute(&state.db.w)
    .await?;
    Ok(())
}

async fn housekeeping(state: &AppState) -> anyhow::Result<String> {
    let t = now();
    let tokens =
        sqlx::query("DELETE FROM login_tokens WHERE (used_at IS NOT NULL AND used_at < ?1) OR expires_at < ?1")
            .bind(t - LOGIN_TOKEN_KEEP_SECS)
            .execute(&state.db.w)
            .await?
            .rows_affected();
    let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at < ?1 OR revoked_at < ?1 OR last_seen_at < ?2")
        .bind(t - SESSION_KEEP_SECS)
        .bind(t - crate::auth::SESSION_IDLE_SECS - SESSION_KEEP_SECS)
        .execute(&state.db.w)
        .await?
        .rows_affected();
    // Share link openings only matter while their capability lasts.
    sqlx::query("DELETE FROM share_link_views WHERE first_at < ?")
        .bind(t - crate::web::space::CAP_TTL_SECS)
        .execute(&state.db.w)
        .await?;

    let mut temps = 0;
    let mut dir = tokio::fs::read_dir(&state.store.tmp).await?;
    while let Some(e) = dir.next_entry().await? {
        let old = e.metadata().await?.modified()?.elapsed().is_ok_and(|age| age > TEMP_MAX_AGE);
        if old {
            let p = e.path();
            let _ = if p.is_dir() { tokio::fs::remove_dir_all(&p).await } else { tokio::fs::remove_file(&p).await };
            temps += 1;
        }
    }
    Ok(format!("removed {tokens} login tokens, {sessions} sessions, {temps} temp files"))
}

async fn audit_verify(state: &AppState) -> anyhow::Result<String> {
    let reports = crate::audit::verify_db(&state.db.r, &state.keys).await?;
    let broken: Vec<String> =
        reports.iter().filter_map(|r| r.broken_at.map(|seq| format!("{} at seq {seq}", r.chain))).collect();
    if broken.is_empty() {
        Ok(format!("{} chains verified", reports.len()))
    } else {
        anyhow::bail!("audit chain broken: {}", broken.join(", "))
    }
}

#[derive(Debug, sqlx::FromRow)]
pub struct JobRow {
    pub name: String,
    pub next_run_at: i64,
    pub last_run_at: Option<i64>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
}

pub async fn status(pool: &sqlx::SqlitePool) -> sqlx::Result<Vec<JobRow>> {
    sqlx::query_as("SELECT * FROM jobs ORDER BY name").fetch_all(pool).await
}

/// True when the last audit verification found a break.
pub async fn audit_broken(pool: &sqlx::SqlitePool) -> sqlx::Result<bool> {
    let ok: Option<Option<bool>> =
        sqlx::query_scalar("SELECT last_ok FROM jobs WHERE name = 'audit-verify'").fetch_optional(pool).await?;
    Ok(matches!(ok, Some(Some(false))))
}
