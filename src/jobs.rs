//! In-process scheduler for periodic jobs. Each job runs in its own task with a
//! timeout, so a slow mail server or a big sync doesn't hold up the others, and
//! a job never runs twice at once. The server holds a lock file on the data
//! directory, so there's only ever one scheduler per database. The `jobs` table
//! records when each job last ran and how it went.

use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use crate::db::now;
use crate::state::AppState;

pub struct Job {
    pub name: &'static str,
    pub every_secs: i64,
    pub timeout_secs: u64,
}

pub const JOBS: &[Job] = &[
    Job { name: "housekeeping", every_secs: 3600, timeout_secs: 1800 },
    Job { name: "audit-verify", every_secs: 86400, timeout_secs: 3600 },
    Job { name: "notify", every_secs: 60, timeout_secs: 900 },
    Job { name: "sources", every_secs: 60, timeout_secs: 3600 },
    Job { name: "retention", every_secs: 86400, timeout_secs: 3600 },
    Job { name: "digest", every_secs: 86400, timeout_secs: 1800 },
];

/// Which jobs are running, a way to wake the scheduler early, and when it last
/// looked for work (for the health check).
#[derive(Default)]
pub struct Runner {
    running: Mutex<HashSet<&'static str>>,
    pub wake: tokio::sync::Notify,
    pub heartbeat: AtomicI64,
}

/// Held while a job runs. Dropping it, including when a job panics or times
/// out, frees the job to run again.
struct Claim<'a>(&'a Runner, &'static str);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.running.lock().expect("job set").remove(self.1);
    }
}

impl Runner {
    fn claim(&self, name: &'static str) -> Option<Claim<'_>> {
        // Release the set before building the claim: a Claim that's dropped
        // straight away removes itself, which needs the lock.
        let inserted = self.running.lock().expect("job set").insert(name);
        inserted.then(|| Claim(self, name))
    }
    pub fn is_running(&self, name: &str) -> bool {
        self.running.lock().expect("job set").contains(name)
    }
    /// Seconds since the scheduler last looked for due jobs, if it has started.
    pub fn stalled_for(&self) -> Option<i64> {
        let beat = self.heartbeat.load(Ordering::Relaxed);
        (beat > 0).then(|| now() - beat)
    }
}

const LOGIN_TOKEN_KEEP_SECS: i64 = 86400;
const SESSION_KEEP_SECS: i64 = 7 * 86400;
const TEMP_MAX_AGE: Duration = Duration::from_secs(86400);
const SENT_MAIL_KEEP_SECS: i64 = 30 * 86400;
/// Longer than any upload takes, so the sweep never catches one in progress.
const PENDING_UPLOAD_MAX_SECS: i64 = 6 * 3600;

/// Runs forever, looking for due jobs once a minute or when woken.
pub async fn run_scheduler(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        state.jobs.heartbeat.store(now(), Ordering::Relaxed);
        if let Err(e) = spawn_due(&state).await {
            tracing::error!(error = ?e, "scheduler couldn't read the job table");
        }
        tokio::select! {
            _ = tick.tick() => {}
            _ = state.jobs.wake.notified() => {}
        }
    }
}

/// Starts each due job that isn't already running, in its own task.
async fn spawn_due(state: &AppState) -> anyhow::Result<()> {
    for job in JOBS {
        let next: Option<i64> = sqlx::query_scalar("SELECT next_run_at FROM jobs WHERE name = ?")
            .bind(job.name)
            .fetch_optional(&state.db.r)
            .await?;
        if next.is_none_or(|n| n <= now()) && !state.jobs.is_running(job.name) {
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = run(&state, job.name).await {
                    tracing::warn!(job = job.name, error = %e, "job didn't run");
                }
            });
        }
    }
    Ok(())
}

/// Asks the scheduler to run a job as soon as it's free, rather than running
/// it in the caller's request.
pub async fn request(state: &AppState, name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(JOBS.iter().any(|j| j.name == name), "no job {name}");
    sqlx::query(
        "INSERT INTO jobs (name, next_run_at) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET next_run_at = excluded.next_run_at",
    )
    .bind(name)
    .bind(now())
    .execute(&state.db.w)
    .await?;
    state.jobs.wake.notify_one();
    Ok(())
}

async fn dispatch(state: AppState, name: &'static str) -> anyhow::Result<String> {
    match name {
        "housekeeping" => housekeeping(&state).await,
        "audit-verify" => audit_verify(&state).await,
        "notify" => crate::web::notify::drain(&state).await,
        "sources" => crate::sources::run_due(&state).await,
        "retention" => crate::governance::retention_job(&state).await,
        "digest" => crate::governance::digest(&state).await,
        _ => anyhow::bail!("no job {name}"),
    }
}

/// Runs one job now and records the outcome. Refuses if it's already running.
/// A panic or timeout counts as a failure and the job runs again at its next
/// interval.
pub async fn run(state: &AppState, name: &str) -> anyhow::Result<()> {
    let job = JOBS.iter().find(|j| j.name == name).ok_or_else(|| anyhow::anyhow!("no job {name}"))?;
    let Some(_claim) = state.jobs.claim(job.name) else { anyhow::bail!("{name} is already running") };
    let started = now();
    let task = tokio::spawn(dispatch(state.clone(), job.name));
    let abort = task.abort_handle();
    let result = match tokio::time::timeout(Duration::from_secs(job.timeout_secs), task).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) if e.is_panic() => Err(anyhow::anyhow!("the job panicked")),
        Ok(Err(e)) => Err(anyhow::anyhow!("the job was cancelled: {e}")),
        Err(_) => {
            abort.abort();
            Err(anyhow::anyhow!("the job took longer than {} seconds and was stopped", job.timeout_secs))
        }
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
    // Sent notifications only need keeping long enough to stop duplicates.
    sqlx::query("DELETE FROM mail_queue WHERE sent_at < ?").bind(t - SENT_MAIL_KEEP_SECS).execute(&state.db.w).await?;
    // Uploads abandoned mid-way, such as by a dropped connection.
    let abandoned = crate::content::sweep_pending(state, PENDING_UPLOAD_MAX_SECS).await?;
    // Files of withdrawn versions left behind by a crash between the two steps.
    let leftover: Vec<String> =
        sqlx::query_scalar("SELECT id FROM versions WHERE withdrawn_at < ? AND files_removed_at IS NULL LIMIT 500")
            .bind(t - 3600)
            .fetch_all(&state.db.r)
            .await?;
    for id in &leftover {
        crate::governance::remove_withdrawn_files(state, id).await?;
    }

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
    Ok(format!(
        "removed {tokens} login tokens, {sessions} sessions, {temps} temp files, {abandoned} abandoned uploads, {} withdrawn versions' files",
        leftover.len()
    ))
}

async fn audit_verify(state: &AppState) -> anyhow::Result<String> {
    let reports = crate::audit::verify_db(&state.db.r, &state.keys).await?;
    let broken: Vec<String> = reports
        .iter()
        .filter_map(|r| {
            r.broken_at.map(|seq| match &r.problem {
                Some(p) => format!("{} at seq {seq} ({p})", r.chain),
                None => format!("{} at seq {seq}", r.chain),
            })
        })
        .collect();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_runs_once_at_a_time_and_frees_itself_even_on_panic() {
        let r = Runner::default();
        let held = r.claim("notify").unwrap();
        assert!(r.claim("notify").is_none());
        assert!(r.claim("digest").is_some(), "other jobs aren't blocked");
        drop(held);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = r.claim("notify").unwrap();
            panic!("job blew up");
        }));
        assert!(caught.is_err());
        assert!(r.claim("notify").is_some(), "a panic doesn't leave the job stuck");
    }

    #[test]
    fn notification_retries_back_off() {
        use crate::web::notify::retry_delay;
        let delays: Vec<i64> = (1..=7).map(retry_delay).collect();
        assert_eq!(delays[0], 240);
        assert!(delays.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(*delays.last().unwrap(), 6 * 3600);
        assert!(delays.iter().sum::<i64>() > 12 * 3600, "retries span most of a day");
    }
}
