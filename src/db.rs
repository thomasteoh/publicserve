//! SQLite pools. Writes go through a single-connection pool so writers never race,
//! which also keeps each audit chain strictly ordered.

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

#[derive(Clone)]
pub struct Db {
    /// Read pool. Many connections.
    pub r: SqlitePool,
    /// Write pool. Exactly one connection.
    pub w: SqlitePool,
}

/// Opens the database for the server, creating it and running migrations.
pub async fn open(data_dir: &Path) -> anyhow::Result<Db> {
    tokio::fs::create_dir_all(data_dir).await?;
    let path = data_dir.join("publicserve.db");
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        // Deleted rows are overwritten rather than left in free pages, so an
        // erased person's details or a deleted org's key don't linger in the file.
        .pragma("secure_delete", "ON")
        .busy_timeout(Duration::from_secs(10));

    let w = SqlitePoolOptions::new().max_connections(1).connect_with(opts.clone()).await?;
    sqlx::migrate!("./migrations").run(&w).await?;
    let r = SqlitePoolOptions::new().max_connections(8).connect_with(opts.read_only(true)).await?;
    Ok(Db { r, w })
}

/// Opens an existing database for a command-line tool: never creates one (so a
/// wrong data directory is an error, not an empty database) and never migrates
/// (so a newer binary can't change the schema under an older running server).
/// Refuses a database whose schema doesn't match this binary.
pub async fn open_existing(data_dir: &Path, writable: bool) -> anyhow::Result<Db> {
    let path = data_dir.join("publicserve.db");
    anyhow::ensure!(path.exists(), "no database at {} (check PUBLICSERVE_DATA_DIR)", path.display());
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(false)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(10));
    let w = SqlitePoolOptions::new().max_connections(1).connect_with(opts.clone().read_only(!writable)).await?;
    let have: Option<i64> = sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
        .fetch_one(&w)
        .await
        .unwrap_or(None);
    let want = sqlx::migrate!("./migrations").iter().map(|m| m.version).max();
    match (have, want) {
        (Some(h), Some(w)) if h < w => {
            anyhow::bail!(
                "the database is from an older PublicServe. Start the server once with this version to upgrade it."
            )
        }
        (Some(h), Some(w)) if h > w => {
            anyhow::bail!("the database is from a newer PublicServe. Use that version's binary.")
        }
        (None, _) => anyhow::bail!("{} isn't a PublicServe database", path.display()),
        _ => {}
    }
    let r = SqlitePoolOptions::new().max_connections(4).connect_with(opts.read_only(true)).await?;
    Ok(Db { r, w })
}

/// An exclusive lock on the data directory, held for as long as the returned
/// file is. The server takes it so a second server, or a command that must not
/// run alongside one (key rotation, store migration), can't start.
pub fn lock_data_dir(data_dir: &Path) -> anyhow::Result<std::fs::File> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join("publicserve.lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => {
            anyhow::bail!("another PublicServe process is using {}. Stop the server first.", data_dir.display())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

pub fn new_id() -> String {
    ulid::Ulid::new().to_string()
}
