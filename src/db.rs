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

pub async fn open(data_dir: &Path) -> anyhow::Result<Db> {
    tokio::fs::create_dir_all(data_dir).await?;
    let path = data_dir.join("publicserve.db");
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(10));

    let w = SqlitePoolOptions::new().max_connections(1).connect_with(opts.clone()).await?;
    sqlx::migrate!("./migrations").run(&w).await?;
    let r = SqlitePoolOptions::new().max_connections(8).connect_with(opts.read_only(true)).await?;
    Ok(Db { r, w })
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
