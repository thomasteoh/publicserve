use std::sync::Arc;

use crate::config::Config;
use crate::content::Store;
use crate::crypto::KeyRing;
use crate::db::Db;
use crate::mail::Mailer;
use crate::ratelimit::Limiter;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub keys: Arc<KeyRing>,
    pub db: Db,
    pub mailer: Mailer,
    pub limiter: Arc<Limiter>,
    pub store: Store,
    pub jobs: Arc<crate::jobs::Runner>,
    /// Publishes that may run at once, across uploads, the API and sources.
    pub publish_slots: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    pub async fn new(cfg: Config, db: Db, mailer: Mailer) -> anyhow::Result<Self> {
        let version: i64 = sqlx::query_scalar("SELECT key_version FROM instance WHERE id = 1").fetch_one(&db.r).await?;
        let retired: Vec<(i64, Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT version, audit_key_wrapped, token_key_wrapped FROM retired_keys")
                .fetch_all(&db.r)
                .await?;
        let keys = KeyRing::load(&cfg.master_key, version, &retired)?;
        let tmp = cfg.data_dir.join("tmp");
        let store = match &cfg.store_url {
            Some(url) => Store::from_url(url, tmp)?,
            None => Store::local(cfg.data_dir.join("content"), tmp)?,
        };
        Ok(AppState {
            keys: Arc::new(keys),
            cfg: Arc::new(cfg),
            db,
            mailer,
            limiter: Arc::default(),
            store,
            jobs: Arc::default(),
            publish_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        })
    }
}

impl AppState {
    /// An org's data key, unwrapped with whichever master key version wrapped it.
    pub async fn org_dek(&self, org_id: &str) -> anyhow::Result<[u8; 32]> {
        let (wrapped, version): (Vec<u8>, i64) =
            sqlx::query_as("SELECT dek_wrapped, key_version FROM orgs WHERE id = ?")
                .bind(org_id)
                .fetch_one(&self.db.r)
                .await?;
        if version != self.keys.version {
            anyhow::bail!("org {org_id} has key version {version}, expected {}", self.keys.version);
        }
        self.keys.unwrap_dek(org_id, &wrapped)
    }
}
