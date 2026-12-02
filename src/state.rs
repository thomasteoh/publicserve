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
    /// Unwrapped org data keys, by org. Every file served needs one, and the
    /// wrapped form only changes when the server restarts after a rotation.
    deks: Arc<std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>>,
}

impl AppState {
    pub async fn new(cfg: Config, db: Db, mailer: Mailer) -> anyhow::Result<Self> {
        let keys = crate::crypto::load_ring(&db.r, &cfg.master_key).await?;
        // The first start records which master key this instance uses.
        sqlx::query("UPDATE instance SET key_check = ? WHERE id = 1 AND key_check IS NULL")
            .bind(keys.key_check())
            .execute(&db.w)
            .await?;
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
            deks: Arc::default(),
        })
    }
}

impl AppState {
    /// An org's data key, unwrapped with whichever master key version wrapped it.
    pub async fn org_dek(&self, org_id: &str) -> anyhow::Result<[u8; 32]> {
        if let Some(k) = self.deks.lock().expect("dek cache").get(org_id) {
            return Ok(*k);
        }
        let (wrapped, version): (Vec<u8>, i64) =
            sqlx::query_as("SELECT dek_wrapped, key_version FROM orgs WHERE id = ?")
                .bind(org_id)
                .fetch_one(&self.db.r)
                .await?;
        if version != self.keys.version {
            anyhow::bail!("org {org_id} has key version {version}, expected {}", self.keys.version);
        }
        let dek = self.keys.unwrap_dek(org_id, &wrapped)?;
        self.deks.lock().expect("dek cache").insert(org_id.to_string(), dek);
        Ok(dek)
    }
}
