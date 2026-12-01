use std::sync::Arc;

use crate::config::Config;
use crate::content::Store;
use crate::crypto::Keys;
use crate::db::Db;
use crate::mail::Mailer;
use crate::ratelimit::Limiter;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub keys: Arc<Keys>,
    pub db: Db,
    pub mailer: Mailer,
    pub limiter: Arc<Limiter>,
    pub store: Store,
}

impl AppState {
    pub fn new(cfg: Config, db: Db, mailer: Mailer) -> anyhow::Result<Self> {
        let keys = Keys::new(&cfg.master_key);
        let tmp = cfg.data_dir.join("tmp");
        let store = match &cfg.store_url {
            Some(url) => Store::from_url(url, tmp)?,
            None => Store::local(cfg.data_dir.join("content"), tmp)?,
        };
        Ok(AppState { keys: Arc::new(keys), cfg: Arc::new(cfg), db, mailer, limiter: Arc::default(), store })
    }
}
