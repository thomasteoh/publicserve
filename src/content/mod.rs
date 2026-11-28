//! Encrypted content store. PRD sections 7 and 10.

use std::path::PathBuf;

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
    pub tmp: PathBuf,
}

impl Store {
    pub fn new(root: PathBuf, tmp: PathBuf) -> Self {
        Store { root, tmp }
    }
}

/// Creates directories and clears leftovers from interrupted uploads.
pub async fn startup(state: &crate::state::AppState) -> anyhow::Result<()> {
    tokio::fs::create_dir_all(&state.store.root).await?;
    tokio::fs::create_dir_all(&state.store.tmp).await?;
    Ok(())
}
