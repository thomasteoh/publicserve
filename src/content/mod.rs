//! Encrypted content store on local disk. PRD sections 7 and 10.
//!
//! Files live at `content/v/<versionId>/<n>`, each encrypted with its org's data
//! key in 64 KiB chunks. The storage key is the AAD, so files can't be swapped.

pub mod ingest;
pub mod publish;

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use axum::body::Bytes;
use futures_util::Stream;
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

use crate::crypto::{CHUNK, FileCipher, HEADER, SEALED_CHUNK};
use crate::state::AppState;

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
    pub tmp: PathBuf,
}

/// A temporary file or directory that's deleted when dropped.
pub struct TempPath(pub PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        let p = &self.0;
        let _ = if p.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
    }
}

impl Store {
    pub fn new(root: PathBuf, tmp: PathBuf) -> Self {
        Store { root, tmp }
    }

    pub fn temp_path(&self) -> TempPath {
        TempPath(self.tmp.join(crate::db::new_id()))
    }

    fn path(&self, key: &str) -> anyhow::Result<PathBuf> {
        let ok = key.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/');
        if !ok {
            bail!("bad storage key {key}");
        }
        Ok(self.root.join(key))
    }

    pub fn version_key(version_id: &str, n: usize) -> String {
        format!("v/{version_id}/{n}")
    }

    /// Encrypts `src` into the store under `key`.
    pub async fn put_file(&self, dek: &[u8; 32], key: &str, src: &Path) -> anyhow::Result<()> {
        let dest = self.path(key)?;
        fs::create_dir_all(dest.parent().expect("keys have a parent")).await?;
        let part = dest.with_extension("part");
        let mut input = File::open(src).await.with_context(|| format!("opening {}", src.display()))?;
        let mut out = BufWriter::new(File::create(&part).await?);
        let (fc, header) = FileCipher::for_writing(dek, key);
        out.write_all(&header).await?;

        let mut current = read_chunk(&mut input).await?;
        let mut counter: u32 = 0;
        loop {
            let next = read_chunk(&mut input).await?;
            let last = next.is_empty();
            out.write_all(&fc.seal(counter, last, &current)).await?;
            if last {
                break;
            }
            current = next;
            counter = counter.checked_add(1).context("file too large")?;
        }
        out.flush().await?;
        out.into_inner().sync_all().await?;
        fs::rename(&part, &dest).await?;
        Ok(())
    }

    /// Streams the decrypted plaintext of `key`.
    pub async fn open(
        &self,
        dek: &[u8; 32],
        key: &str,
    ) -> anyhow::Result<impl Stream<Item = io::Result<Bytes>> + Send + 'static> {
        let path = self.path(key)?;
        let mut f = File::open(&path).await.with_context(|| format!("opening {key}"))?;
        let len = f.metadata().await?.len() as usize;
        if len < HEADER + 16 {
            bail!("{key} is truncated");
        }
        let mut header = [0u8; HEADER];
        f.read_exact(&mut header).await?;
        let fc = FileCipher::for_reading(dek, key, &header)?;
        let body = len - HEADER;
        let chunks = body.div_ceil(SEALED_CHUNK);

        Ok(futures_util::stream::try_unfold((f, fc, 0usize), move |(mut f, fc, i)| async move {
            if i == chunks {
                return Ok(None);
            }
            let last = i + 1 == chunks;
            let want = if last { body - i * SEALED_CHUNK } else { SEALED_CHUNK };
            let mut buf = vec![0u8; want];
            f.read_exact(&mut buf).await?;
            let plain = fc.open(i as u32, last, &buf).map_err(io::Error::other)?;
            Ok(Some((Bytes::from(plain), (f, fc, i + 1))))
        }))
    }

    pub async fn delete_version(&self, version_id: &str) {
        if let Ok(dir) = self.path(&format!("v/{version_id}")) {
            let _ = fs::remove_dir_all(dir).await;
        }
    }
}

async fn read_chunk(f: &mut File) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; CHUNK];
    let mut filled = 0;
    while filled < CHUNK {
        let n = f.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Creates directories, empties the temp dir and removes content left by uploads
/// that never committed. Runs before the server accepts requests.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    let store = &state.store;
    if fs::try_exists(&store.tmp).await? {
        fs::remove_dir_all(&store.tmp).await?;
    }
    fs::create_dir_all(&store.tmp).await?;
    let vdir = store.root.join("v");
    fs::create_dir_all(&vdir).await?;

    let mut entries = fs::read_dir(&vdir).await?;
    let mut removed = 0;
    while let Some(e) = entries.next_entry().await? {
        let name = e.file_name().to_string_lossy().into_owned();
        let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM versions WHERE id = ?)")
            .bind(&name)
            .fetch_one(&state.db.r)
            .await?;
        if !known {
            fs::remove_dir_all(e.path()).await?;
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::warn!(removed, "removed content from uploads that never committed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use futures_util::TryStreamExt;

    use super::*;

    #[tokio::test]
    async fn put_and_open_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("content"), dir.path().join("tmp"));
        fs::create_dir_all(&store.tmp).await.unwrap();
        let dek = [5u8; 32];
        for len in [0usize, 10, CHUNK, CHUNK * 2 + 3] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let src = store.tmp.join("src");
            fs::write(&src, &data).await.unwrap();
            let key = format!("v/V{len}/0");
            store.put_file(&dek, &key, &src).await.unwrap();
            let on_disk = fs::read(store.root.join(&key)).await.unwrap();
            assert_eq!(crate::crypto::decrypt_all(&dek, &key, &on_disk).unwrap(), data);
            let got: Vec<Bytes> = store.open(&dek, &key).await.unwrap().try_collect().await.unwrap();
            assert_eq!(got.concat(), data, "len {len}");
        }
    }

    #[test]
    fn storage_keys_cannot_escape() {
        let store = Store::new("/data/content".into(), "/data/tmp".into());
        assert!(store.path("v/abc/0").is_ok());
        assert!(store.path("v/../etc/passwd").is_err());
        assert!(store.path("/etc/passwd").is_err());
        assert!(store.path("v//0").is_err());
    }
}
