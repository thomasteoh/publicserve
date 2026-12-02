//! Encrypted content store. PRD sections 7 and 10, build plan phase 5.
//!
//! Files live at `v/<versionId>/<n>` in an object store: local disk by default,
//! or S3 / Azure Blob via `PUBLICSERVE_STORE`. Each file is encrypted with its
//! org's data key in 64 KiB chunks, and the storage key is the AAD, so files
//! can't be swapped. The store only ever sees ciphertext.

pub mod ingest;
pub mod publish;

use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail};
use bytes::{Bytes, BytesMut};
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt, TryStreamExt};
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::prefix::PrefixStore;
use object_store::{GetOptions, GetRange, ObjectStore, ObjectStoreExt, WriteMultipart};
use tokio::io::AsyncReadExt;

use crate::crypto::{CHUNK, FileCipher, HEADER, SEALED_CHUNK};
use crate::state::AppState;

#[derive(Clone)]
pub struct Store {
    objects: Arc<dyn ObjectStore>,
    pub tmp: PathBuf,
    /// Where content lives, for logs. Never includes credentials.
    pub location: String,
}

/// A temporary file or directory that's deleted when dropped.
pub struct TempPath(pub PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        let p = &self.0;
        let _ = if p.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
    }
}

/// Builds an object store from a URL: `file:///path`, `s3://bucket/prefix` or
/// `az://container/prefix`. Cloud credentials come from the usual `AWS_*` and
/// `AZURE_*` environment variables (or instance identity), never the database.
pub fn object_store_from_url(url: &str) -> anyhow::Result<(Arc<dyn ObjectStore>, String)> {
    let parsed: url::Url = url.parse().with_context(|| format!("store URL {url:?} isn't a URL"))?;
    let shown = format!("{}://{}{}", parsed.scheme(), parsed.host_str().unwrap_or(""), parsed.path());
    if parsed.scheme() == "file" {
        let root = PathBuf::from(parsed.path());
        std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        return Ok((Arc::new(LocalFileSystem::new_with_prefix(root)?.with_automatic_cleanup(true)), shown));
    }
    if !matches!(parsed.scheme(), "s3" | "az" | "azure" | "abfs" | "abfss") {
        bail!("store URL must start with file://, s3:// or az://, got {}", parsed.scheme());
    }
    let env = std::env::vars().filter(|(k, _)| k.starts_with("AWS_") || k.starts_with("AZURE_"));
    let (store, prefix) = object_store::parse_url_opts(&parsed, env).context("configuring object store")?;
    let store: Arc<dyn ObjectStore> = Arc::from(store);
    let store = if prefix.as_ref().is_empty() { store } else { Arc::new(PrefixStore::new(store, prefix)) as _ };
    Ok((store, shown))
}

impl Store {
    /// Local disk under `root`. The default, and what tests use.
    pub fn local(root: PathBuf, tmp: PathBuf) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        let location = format!("file://{}", root.display());
        Ok(Store {
            objects: Arc::new(LocalFileSystem::new_with_prefix(root)?.with_automatic_cleanup(true)),
            tmp,
            location,
        })
    }

    pub fn from_url(url: &str, tmp: PathBuf) -> anyhow::Result<Self> {
        let (objects, location) = object_store_from_url(url)?;
        Ok(Store { objects, tmp, location })
    }

    pub fn temp_path(&self) -> TempPath {
        TempPath(self.tmp.join(crate::db::new_id()))
    }

    fn path(&self, key: &str) -> anyhow::Result<ObjPath> {
        let ok = key.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/');
        if !ok {
            bail!("bad storage key {key}");
        }
        Ok(ObjPath::from(key))
    }

    pub fn version_key(version_id: &str, n: usize) -> String {
        format!("v/{version_id}/{n}")
    }

    /// Encrypts `src` into the store under `key`, streaming in multipart chunks.
    pub async fn put_file(&self, dek: &[u8; 32], key: &str, src: &std::path::Path) -> anyhow::Result<()> {
        let path = self.path(key)?;
        let mut input = tokio::fs::File::open(src).await.with_context(|| format!("opening {}", src.display()))?;
        let upload = self.objects.put_multipart(&path).await?;
        let mut w = WriteMultipart::new(upload);
        let (fc, header) = FileCipher::for_writing(dek, key);
        w.write(&header);
        let result = async {
            let mut current = read_chunk(&mut input).await?;
            let mut counter: u32 = 0;
            loop {
                let next = read_chunk(&mut input).await?;
                let last = next.is_empty();
                w.write(&fc.seal(counter, last, &current));
                if last {
                    break;
                }
                current = next;
                counter = counter.checked_add(1).context("file too large")?;
            }
            anyhow::Ok(())
        }
        .await;
        match result {
            Ok(()) => {
                w.finish().await?;
                Ok(())
            }
            Err(e) => {
                let _ = w.abort().await;
                Err(e)
            }
        }
    }

    /// Size of the encrypted body and a cipher for reading it.
    async fn open_cipher(&self, dek: &[u8; 32], key: &str, path: &ObjPath) -> anyhow::Result<(FileCipher, usize)> {
        let size = self.objects.head(path).await.with_context(|| format!("looking up {key}"))?.size as usize;
        if size < HEADER + 16 {
            bail!("{key} is truncated");
        }
        let header = self.objects.get_range(path, 0..HEADER as u64).await?;
        Ok((FileCipher::for_reading(dek, key, &header)?, size - HEADER))
    }

    async fn body_stream(
        &self,
        path: &ObjPath,
        range: Range<u64>,
    ) -> anyhow::Result<BoxStream<'static, object_store::Result<Bytes>>> {
        let opts = GetOptions { range: Some(GetRange::Bounded(range)), ..Default::default() };
        Ok(self.objects.get_opts(path, opts).await?.into_stream())
    }

    /// Streams the decrypted plaintext of `key`.
    pub async fn open(
        &self,
        dek: &[u8; 32],
        key: &str,
    ) -> anyhow::Result<impl Stream<Item = io::Result<Bytes>> + Send + 'static> {
        let path = self.path(key)?;
        let (fc, body) = self.open_cipher(dek, key, &path).await?;
        let chunks = body.div_ceil(SEALED_CHUNK);
        let inner = self.body_stream(&path, HEADER as u64..(HEADER + body) as u64).await?;
        Ok(decrypt_chunks(inner, fc, body, 0, chunks - 1, 0, None))
    }

    /// Streams plaintext bytes `start..=end`, fetching and decrypting only the chunks they fall in.
    pub async fn open_range(
        &self,
        dek: &[u8; 32],
        key: &str,
        start: u64,
        end: u64,
    ) -> anyhow::Result<impl Stream<Item = io::Result<Bytes>> + Send + 'static> {
        let path = self.path(key)?;
        let (fc, body) = self.open_cipher(dek, key, &path).await?;
        let chunks = body.div_ceil(SEALED_CHUNK);
        let (first, last) = ((start as usize) / CHUNK, (end as usize) / CHUNK);
        if end < start || last >= chunks {
            bail!("range past the end of {key}");
        }
        let from = HEADER + first * SEALED_CHUNK;
        let to = HEADER + ((last + 1) * SEALED_CHUNK).min(body);
        let inner = self.body_stream(&path, from as u64..to as u64).await?;
        Ok(decrypt_chunks(inner, fc, body, first, last, start as usize % CHUNK, Some(end as usize % CHUNK + 1)))
    }

    /// Deletes a version's files and returns how many were removed.
    pub async fn delete_version(&self, version_id: &str) -> usize {
        let Ok(prefix) = self.path(&format!("v/{version_id}")) else { return 0 };
        let objects = self.objects.clone();
        let locations = objects.list(Some(&prefix)).map_ok(|m| m.location).boxed();
        let mut deleted = objects.delete_stream(locations);
        let mut n = 0;
        while let Some(r) = deleted.next().await {
            match r {
                Ok(_) => n += 1,
                Err(e) => tracing::warn!(error = %e, version_id, "deleting version content failed"),
            }
        }
        n
    }

    /// Number of files stored under a version.
    pub async fn version_file_count(&self, version_id: &str) -> anyhow::Result<usize> {
        let prefix = self.path(&format!("v/{version_id}"))?;
        Ok(self.objects.list(Some(&prefix)).try_collect::<Vec<_>>().await?.len())
    }

    /// Version ids under `v/`. Some S3-compatible servers keep listing a prefix
    /// after its last object is deleted, so callers mustn't treat presence here
    /// as proof that files exist.
    pub async fn version_ids(&self) -> anyhow::Result<Vec<String>> {
        let listing = self.objects.list_with_delimiter(Some(&ObjPath::from("v"))).await?;
        Ok(listing.common_prefixes.iter().filter_map(|p| p.filename().map(str::to_string)).collect())
    }

    /// Every object, for migration between stores.
    pub fn list_all(&self) -> BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.objects.list(None)
    }

    /// Copies raw (still encrypted) objects into another store, verifying sizes.
    pub async fn copy_to(&self, target: &Store) -> anyhow::Result<(u64, u64)> {
        let (mut count, mut bytes) = (0u64, 0u64);
        let mut listing = self.list_all();
        while let Some(meta) = listing.next().await {
            let meta = meta?;
            let mut stream = self.objects.get(&meta.location).await?.into_stream();
            let mut w = WriteMultipart::new(target.objects.put_multipart(&meta.location).await?);
            while let Some(chunk) = stream.next().await {
                w.write(&chunk?);
            }
            w.finish().await?;
            let copied = target.objects.head(&meta.location).await?.size;
            if copied != meta.size {
                bail!("{} copied as {copied} bytes, expected {}", meta.location, meta.size);
            }
            count += 1;
            bytes += meta.size;
        }
        Ok((count, bytes))
    }
}

/// Reassembles an arbitrary byte stream into sealed chunks `first..=last` and
/// decrypts them. `lo` trims the start of the first chunk; `hi` ends the last.
fn decrypt_chunks(
    inner: BoxStream<'static, object_store::Result<Bytes>>,
    fc: FileCipher,
    body: usize,
    first: usize,
    last: usize,
    lo: usize,
    hi: Option<usize>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    let chunks = body.div_ceil(SEALED_CHUNK);
    futures_util::stream::try_unfold(
        (inner, BytesMut::new(), fc, first),
        move |(mut inner, mut buf, fc, i)| async move {
            if i > last {
                return Ok(None);
            }
            let is_final = i + 1 == chunks;
            let want = if is_final { body - i * SEALED_CHUNK } else { SEALED_CHUNK };
            while buf.len() < want {
                match inner.next().await {
                    Some(Ok(b)) => buf.extend_from_slice(&b),
                    Some(Err(e)) => return Err(io::Error::other(e)),
                    None => return Err(io::Error::other("content ended early")),
                }
            }
            let sealed = buf.split_to(want);
            let plain = fc.open(i as u32, is_final, &sealed).map_err(io::Error::other)?;
            let start = if i == first { lo } else { 0 };
            let end = if i == last { hi.unwrap_or(plain.len()).min(plain.len()) } else { plain.len() };
            // A stored file shorter than its recorded size is an error, not a panic.
            let part = plain.get(start..end).ok_or_else(|| io::Error::other("content is shorter than recorded"))?;
            Ok(Some((Bytes::copy_from_slice(part), (inner, buf, fc, i + 1))))
        },
    )
}

async fn read_chunk(f: &mut tokio::fs::File) -> io::Result<Vec<u8>> {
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

/// Empties the temp dir and removes files left by uploads that never
/// committed. Runs before the server accepts requests, when nothing is uploading.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    crate::sources::recover(state).await?;
    let store = &state.store;
    if tokio::fs::try_exists(&store.tmp).await? {
        tokio::fs::remove_dir_all(&store.tmp).await?;
    }
    tokio::fs::create_dir_all(&store.tmp).await?;
    let removed = sweep_pending(state, i64::MAX).await?;
    if removed > 0 {
        tracing::warn!(removed, "removed files from uploads that never committed");
    }
    Ok(())
}

/// Deletes the files of uploads recorded in `pending_uploads` that started more
/// than `older_than_secs` ago. Only uploads this database started are touched:
/// a store shared with another instance, or holding files a restored backup
/// doesn't know about, is left alone.
pub async fn sweep_pending(state: &AppState, older_than_secs: i64) -> anyhow::Result<usize> {
    let cutoff = if older_than_secs == i64::MAX { i64::MAX } else { crate::db::now() - older_than_secs };
    let ids: Vec<String> = sqlx::query_scalar("SELECT version_id FROM pending_uploads WHERE started_at < ?")
        .bind(cutoff)
        .fetch_all(&state.db.r)
        .await?;
    for id in &ids {
        state.store.delete_version(id).await;
        sqlx::query("DELETE FROM pending_uploads WHERE version_id = ?").bind(id).execute(&state.db.w).await?;
    }
    Ok(ids.len())
}

#[cfg(test)]
mod tests {
    use futures_util::TryStreamExt;

    use super::*;

    #[tokio::test]
    async fn put_and_open_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path().join("content"), dir.path().join("tmp")).unwrap();
        tokio::fs::create_dir_all(&store.tmp).await.unwrap();
        let dek = [5u8; 32];
        for len in [0usize, 10, CHUNK, CHUNK * 2 + 3] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let src = store.tmp.join("src");
            tokio::fs::write(&src, &data).await.unwrap();
            let key = format!("v/V{len}/0");
            store.put_file(&dek, &key, &src).await.unwrap();
            let on_disk = tokio::fs::read(dir.path().join("content").join(&key)).await.unwrap();
            assert_eq!(crate::crypto::decrypt_all(&dek, &key, &on_disk).unwrap(), data);
            let got: Vec<Bytes> = store.open(&dek, &key).await.unwrap().try_collect().await.unwrap();
            assert_eq!(got.concat(), data, "len {len}");
        }
    }

    #[tokio::test]
    async fn ranges_match_the_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path().join("content"), dir.path().join("tmp")).unwrap();
        tokio::fs::create_dir_all(&store.tmp).await.unwrap();
        let dek = [6u8; 32];
        let data: Vec<u8> = (0..(CHUNK * 3 + 100)).map(|i| (i % 249) as u8).collect();
        let src = store.tmp.join("src");
        tokio::fs::write(&src, &data).await.unwrap();
        store.put_file(&dek, "v/R/0", &src).await.unwrap();
        let n = data.len() as u64;
        for (a, b) in
            [(0, 0), (0, 99), (10, CHUNK as u64 + 5), (CHUNK as u64, CHUNK as u64 * 2 - 1), (n - 50, n - 1), (5, n - 1)]
        {
            let got: Vec<Bytes> = store.open_range(&dek, "v/R/0", a, b).await.unwrap().try_collect().await.unwrap();
            assert_eq!(got.concat(), &data[a as usize..=b as usize], "{a}-{b}");
        }
    }

    #[test]
    fn storage_keys_cannot_escape() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path().join("c"), dir.path().join("t")).unwrap();
        assert!(store.path("v/abc/0").is_ok());
        assert!(store.path("v/../etc/passwd").is_err());
        assert!(store.path("/etc/passwd").is_err());
        assert!(store.path("v//0").is_err());
    }
}
