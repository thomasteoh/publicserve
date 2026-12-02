//! Turns an upload (one HTML file or a zip) into a validated set of files with an
//! entry point. PRD section 7.1. The limits are constants on purpose: a setting
//! that can switch off zip-bomb protection is an attack surface.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::TempPath;

pub const MAX_UPLOAD_BYTES: u64 = 250 * 1024 * 1024;
pub const MAX_FILES: usize = 2_000;
pub const MAX_DEPTH: usize = 20;
pub const MAX_RATIO: u64 = 100;
const MAX_PATH_LEN: usize = 512;
const SCAN_LIMIT: u64 = 20 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Html,
    Zip,
}

#[derive(Debug)]
pub struct PreparedFile {
    pub path: String,
    pub src: PathBuf,
    pub size: u64,
    pub sha256: String,
}

pub struct Prepared {
    pub files: Vec<PreparedFile>,
    pub entrypoint: String,
    pub warnings: Vec<String>,
    /// Holds the extraction directory until the files are stored.
    pub _workdir: Option<TempPath>,
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

fn invalid(msg: impl Into<String>) -> IngestError {
    IngestError::Invalid(msg.into())
}

/// Checks one path from an archive or a filename. Returns it normalised.
pub fn clean_path(raw: &str) -> Result<String, IngestError> {
    if raw.is_empty() || raw.len() > MAX_PATH_LEN {
        return Err(invalid(format!("Path is empty or too long: {raw:.60}")));
    }
    if raw.starts_with('/') || raw.contains('\\') || raw.contains(':') {
        return Err(invalid(format!("Absolute or Windows-style path not allowed: {raw}")));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(invalid("Paths can't contain control characters."));
    }
    let segs: Vec<&str> = raw.trim_end_matches('/').split('/').collect();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err(invalid(format!("Path traversal or empty segment in {raw}")));
    }
    if segs.len() > MAX_DEPTH {
        return Err(invalid(format!("{raw} is nested deeper than {MAX_DEPTH} levels.")));
    }
    Ok(segs.join("/"))
}

pub fn is_html(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".html") || p.ends_with(".htm")
}

fn hash_file(path: &Path) -> io::Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let n = io::copy(&mut f, &mut h)?;
    Ok((n, hex::encode(h.finalize())))
}

/// Runs on a blocking thread: zip parsing and hashing are synchronous.
pub fn prepare(
    upload: &Path,
    kind: Kind,
    filename: Option<&str>,
    entrypoint: Option<&str>,
    workdir: TempPath,
) -> Result<Prepared, IngestError> {
    let upload_size = std::fs::metadata(upload)?.len();
    if upload_size == 0 {
        return Err(invalid("The upload is empty."));
    }
    if upload_size > MAX_UPLOAD_BYTES {
        return Err(invalid("The upload is larger than 250 MB."));
    }

    let (mut files, workdir) = match kind {
        Kind::Html => {
            let name = filename
                .and_then(|f| f.rsplit(['/', '\\']).next())
                .filter(|f| is_html(f))
                .map(clean_path)
                .transpose()?
                .unwrap_or_else(|| "index.html".into());
            let (size, sha256) = hash_file(upload)?;
            (vec![PreparedFile { path: name, src: upload.to_path_buf(), size, sha256 }], None)
        }
        Kind::Zip => (extract_zip(upload, upload_size, &workdir.0)?, Some(workdir)),
    };
    if files.is_empty() {
        return Err(invalid("The zip has no files in it."));
    }
    strip_common_root(&mut files);
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let entrypoint = resolve_entrypoint(&files, entrypoint)?;
    let warnings = scan_warnings(&files);
    Ok(Prepared { files, entrypoint, warnings, _workdir: workdir })
}

/// Largest central directory accepted: room for every allowed entry with a
/// long name, and far short of what a hostile directory needs to exhaust memory.
const MAX_CENTRAL_DIR: u64 = 8 * 1024 * 1024;

/// Reads the zip's end-of-central-directory record (and the zip64 one if
/// present) and refuses archives that claim too many entries or too large a
/// directory, before the zip library reads the directory into memory.
fn precheck_zip(f: &mut File, size: u64) -> Result<(), IngestError> {
    let tail_len = size.min(65_557) as usize;
    let mut tail = vec![0u8; tail_len];
    f.seek(SeekFrom::Start(size - tail_len as u64))?;
    f.read_exact(&mut tail)?;
    // Not finding the record is left to the zip library to report.
    let Some(at) = (0..tail_len.saturating_sub(21)).rev().find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]) else {
        return Ok(());
    };
    let u16_at = |b: &[u8], i: usize| u64::from(u16::from_le_bytes([b[i], b[i + 1]]));
    let u32_at = |b: &[u8], i: usize| u64::from(u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes")));
    let mut entries = u16_at(&tail, at + 10);
    let mut dir_size = u32_at(&tail, at + 12);
    let locator = at.checked_sub(20).filter(|&l| tail[l..l + 4] == [0x50, 0x4b, 0x06, 0x07]);
    if let Some(l) = locator {
        let offset = u64::from_le_bytes(tail[l + 8..l + 16].try_into().expect("8 bytes"));
        let mut rec = [0u8; 56];
        if offset.checked_add(56).is_some_and(|end| end <= size) {
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut rec)?;
            if rec[..4] == [0x50, 0x4b, 0x06, 0x06] {
                entries = u64::from_le_bytes(rec[32..40].try_into().expect("8 bytes"));
                dir_size = u64::from_le_bytes(rec[40..48].try_into().expect("8 bytes"));
            }
        }
    }
    if entries > (MAX_FILES * 2) as u64 {
        return Err(invalid(format!("The zip has more than {MAX_FILES} files.")));
    }
    if dir_size > MAX_CENTRAL_DIR {
        return Err(invalid("The zip's file list is too large."));
    }
    f.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn extract_zip(upload: &Path, upload_size: u64, dest: &Path) -> Result<Vec<PreparedFile>, IngestError> {
    let mut f = File::open(upload)?;
    precheck_zip(&mut f, upload_size)?;
    let mut archive = zip::ZipArchive::new(f).map_err(|_| invalid("That isn't a valid zip file."))?;
    if archive.len() > MAX_FILES * 2 {
        return Err(invalid(format!("The zip has more than {MAX_FILES} files.")));
    }
    let budget = (upload_size.saturating_mul(MAX_RATIO)).min(MAX_UPLOAD_BYTES);
    let mut total: u64 = 0;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    std::fs::create_dir_all(dest)?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| invalid(format!("Couldn't read zip entry {i}: {e}")))?;
        let raw_name =
            entry.name().map_err(|_| invalid(format!("Zip entry {i} has an unreadable name.")))?.into_owned();
        if entry.is_symlink() {
            return Err(invalid(format!("Symlinks aren't allowed: {raw_name}")));
        }
        if entry.is_dir() {
            continue;
        }
        let name = clean_path(&raw_name)?;
        if name.starts_with("__MACOSX/") || name.ends_with("/.DS_Store") || name == ".DS_Store" {
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(invalid(format!("Duplicate path in zip: {name}")));
        }
        if out.len() >= MAX_FILES {
            return Err(invalid(format!("The zip has more than {MAX_FILES} files.")));
        }
        let target = dest.join(format!("{}", out.len()));
        let mut f = File::create(&target)?;
        let mut h = Sha256::new();
        // Count bytes actually inflated rather than trusting the header.
        let mut limited = (&mut entry).take(budget - total + 1);
        let mut buf = [0u8; 64 * 1024];
        let mut size: u64 = 0;
        loop {
            let n = limited.read(&mut buf).map_err(|e| invalid(format!("Couldn't inflate {name}: {e}")))?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if total + size > budget {
                return Err(invalid(if budget < MAX_UPLOAD_BYTES {
                    "The zip expands to more than 100 times its size, which looks like a zip bomb."
                } else {
                    "The zip expands to more than 250 MB."
                }));
            }
            h.update(&buf[..n]);
            f.write_all(&buf[..n])?;
        }
        total += size;
        out.push(PreparedFile { path: name, src: target, size, sha256: hex::encode(h.finalize()) });
    }
    Ok(out)
}

/// `report/index.html` + `report/x.css` becomes `index.html` + `x.css`.
fn strip_common_root(files: &mut [PreparedFile]) {
    let Some(first) = files.first() else { return };
    let Some((root, _)) = first.path.split_once('/') else { return };
    let prefix = format!("{root}/");
    if files.iter().all(|f| f.path.starts_with(&prefix)) {
        for f in files.iter_mut() {
            f.path = f.path[prefix.len()..].to_string();
        }
    }
}

fn resolve_entrypoint(files: &[PreparedFile], explicit: Option<&str>) -> Result<String, IngestError> {
    if let Some(e) = explicit.filter(|e| !e.trim().is_empty()) {
        let e = clean_path(e.trim())?;
        return if files.iter().any(|f| f.path == e) {
            Ok(e)
        } else {
            Err(invalid(format!("The entry point {e} isn't in the upload.")))
        };
    }
    let root_html: Vec<&str> =
        files.iter().map(|f| f.path.as_str()).filter(|p| !p.contains('/') && is_html(p)).collect();
    match root_html.as_slice() {
        [one] => Ok(one.to_string()),
        [] => Err(invalid("There's no HTML file at the top level of the upload.")),
        many if many.contains(&"index.html") => Ok("index.html".into()),
        many => Err(invalid(format!(
            "Several HTML files at the top level and none is index.html. Name the entry point: {}",
            many.join(", ")
        ))),
    }
}

fn scan_warnings(files: &[PreparedFile]) -> Vec<String> {
    let mut storage = Vec::new();
    let mut external = Vec::new();
    for f in files {
        let lower = f.path.to_ascii_lowercase();
        let scriptish = is_html(&lower) || lower.ends_with(".js") || lower.ends_with(".mjs");
        if !scriptish || f.size > SCAN_LIMIT {
            continue;
        }
        let Ok(bytes) = std::fs::read(&f.src) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        if ["localStorage", "sessionStorage", "document.cookie"].iter().any(|s| text.contains(s)) {
            storage.push(f.path.clone());
        }
        let loads_remote =
            ["<script src=\"http", "<script src=\"//", "<script src='http", "rel=\"stylesheet\" href=\"http"]
                .iter()
                .any(|s| text.contains(s));
        if is_html(&lower) && loads_remote {
            external.push(f.path.clone());
        }
    }
    let mut w = Vec::new();
    if !storage.is_empty() {
        w.push(format!(
            "{} uses localStorage, sessionStorage or cookies. Reports run sandboxed, where those throw an error, so parts of the page may not load.",
            storage.join(", ")
        ));
    }
    if !external.is_empty() {
        w.push(format!(
            "{} loads scripts or styles from another site. Those are blocked unless an org admin allows the host in the organisation settings. Render with embed-resources to avoid this.",
            external.join(", ")
        ));
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An end-of-central-directory record claiming `entries` files and a
    /// directory of `dir_size` bytes, with nothing else: the claim alone must be refused.
    fn bare_eocd(entries: u16, dir_size: u32) -> Vec<u8> {
        let mut b = vec![0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0];
        b.extend_from_slice(&entries.to_le_bytes());
        b.extend_from_slice(&entries.to_le_bytes());
        b.extend_from_slice(&dir_size.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b
    }

    #[test]
    fn zips_claiming_huge_directories_are_refused_before_reading_them() {
        let dir = tempfile::tempdir().unwrap();
        for (entries, size, want) in [(5000, 100, "more than"), (10, 9 * 1024 * 1024, "too large")] {
            let p = dir.path().join("z.zip");
            std::fs::write(&p, bare_eocd(entries, size)).unwrap();
            let len = std::fs::metadata(&p).unwrap().len();
            let err = precheck_zip(&mut File::open(&p).unwrap(), len).expect_err("refused");
            assert!(matches!(&err, IngestError::Invalid(m) if m.contains(want)), "{err:?}");
        }
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                z.start_file(*name, opts).unwrap();
                z.write_all(data).unwrap();
            }
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    fn run(entries: &[(&str, &[u8])], entry: Option<&str>) -> Result<Prepared, IngestError> {
        let dir = tempfile::tempdir().unwrap();
        let up = dir.path().join("up.zip");
        std::fs::write(&up, zip_of(entries)).unwrap();
        let work = TempPath(dir.path().join("work"));
        let r = prepare(&up, Kind::Zip, None, entry, work);
        // Keep the tempdir alive for the duration of assertions on paths.
        std::mem::forget(dir);
        r
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        for bad in ["../evil.html", "a/../../evil", "/etc/passwd", "a\\b.html", "C:/x.html", "a//b"] {
            assert!(clean_path(bad).is_err(), "{bad}");
        }
        assert!(run(&[("../x.html", b"x")], None).is_err());
    }

    #[test]
    fn strips_a_single_top_level_folder_and_finds_index() {
        let p =
            run(&[("site/index.html", b"<p>hi"), ("site/about.html", b"a"), ("site/css/x.css", b"c")], None).unwrap();
        assert_eq!(p.entrypoint, "index.html");
        let paths: Vec<_> = p.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["about.html", "css/x.css", "index.html"]);
    }

    #[test]
    fn ambiguous_entrypoint_needs_naming() {
        let err = run(&[("a.html", b"a"), ("b.html", b"b")], None).err().unwrap();
        assert!(err.to_string().contains("a.html, b.html"));
        assert_eq!(run(&[("a.html", b"a"), ("b.html", b"b")], Some("b.html")).unwrap().entrypoint, "b.html");
    }

    #[test]
    fn rejects_zip_bombs() {
        let big = vec![0u8; 5 * 1024 * 1024];
        let err = run(&[("index.html", &big)], None).err().unwrap();
        assert!(err.to_string().contains("zip bomb"), "{err}");
    }

    #[test]
    fn warns_about_storage_apis() {
        let p = run(&[("index.html", b"<script>localStorage.x=1</script>")], None).unwrap();
        assert_eq!(p.warnings.len(), 1);
    }
}
