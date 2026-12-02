//! Streams uploads to a temp file with a hard size cap.

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::Multipart;
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

use crate::content::TempPath;
use crate::content::ingest::{Kind, MAX_UPLOAD_BYTES};
use crate::error::{AppError, AppResult, bad};
use crate::state::AppState;

pub struct UploadForm {
    pub fields: HashMap<String, String>,
    pub file: Option<(TempPath, Option<String>)>,
}

impl UploadForm {
    pub fn field(&self, name: &str) -> &str {
        self.fields.get(name).map(String::as_str).unwrap_or("")
    }
}

fn too_big() -> AppError {
    bad("The upload is larger than 250 MB.")
}

/// Reads a multipart form. Text fields are capped at 4 KiB, the `file` field at 250 MB.
pub async fn read_multipart(state: &AppState, mut mp: Multipart) -> AppResult<UploadForm> {
    let mut fields = HashMap::new();
    let mut file = None;
    while let Some(mut field) = mp.next_field().await.map_err(|e| bad(format!("Upload failed: {e}")))? {
        let name = field.name().unwrap_or_default().to_string();
        if name == "file" {
            let filename = field.file_name().map(str::to_string);
            let tmp = state.store.temp_path();
            let mut out = tokio::fs::File::create(&tmp.0).await?;
            let mut size: u64 = 0;
            while let Some(chunk) = field.chunk().await.map_err(|e| bad(format!("Upload failed: {e}")))? {
                size += chunk.len() as u64;
                if size > MAX_UPLOAD_BYTES {
                    return Err(too_big());
                }
                out.write_all(&chunk).await?;
            }
            out.flush().await?;
            if size > 0 {
                file = Some((tmp, filename));
            }
        } else {
            // Read in chunks and stop at the cap, rather than buffering whatever
            // the client sends and checking afterwards.
            let mut text = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(|e| bad(format!("Upload failed: {e}")))? {
                if text.len() + chunk.len() > 4096 {
                    return Err(bad(format!("The {name} field is too long.")));
                }
                text.extend_from_slice(&chunk);
            }
            let text = String::from_utf8(text).map_err(|_| bad(format!("The {name} field isn't text.")))?;
            fields.insert(name, text);
        }
    }
    Ok(UploadForm { fields, file })
}

/// Streams a raw request body to a temp file.
pub async fn read_body(state: &AppState, body: Body) -> AppResult<TempPath> {
    let tmp = state.store.temp_path();
    let mut out = tokio::fs::File::create(&tmp.0).await?;
    let mut size: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| bad(format!("Upload failed: {e}")))?;
        size += chunk.len() as u64;
        if size > MAX_UPLOAD_BYTES {
            return Err(too_big());
        }
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    Ok(tmp)
}

/// Decides zip or HTML from the first bytes, falling back to the filename.
pub async fn detect_kind(path: &TempPath, filename: Option<&str>) -> AppResult<Kind> {
    let mut head = [0u8; 4];
    let n = {
        use tokio::io::AsyncReadExt;
        let mut f = tokio::fs::File::open(&path.0).await?;
        f.read(&mut head).await?
    };
    if n == 4 && head == *b"PK\x03\x04" {
        return Ok(Kind::Zip);
    }
    match filename.map(|f| f.to_ascii_lowercase()) {
        Some(f) if f.ends_with(".zip") => Err(bad("That file is named .zip but isn't a zip.")),
        Some(f) if f.ends_with(".html") || f.ends_with(".htm") => Ok(Kind::Html),
        None => Ok(Kind::Html),
        Some(_) => Err(bad("Upload an .html file or a .zip of a rendered report.")),
    }
}
