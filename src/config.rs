//! Configuration from environment variables. Secrets can also come from `NAME_FILE`.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ipnet::IpNet;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditIp {
    Full,
    Truncated,
    None,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub base_url: Url,
    /// `scheme://host[:port]`, no trailing slash. Used for Origin checks and CSP.
    pub base_origin: String,
    pub master_key: [u8; 32],
    pub previous_master_key: Option<[u8; 32]>,
    pub bootstrap_admin_email: Option<String>,
    pub smtp_url: Option<String>,
    pub mail_from: Option<String>,
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    pub trusted_proxies: Vec<IpNet>,
    pub audit_ip: AuditIp,
    pub content_allowed_hosts: Vec<String>,
    pub dev: bool,
}

/// Reads `NAME`, or the contents of the file named by `NAME_FILE`.
fn var(name: &str) -> anyhow::Result<Option<String>> {
    if let Ok(v) = std::env::var(name) {
        let v = v.trim().to_string();
        return Ok(if v.is_empty() { None } else { Some(v) });
    }
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        let v = std::fs::read_to_string(&path).with_context(|| format!("reading {name}_FILE at {path}"))?;
        let v = v.trim().to_string();
        return Ok(if v.is_empty() { None } else { Some(v) });
    }
    Ok(None)
}

pub fn parse_key(name: &str, value: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = STANDARD.decode(value.trim()).with_context(|| format!("{name} is not valid base64"))?;
    bytes.try_into().map_err(|b: Vec<u8>| anyhow::anyhow!("{name} must decode to 32 bytes, got {}", b.len()))
}

pub fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let dev = matches!(var("PUBLICSERVE_DEV")?.as_deref(), Some("1" | "true" | "yes"));

        let base_url: Url = var("PUBLICSERVE_BASE_URL")?
            .context("PUBLICSERVE_BASE_URL is required")?
            .parse()
            .context("PUBLICSERVE_BASE_URL is not a URL")?;
        if base_url.scheme() != "https" && !dev {
            bail!("PUBLICSERVE_BASE_URL must be https:// (set PUBLICSERVE_DEV=1 for local http)");
        }

        let master_key = parse_key(
            "PUBLICSERVE_MASTER_KEY",
            &var("PUBLICSERVE_MASTER_KEY")?
                .context("PUBLICSERVE_MASTER_KEY is required. Generate one with `publicserve gen-key`")?,
        )?;
        let previous_master_key = var("PUBLICSERVE_MASTER_KEY_PREVIOUS")?
            .map(|v| parse_key("PUBLICSERVE_MASTER_KEY_PREVIOUS", &v))
            .transpose()?;

        let smtp_url = var("PUBLICSERVE_SMTP_URL")?;
        let mail_from = var("PUBLICSERVE_MAIL_FROM")?;
        if !dev && (smtp_url.is_none() || mail_from.is_none()) {
            bail!("PUBLICSERVE_SMTP_URL and PUBLICSERVE_MAIL_FROM are required (or set PUBLICSERVE_DEV=1)");
        }

        let trusted_proxies = match var("PUBLICSERVE_TRUSTED_PROXIES")? {
            Some(v) => v
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<IpNet>().with_context(|| format!("bad CIDR in PUBLICSERVE_TRUSTED_PROXIES: {s}")))
                .collect::<anyhow::Result<_>>()?,
            None => Vec::new(),
        };

        let audit_ip = match var("PUBLICSERVE_AUDIT_IP")?.as_deref() {
            None | Some("full") => AuditIp::Full,
            Some("truncated") => AuditIp::Truncated,
            Some("none") => AuditIp::None,
            Some(other) => bail!("PUBLICSERVE_AUDIT_IP must be full, truncated or none, got {other}"),
        };

        let content_allowed_hosts = match var("PUBLICSERVE_CONTENT_ALLOWED_HOSTS")? {
            Some(v) => v
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let u: Url =
                        s.parse().with_context(|| format!("bad origin in PUBLICSERVE_CONTENT_ALLOWED_HOSTS: {s}"))?;
                    if u.scheme() != "https" {
                        bail!("PUBLICSERVE_CONTENT_ALLOWED_HOSTS entries must be https: {s}");
                    }
                    Ok(origin_of(&u))
                })
                .collect::<anyhow::Result<_>>()?,
            None => Vec::new(),
        };

        Ok(Config {
            base_origin: origin_of(&base_url),
            base_url,
            master_key,
            previous_master_key,
            bootstrap_admin_email: var("PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL")?.map(|e| e.to_lowercase()),
            smtp_url,
            mail_from,
            data_dir: var("PUBLICSERVE_DATA_DIR")?.unwrap_or_else(|| "/data".into()).into(),
            listen: var("PUBLICSERVE_LISTEN")?
                .unwrap_or_else(|| "0.0.0.0:8080".into())
                .parse()
                .context("PUBLICSERVE_LISTEN is not host:port")?,
            trusted_proxies,
            audit_ip,
            content_allowed_hosts,
            dev,
        })
    }

    /// `__Host-` cookies need Secure, which browsers refuse over plain http in dev.
    pub fn cookie_name(&self, base: &str) -> String {
        if self.base_url.scheme() == "https" { format!("__Host-{base}") } else { base.to_string() }
    }

    pub fn secure_cookies(&self) -> bool {
        self.base_url.scheme() == "https"
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_origin, path)
    }
}
