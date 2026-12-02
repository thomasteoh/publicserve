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
    pub bootstrap_admin_email: Option<String>,
    pub smtp_url: Option<String>,
    pub mail_from: Option<String>,
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    pub trusted_proxies: Vec<IpNet>,
    pub audit_ip: AuditIp,
    pub content_allowed_hosts: Vec<String>,
    /// Days of platform audit history to keep (sign-ins, admin changes). 0 keeps
    /// everything. At least 90.
    pub platform_audit_retention_days: i64,
    /// Separate origin for report content, on a different site from `base_url`.
    pub content_origin: Option<String>,
    /// Extra S3 or Azure endpoints sources may use (for MinIO, R2, sovereign
    /// clouds, emulators). Sources can otherwise only reach AWS and Azure public endpoints.
    pub source_endpoints: Vec<String>,
    /// Platform admins must use a second factor.
    pub require_mfa_platform_admins: bool,
    /// OpenID Connect providers people can sign in with.
    pub oidc: Vec<crate::oidc::Provider>,
    /// Object store URL for report files. `None` means `<data_dir>/content` on local disk.
    pub store_url: Option<String>,
    pub dev: bool,
}

/// Reads `NAME`, or the contents of the file named by `NAME_FILE`.
pub(crate) fn var(name: &str) -> anyhow::Result<Option<String>> {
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

/// The registrable domain ("site") of a URL, or the bare host for IPs and
/// single-label names. Cookies don't separate by port, so two origins on the same
/// site share cookies; the content origin must be on another site.
pub fn site_of(url: &Url) -> String {
    match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            psl::domain_str(&d).map(str::to_string).unwrap_or(d)
        }
        Some(ip) => ip.to_string(),
        None => String::new(),
    }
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

        let platform_audit_retention_days: i64 = match var("PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS")? {
            Some(v) => v.trim().parse().context("PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS is a number of days")?,
            None => 730,
        };
        if platform_audit_retention_days != 0 && platform_audit_retention_days < 90 {
            bail!("PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS must be 0 (keep everything) or at least 90");
        }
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

        let content_origin = match var("PUBLICSERVE_CONTENT_URL")? {
            None => None,
            Some(v) => {
                let u: Url = v.parse().context("PUBLICSERVE_CONTENT_URL is not a URL")?;
                if u.scheme() != "https" && !dev {
                    bail!("PUBLICSERVE_CONTENT_URL must be https://");
                }
                if site_of(&u) == site_of(&base_url) {
                    bail!(
                        "PUBLICSERVE_CONTENT_URL must be on a different site from PUBLICSERVE_BASE_URL \
                         (for example reports.example.com and example-content.net), or browsers will share cookies between them"
                    );
                }
                Some(origin_of(&u))
            }
        };

        Ok(Config {
            content_origin,
            store_url: var("PUBLICSERVE_STORE")?,
            require_mfa_platform_admins: matches!(
                var("PUBLICSERVE_REQUIRE_MFA_PLATFORM_ADMINS")?.as_deref(),
                Some("1" | "true" | "yes")
            ),
            oidc: crate::oidc::providers_from_env(dev)?,
            source_endpoints: match var("PUBLICSERVE_SOURCE_ENDPOINTS")? {
                Some(v) => v
                    .split([',', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let u: Url =
                            s.parse().with_context(|| format!("bad URL in PUBLICSERVE_SOURCE_ENDPOINTS: {s}"))?;
                        if !matches!(u.scheme(), "https" | "http") {
                            bail!("PUBLICSERVE_SOURCE_ENDPOINTS entries must be http(s): {s}");
                        }
                        Ok(s.trim_end_matches('/').to_string())
                    })
                    .collect::<anyhow::Result<_>>()?,
                None => Vec::new(),
            },
            base_origin: origin_of(&base_url),
            base_url,
            master_key,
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
            platform_audit_retention_days,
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

    /// Origin report content is served from: the content origin if set, else the app.
    pub fn content_base(&self) -> &str {
        self.content_origin.as_deref().unwrap_or(&self.base_origin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites() {
        let s = |u: &str| site_of(&u.parse().unwrap());
        assert_eq!(s("https://reports.example.com"), "example.com");
        assert_eq!(s("https://a.b.example.co.uk"), "example.co.uk");
        assert_eq!(s("https://user.github.io"), "user.github.io");
        assert_ne!(s("https://reports.example.com"), s("https://example-content.net"));
        assert_eq!(s("http://localhost:8080"), s("http://localhost:9090"));
        assert_ne!(s("http://localhost:8080"), s("http://127.0.0.1:9090"));
    }
}
