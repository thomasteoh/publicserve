//! Sign-in through OpenID Connect providers (Microsoft Entra ID, Google, or any
//! standard provider): authorisation code flow with PKCE, state and nonce, and
//! ID token validation against the provider's published keys.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;

use crate::config::var;

#[derive(Clone, Debug)]
pub struct Provider {
    pub id: String,
    pub label: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Accept the email claim without `email_verified`. Only for providers whose
    /// directory the operator controls, such as a single Entra tenant.
    pub trust_email: bool,
    /// Treat a sign-in here as having passed a second factor, because the
    /// provider enforces one. Only for people with no authenticator of their own.
    pub satisfies_mfa: bool,
    /// Email domains this provider may vouch for. Required with `trust_email`.
    /// Empty means any domain, for providers that verify ownership themselves.
    pub allowed_domains: Vec<String>,
}

impl Provider {
    /// Whether this provider may vouch for `email` (already normalised).
    pub fn may_vouch_for(&self, email: &str) -> bool {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        self.allowed_domains.is_empty() || self.allowed_domains.iter().any(|d| d == domain)
    }
}

/// Reads `PUBLICSERVE_OIDC=entra,google` and `PUBLICSERVE_OIDC_<ID>_*` settings.
pub fn providers_from_env(dev: bool) -> anyhow::Result<Vec<Provider>> {
    let Some(list) = var("PUBLICSERVE_OIDC")? else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for id in list.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if !(1..=20).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
            bail!("PUBLICSERVE_OIDC ids are 1 to 20 lowercase letters or digits: {id}");
        }
        let key = |k: &str| format!("PUBLICSERVE_OIDC_{}_{k}", id.to_uppercase());
        let need = |k: &str| var(&key(k))?.with_context(|| format!("{} is required", key(k)));
        let flag =
            |k: &str| -> anyhow::Result<bool> { Ok(matches!(var(&key(k))?.as_deref(), Some("1" | "true" | "yes"))) };
        let issuer = need("ISSUER")?.trim_end_matches('/').to_string();
        let u: url::Url = issuer.parse().with_context(|| format!("{} isn't a URL", key("ISSUER")))?;
        if u.scheme() != "https" && !dev {
            bail!("{} must be https://", key("ISSUER"));
        }
        if issuer.contains("/common/") || issuer.ends_with("/common/v2.0") || issuer.contains("/organizations/") {
            bail!("{} must name one Entra tenant, not common or organizations", key("ISSUER"));
        }
        let allowed_domains: Vec<String> = var(&key("ALLOWED_DOMAINS"))?
            .unwrap_or_default()
            .split([',', ' '])
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let trust_email = flag("TRUST_EMAIL")?;
        if trust_email && allowed_domains.is_empty() {
            // Trusting a directory's email claims without a domain limit lets
            // whoever runs that directory claim any address, including yours.
            bail!("{} needs {} listing the domains that directory owns", key("TRUST_EMAIL"), key("ALLOWED_DOMAINS"));
        }
        out.push(Provider {
            id: id.to_string(),
            label: var(&key("LABEL"))?.unwrap_or_else(|| id.to_string()),
            issuer,
            client_id: need("CLIENT_ID")?,
            client_secret: need("CLIENT_SECRET")?,
            trust_email,
            satisfies_mfa: flag("SATISFIES_MFA")?,
            allowed_domains,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

struct Cached {
    at: Instant,
    discovery: Discovery,
    jwks: Option<JwkSet>,
}

static CACHE: LazyLock<Mutex<HashMap<String, Cached>>> = LazyLock::new(Default::default);
const CACHE_FOR: Duration = Duration::from_secs(3600);

/// One client for every provider call, so connections are reused.
pub fn http() -> reqwest::Client {
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("static client configuration")
    });
    CLIENT.clone()
}

pub async fn discover(p: &Provider) -> anyhow::Result<Discovery> {
    if let Some(c) = CACHE.lock().expect("cache").get(&p.id).filter(|c| c.at.elapsed() < CACHE_FOR) {
        return Ok(c.discovery.clone());
    }
    let url = format!("{}/.well-known/openid-configuration", p.issuer);
    let d: Discovery = http()
        .get(&url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("reading the provider's configuration")?;
    if d.issuer.trim_end_matches('/') != p.issuer {
        bail!("the provider says its issuer is {}, not the configured {}", d.issuer, p.issuer);
    }
    CACHE.lock().expect("cache").insert(p.id.clone(), Cached { at: Instant::now(), discovery: d.clone(), jwks: None });
    Ok(d)
}

async fn jwks(p: &Provider, d: &Discovery, refresh: bool) -> anyhow::Result<JwkSet> {
    if !refresh && let Some(set) = CACHE.lock().expect("cache").get(&p.id).and_then(|c| c.jwks.clone()) {
        return Ok(set);
    }
    let set: JwkSet = http()
        .get(&d.jwks_uri)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("reading the provider's keys")?;
    if let Some(c) = CACHE.lock().expect("cache").get_mut(&p.id) {
        c.jwks = Some(set.clone());
    }
    Ok(set)
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(crate::crypto::sha256(verifier.as_bytes()))
}

pub fn authorize_url(
    p: &Provider,
    d: &Discovery,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> String {
    let mut u: url::Url = d.authorization_endpoint.parse().expect("discovered endpoint is a URL");
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &p.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", &pkce_challenge(verifier))
        .append_pair("code_challenge_method", "S256");
    u.to_string()
}

#[derive(Debug)]
pub struct Claims {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
}

/// Exchanges the code and validates the ID token: signature against the
/// provider's keys, issuer, audience, expiry and nonce.
pub async fn complete(
    p: &Provider,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    nonce: &str,
) -> anyhow::Result<Claims> {
    let d = discover(p).await?;
    let resp: Value = http()
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", &p.client_id),
            ("client_secret", &p.client_secret),
            ("code_verifier", verifier),
        ])
        .send()
        .await?
        .error_for_status()
        .context("the provider refused the sign-in code")?
        .json()
        .await?;
    let id_token = resp.get("id_token").and_then(Value::as_str).context("the provider didn't return an ID token")?;
    validate(p, &d, id_token, nonce).await
}

pub async fn validate(p: &Provider, d: &Discovery, id_token: &str, nonce: &str) -> anyhow::Result<Claims> {
    let header = decode_header(id_token).context("malformed ID token")?;
    let allowed =
        [Algorithm::RS256, Algorithm::RS384, Algorithm::RS512, Algorithm::PS256, Algorithm::ES256, Algorithm::ES384];
    if !allowed.contains(&header.alg) {
        bail!("ID token uses an unsupported algorithm");
    }
    let kid = header.kid.clone().context("ID token has no key id")?;
    let mut set = jwks(p, d, false).await?;
    if set.find(&kid).is_none() {
        // Providers rotate keys; fetch again once before giving up.
        set = jwks(p, d, true).await?;
    }
    let jwk = set.find(&kid).context("ID token is signed with an unknown key")?;
    let key = DecodingKey::from_jwk(jwk)?;
    let mut v = Validation::new(header.alg);
    v.set_audience(&[&p.client_id]);
    v.set_issuer(&[&d.issuer]);
    v.leeway = 60;
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let data = decode::<Value>(id_token, &key, &v).context("ID token failed validation")?;
    let c = data.claims;
    if c.get("nonce").and_then(Value::as_str) != Some(nonce) {
        bail!("ID token nonce doesn't match");
    }
    let email_verified = match c.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    };
    Ok(Claims {
        issuer: d.issuer.clone(),
        subject: c.get("sub").and_then(Value::as_str).context("ID token has no subject")?.to_string(),
        email: c.get("email").and_then(Value::as_str).map(|e| e.trim().to_lowercase()),
        email_verified,
    })
}
