//! Who is calling: client IP (honouring trusted proxies) and user agent.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::USER_AGENT;
use axum::http::request::Parts;
use ipnet::IpNet;

use crate::config::AuditIp;
use crate::state::AppState;

#[derive(Clone, Debug, Default)]
pub struct Client {
    /// Real client address, used for rate limiting.
    pub ip: Option<IpAddr>,
    /// Address as the audit log should record it, per PUBLICSERVE_AUDIT_IP.
    pub audit_ip: Option<String>,
    pub user_agent: Option<String>,
}

/// Walks X-Forwarded-For from the right, skipping trusted proxies.
pub fn client_ip(peer: Option<IpAddr>, xff: Option<&str>, trusted: &[IpNet]) -> Option<IpAddr> {
    let peer = peer?;
    if !trusted.iter().any(|n| n.contains(&peer)) {
        return Some(peer);
    }
    let mut ip = peer;
    if let Some(xff) = xff {
        for hop in xff.rsplit(',').map(str::trim) {
            let Ok(hop_ip) = hop.parse::<IpAddr>() else { break };
            ip = hop_ip;
            if !trusted.iter().any(|n| n.contains(&hop_ip)) {
                break;
            }
        }
    }
    Some(ip)
}

pub fn audit_form(ip: Option<IpAddr>, mode: AuditIp) -> Option<String> {
    let ip = ip?;
    match mode {
        AuditIp::Full => Some(ip.to_string()),
        AuditIp::None => None,
        AuditIp::Truncated => Some(match ip {
            IpAddr::V4(v4) => IpNet::new(IpAddr::V4(v4), 24).ok()?.trunc().to_string(),
            IpAddr::V6(v6) => IpNet::new(IpAddr::V6(v6), 48).ok()?.trunc().to_string(),
        }),
    }
}

impl FromRequestParts<AppState> for Client {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        let xff = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
        let ip = client_ip(peer, xff, &state.cfg.trusted_proxies);
        let user_agent =
            parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(300).collect());
        Ok(Client { ip, audit_ip: audit_form(ip, state.cfg.audit_ip), user_agent })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_ignores_forwarded_header() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(client_ip(Some(peer), Some("1.2.3.4"), &[]), Some(peer));
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_hop() {
        let trusted = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let got = client_ip(Some(peer), Some("6.6.6.6, 198.51.100.7, 10.0.0.5"), &trusted);
        assert_eq!(got, Some("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn truncation() {
        assert_eq!(audit_form(Some("198.51.100.7".parse().unwrap()), AuditIp::Truncated).unwrap(), "198.51.100.0/24");
    }
}
