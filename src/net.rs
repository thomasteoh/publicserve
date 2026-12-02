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
    /// The key rate limits count against: the IPv4 address, or the IPv6 /64
    /// (one subscriber's allocation), or "unknown".
    pub rate_key: String,
    /// Real client address, used for rate limiting.
    pub ip: Option<IpAddr>,
    /// Address as the audit log should record it, per PUBLICSERVE_AUDIT_IP.
    pub audit_ip: Option<String>,
    pub user_agent: Option<String>,
}

/// One X-Forwarded-For hop as an address. Accepts `1.2.3.4:5678` and
/// `[2001:db8::1]:443` forms; anything else (such as `unknown`) is None.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    if let Ok(ip) = hop.parse() {
        return Some(ip);
    }
    if let Ok(sa) = hop.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    hop.rsplit_once(':').and_then(|(h, port)| port.parse::<u16>().ok().and(h.parse().ok()))
}

/// Walks X-Forwarded-For from the right, skipping trusted proxies.
pub fn client_ip(peer: Option<IpAddr>, xff: Option<&str>, trusted: &[IpNet]) -> Option<IpAddr> {
    let peer = peer?;
    if !trusted.iter().any(|n| n.contains(&peer)) {
        return Some(peer);
    }
    let mut ip = peer;
    if let Some(xff) = xff {
        for hop in xff.rsplit(',') {
            let Some(hop_ip) = parse_hop(hop) else { break };
            ip = hop_ip;
            if !trusted.iter().any(|n| n.contains(&hop_ip)) {
                break;
            }
        }
    }
    Some(ip)
}

/// The rate-limit key for an address. IPv6 is grouped by /64, since one
/// subscriber usually holds a whole /64 and could otherwise use a fresh
/// address for every request.
pub fn rate_key(ip: Option<IpAddr>) -> String {
    match ip {
        Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            IpNet::new(IpAddr::V6(v6), 64).map(|n| n.trunc().to_string()).unwrap_or_else(|_| v6.to_string())
        }
        Some(IpAddr::V6(v6)) => v6.to_ipv4_mapped().expect("checked").to_string(),
        Some(v4) => v4.to_string(),
        None => "unknown".into(),
    }
}

/// Warns once if requests arrive through what looks like a proxy that isn't
/// trusted: every client then shares the proxy's address, and its rate limits.
fn warn_if_untrusted_proxy(peer: Option<IpAddr>, has_xff: bool, trusted: &[IpNet]) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(peer) = peer else { return };
    let private = match peer {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    };
    if has_xff && private && trusted.is_empty() && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(
            %peer,
            "requests carry X-Forwarded-For from a private address, but PUBLICSERVE_TRUSTED_PROXIES is empty. \
             Every visitor shares the proxy's address and its rate limits, and the audit log records the proxy. \
             Set PUBLICSERVE_TRUSTED_PROXIES to the proxy's address range."
        );
    }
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
        // Every X-Forwarded-For header, in order: some proxies add a header of
        // their own rather than appending to the client's.
        let xff: Vec<&str> = parts.headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect();
        warn_if_untrusted_proxy(peer, !xff.is_empty(), &state.cfg.trusted_proxies);
        let xff = (!xff.is_empty()).then(|| xff.join(","));
        let ip = client_ip(peer, xff.as_deref(), &state.cfg.trusted_proxies);
        let user_agent =
            parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(300).collect());
        Ok(Client { rate_key: rate_key(ip), ip, audit_ip: audit_form(ip, state.cfg.audit_ip), user_agent })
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

    #[test]
    fn hops_with_ports_and_ipv6_prefixes() {
        let trusted = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let got = client_ip(Some(peer), Some("198.51.100.7:51234"), &trusted);
        assert_eq!(got, Some("198.51.100.7".parse().unwrap()));
        let got = client_ip(Some(peer), Some("[2001:db8::7]:443"), &trusted);
        assert_eq!(got, Some("2001:db8::7".parse().unwrap()));
        assert_eq!(client_ip(Some(peer), Some("unknown"), &trusted), Some(peer));
        let a = rate_key(Some("2001:db8:1:2::1".parse().unwrap()));
        let b = rate_key(Some("2001:db8:1:2:ffff::9".parse().unwrap()));
        assert_eq!(a, b, "one /64, one key");
        assert_eq!(rate_key(Some("::ffff:192.0.2.1".parse().unwrap())), "192.0.2.1");
        assert_eq!(rate_key(None), "unknown");
    }
}
