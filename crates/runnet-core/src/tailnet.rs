//! Hook for the built-in Tailscale node (implemented in `runnet-tailscale`).

use std::io;
use std::net::IpAddr;

use async_trait::async_trait;

use crate::address::Address;

/// Tailscale's CGNAT range and ULA prefix: always tailnet addresses.
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

#[async_trait]
pub trait Tailnet: Send + Sync {
    /// Whether `target` lives in the tailnet (tailnet IPs, MagicDNS names,
    /// accepted subnet routes). Such traffic goes to `TAILSCALE` in every mode.
    fn owns(&self, target: &Address) -> bool;

    /// Status for the control API (`GET /tailscale`).
    async fn status(&self) -> serde_json::Value;

    /// Start browser sign-in; the status then has `auth_url`.
    async fn login(&self) -> io::Result<()>;

    /// Sign out and forget the saved login.
    async fn logout(&self) -> io::Result<()>;

    /// Ping a tailnet IP once: `{"latency_ms", "direct", "relay"}`.
    async fn ping(&self, ip: IpAddr) -> io::Result<serde_json::Value>;
}

/// Stand-in for `TAILSCALE` in builds without Tailscale support.
pub struct Unavailable;

#[async_trait]
impl crate::outbound::Outbound for Unavailable {
    fn name(&self) -> &str {
        runnet_config::TAILSCALE
    }

    fn kind(&self) -> &'static str {
        "Tailscale"
    }

    async fn connect_tcp(&self, _: &Address) -> io::Result<crate::outbound::BoxStream> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "this build has no Tailscale support"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailnet_ranges() {
        assert!(is_tailnet_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_tailnet_ip("100.128.0.1".parse().unwrap()));
        assert!(!is_tailnet_ip("100.63.0.1".parse().unwrap()));
        assert!(is_tailnet_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!is_tailnet_ip("fd7a:115c:a1e1::1".parse().unwrap()));
    }
}
