//! `dns`, `tun` and `api` sections.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Dns {
    /// Upstream servers. Empty means: use the operating system resolver.
    #[serde(default)]
    pub servers: Vec<DnsServer>,
    /// Which server answers which domain, e.g. `"DOMAIN-SUFFIX,cn,ali"`.
    /// Targets are server names. Without FINAL the first server is the default.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Static records, e.g. `router.lan: 192.168.1.1`.
    #[serde(default)]
    pub hosts: BTreeMap<String, IpAddr>,
    #[serde(default)]
    pub strategy: Strategy,
    /// Answer A queries from the TUN DNS with fake IPs (needed for domain rules in TUN mode).
    #[serde(default)]
    pub fake_ip: Option<FakeIp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnsServer {
    pub name: String,
    /// `system`, `1.1.1.1`, `udp://1.1.1.1:53`, `tcp://1.1.1.1`,
    /// `tls://1.1.1.1` (DoT), `https://1.1.1.1/dns-query` (DoH).
    pub address: String,
    /// TLS server name for `tls://` / `https://` when the address is an IP.
    #[serde(default)]
    pub sni: Option<String>,
    /// Server used to resolve this server's own hostname (must have an IP address).
    #[serde(default)]
    pub bootstrap: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    #[default]
    Ipv4First,
    Ipv6First,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct FakeIp {
    #[serde(default = "default_fake_range")]
    #[schemars(with = "String")]
    pub range: Ipv4Net,
    /// Domains that always get real answers: `exact.com` or `+.suffix.com`.
    #[serde(default = "default_fake_exclude")]
    pub exclude: Vec<String>,
}

fn default_fake_range() -> Ipv4Net {
    "198.18.0.0/15".parse().unwrap()
}

fn default_fake_exclude() -> Vec<String> {
    ["+.lan", "+.local", "+.localdomain", "+.home.arpa", "+.msftconnecttest.com", "+.msftncsi.com", "time.apple.com"]
        .map(String::from)
        .to_vec()
}

/// Parsed form of [`DnsServer::address`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    System,
    Udp(Endpoint),
    Tcp(Endpoint),
    Tls(Endpoint),
    Https { endpoint: Endpoint, path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// IP literal or hostname (hostnames need a bootstrap server).
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.ip().map(|ip| SocketAddr::new(ip, self.port))
    }
}

impl Upstream {
    pub fn parse(s: &str) -> Result<Upstream, String> {
        if s.eq_ignore_ascii_case("system") {
            return Ok(Upstream::System);
        }
        let (scheme, rest) = s.split_once("://").unwrap_or(("udp", s));
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let default_port = match scheme {
            "udp" | "tcp" => 53,
            "tls" => 853,
            "https" => 443,
            other => return Err(format!("unsupported DNS scheme `{other}`")),
        };
        let endpoint = parse_endpoint(authority, default_port)?;
        if scheme != "https" && !path.is_empty() {
            return Err("only https:// DNS addresses take a path".into());
        }
        Ok(match scheme {
            "udp" => Upstream::Udp(endpoint),
            "tcp" => Upstream::Tcp(endpoint),
            "tls" => Upstream::Tls(endpoint),
            _ => Upstream::Https { endpoint, path: if path.is_empty() { "/dns-query".into() } else { path.into() } },
        })
    }

    pub fn endpoint(&self) -> Option<&Endpoint> {
        match self {
            Upstream::System => None,
            Upstream::Udp(e) | Upstream::Tcp(e) | Upstream::Tls(e) | Upstream::Https { endpoint: e, .. } => Some(e),
        }
    }
}

fn parse_endpoint(authority: &str, default_port: u16) -> Result<Endpoint, String> {
    if authority.is_empty() {
        return Err("missing host".into());
    }
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Ok(Endpoint { host: sa.ip().to_string(), port: sa.port() });
    }
    if let Ok(ip) = authority.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return Ok(Endpoint { host: ip.to_string(), port: default_port });
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port.parse().map_err(|_| format!("bad port in `{authority}`"))?;
            Ok(Endpoint { host: host.to_ascii_lowercase(), port })
        }
        _ => Ok(Endpoint { host: authority.to_ascii_lowercase(), port: default_port }),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Tun {
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Address of the TUN interface itself.
    #[serde(default = "default_tun_address")]
    #[schemars(with = "String")]
    pub address: Ipv4Net,
    /// DNS server address handed to the OS; queries to it are answered by the core.
    #[serde(default = "default_tun_dns")]
    pub dns: Ipv4Addr,
    /// Answer every UDP/53 query that enters the TUN, not only those sent to `dns`.
    #[serde(default = "yes")]
    pub hijack_dns: bool,
    /// Route all traffic into the TUN (the shell sets the routes).
    #[serde(default = "yes")]
    pub auto_route: bool,
    /// Networks that must not enter the TUN (LAN, your server's IP...).
    #[serde(default = "default_exclude_routes")]
    #[schemars(with = "Vec<String>")]
    pub exclude_routes: Vec<IpNet>,
}

fn default_mtu() -> u16 {
    1500
}
fn default_tun_address() -> Ipv4Net {
    "172.19.0.1/30".parse().unwrap()
}
fn default_tun_dns() -> Ipv4Addr {
    Ipv4Addr::new(172, 19, 0, 2)
}
fn yes() -> bool {
    true
}
fn default_exclude_routes() -> Vec<IpNet> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "fc00::/7", "fe80::/10"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Api {
    /// Clash-compatible control API.
    #[serde(default = "default_api_listen")]
    pub listen: SocketAddr,
    /// Bearer token; strongly recommended if `listen` is not loopback.
    #[serde(default)]
    pub secret: Option<String>,
}

fn default_api_listen() -> SocketAddr {
    "127.0.0.1:9090".parse().unwrap()
}

/// Fake-IP exclude pattern matcher: `exact.com` or `+.suffix.com`.
pub fn fake_ip_excluded(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|p| match p.strip_prefix("+.") {
        Some(suffix) => {
            host == suffix || (host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
        }
        None => host == p,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstreams() {
        let ep = |h: &str, p| Endpoint { host: h.into(), port: p };
        assert_eq!(Upstream::parse("1.1.1.1").unwrap(), Upstream::Udp(ep("1.1.1.1", 53)));
        assert_eq!(Upstream::parse("udp://8.8.8.8:5353").unwrap(), Upstream::Udp(ep("8.8.8.8", 5353)));
        assert_eq!(Upstream::parse("tls://1.1.1.1").unwrap(), Upstream::Tls(ep("1.1.1.1", 853)));
        assert_eq!(
            Upstream::parse("https://dns.Google/resolve").unwrap(),
            Upstream::Https { endpoint: ep("dns.google", 443), path: "/resolve".into() }
        );
        assert_eq!(
            Upstream::parse("https://[2606:4700::1111]").unwrap(),
            Upstream::Https { endpoint: ep("2606:4700::1111", 443), path: "/dns-query".into() }
        );
        assert_eq!(Upstream::parse("system").unwrap(), Upstream::System);
        assert!(Upstream::parse("quic://1.1.1.1").is_err());
        assert!(Upstream::parse("tcp://1.1.1.1/x").is_err());
    }

    #[test]
    fn exclude() {
        let p = vec!["+.lan".to_string(), "exact.com".to_string()];
        assert!(fake_ip_excluded(&p, "lan"));
        assert!(fake_ip_excluded(&p, "nas.lan"));
        assert!(!fake_ip_excluded(&p, "plan"));
        assert!(fake_ip_excluded(&p, "exact.com"));
        assert!(!fake_ip_excluded(&p, "a.exact.com"));
    }
}
