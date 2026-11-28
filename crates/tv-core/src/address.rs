use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Destination of a connection, as requested by the client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(SocketAddr),
    /// Host is stored lowercase without a trailing dot.
    Domain(String, u16),
}

impl Address {
    pub fn domain(host: &str, port: u16) -> Address {
        // A literal IP written as a "domain" (common in HTTP CONNECT) is an IP.
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        match trimmed.parse::<IpAddr>() {
            Ok(ip) => Address::Ip(SocketAddr::new(ip, port)),
            Err(_) => Address::Domain(tv_config::rule::normalize_host(host), port),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Ip(a) => a.port(),
            Address::Domain(_, p) => *p,
        }
    }

    pub fn host(&self) -> Option<&str> {
        match self {
            Address::Domain(h, _) => Some(h),
            Address::Ip(_) => None,
        }
    }

    /// Parse `host:port` / `[v6]:port`.
    pub fn parse_authority(s: &str) -> Option<Address> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Some(Address::Ip(sa));
        }
        let (host, port) = s.rsplit_once(':')?;
        let port = port.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        Some(Address::domain(host, port))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(a) => write!(f, "{a}"),
            Address::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority() {
        assert_eq!(Address::parse_authority("Example.com:443"), Some(Address::Domain("example.com".into(), 443)));
        assert_eq!(Address::parse_authority("[::1]:80"), Some(Address::Ip("[::1]:80".parse().unwrap())));
        assert_eq!(Address::parse_authority("1.2.3.4:80"), Some(Address::Ip("1.2.3.4:80".parse().unwrap())));
        assert_eq!(Address::parse_authority("nope"), None);
        assert_eq!(Address::parse_authority(":80"), None);
    }
}
