//! Ordered, first-match-wins rule evaluation.

use std::net::IpAddr;

use tv_config::{Rule, RuleKind};

use crate::address::Address;

/// Result of matching: which rule fired and where the traffic goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision<'a> {
    pub target: &'a str,
    /// Human readable rule, for logs.
    pub rule: String,
}

pub struct Router {
    rules: Vec<Rule>,
}

/// Resolves a domain to IPs when an IP rule needs it.
pub trait Resolve {
    fn resolve(&self, host: &str, port: u16) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// For rule sets without IP rules (DNS routing): never resolves.
pub struct NoResolve;

impl Resolve for NoResolve {
    async fn resolve(&self, _: &str, _: u16) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// System resolver (getaddrinfo via tokio).
pub struct SystemResolver;

impl Resolve for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr> {
        match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => addrs.map(|a| a.ip()).collect(),
            Err(e) => {
                tracing::debug!("resolve {host} for rule matching failed: {e}");
                Vec::new()
            }
        }
    }
}

impl Router {
    /// `rules` must come from a validated config, so the last one is FINAL.
    pub fn new(rules: Vec<Rule>) -> Self {
        debug_assert!(matches!(rules.last(), Some(Rule { kind: RuleKind::Final, .. })));
        Self { rules }
    }

    pub async fn route<R: Resolve>(&self, target: &Address, resolver: &R) -> RouteDecision<'_> {
        // Resolved lazily, at most once, and only if an IP rule is reached.
        let mut resolved: Option<Vec<IpAddr>> = None;

        for rule in &self.rules {
            let hit = match (&rule.kind, target) {
                (RuleKind::Final, _) => true,
                (RuleKind::Domain(d), Address::Domain(h, _)) => h == d,
                (RuleKind::DomainSuffix(s), Address::Domain(h, _)) => suffix_match(h, s),
                (RuleKind::DomainKeyword(k), Address::Domain(h, _)) => h.contains(k.as_str()),
                (RuleKind::IpCidr { net, .. }, Address::Ip(a)) => net.contains(&a.ip()),
                (RuleKind::IpCidr { net, no_resolve: false }, Address::Domain(h, p)) => {
                    if resolved.is_none() {
                        resolved = Some(resolver.resolve(h, *p).await);
                    }
                    resolved.as_ref().unwrap().iter().any(|ip| net.contains(ip))
                }
                _ => false,
            };
            if hit {
                return RouteDecision { target: &rule.target, rule: describe(&rule.kind) };
            }
        }
        unreachable!("validated rule list always ends with FINAL")
    }
}

fn suffix_match(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

fn describe(kind: &RuleKind) -> String {
    match kind {
        RuleKind::Domain(d) => format!("DOMAIN,{d}"),
        RuleKind::DomainSuffix(s) => format!("DOMAIN-SUFFIX,{s}"),
        RuleKind::DomainKeyword(k) => format!("DOMAIN-KEYWORD,{k}"),
        RuleKind::IpCidr { net, .. } => format!("IP-CIDR,{net}"),
        RuleKind::Final => "FINAL".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeResolver(Vec<IpAddr>);
    impl Resolve for FakeResolver {
        async fn resolve(&self, _: &str, _: u16) -> Vec<IpAddr> {
            self.0.clone()
        }
    }

    fn router(lines: &[&str]) -> Router {
        Router::new(lines.iter().map(|l| Rule::parse(l).unwrap()).collect())
    }

    #[tokio::test]
    async fn first_match_wins() {
        let r = router(&[
            "DOMAIN,exact.com,A",
            "DOMAIN-SUFFIX,google.com,B",
            "DOMAIN-KEYWORD,ads,REJECT",
            "IP-CIDR,10.0.0.0/8,C,no-resolve",
            "IP-CIDR,1.0.0.0/8,D",
            "FINAL,E",
        ]);
        let none = FakeResolver(vec![]);
        let t = |s: &str| Address::parse_authority(s).unwrap();

        assert_eq!(r.route(&t("exact.com:1"), &none).await.target, "A");
        assert_eq!(r.route(&t("sub.exact.com:1"), &none).await.target, "E");
        assert_eq!(r.route(&t("google.com:1"), &none).await.target, "B");
        assert_eq!(r.route(&t("www.google.com:1"), &none).await.target, "B");
        assert_eq!(r.route(&t("notgoogle.com:1"), &none).await.target, "E");
        assert_eq!(r.route(&t("myads.net:1"), &none).await.target, "REJECT");
        assert_eq!(r.route(&t("10.1.2.3:1"), &none).await.target, "C");
        assert_eq!(r.route(&t("1.1.1.1:1"), &none).await.target, "D");
    }

    #[tokio::test]
    async fn ip_rule_resolves_domains_unless_no_resolve() {
        let r = router(&["IP-CIDR,10.0.0.0/8,LAN,no-resolve", "IP-CIDR,1.0.0.0/8,D", "FINAL,E"]);
        let res = FakeResolver(vec!["1.2.3.4".parse().unwrap()]);
        let t = Address::parse_authority("x.com:443").unwrap();
        assert_eq!(r.route(&t, &res).await.target, "D");

        let r = router(&["IP-CIDR,1.0.0.0/8,D,no-resolve", "FINAL,E"]);
        assert_eq!(r.route(&t, &res).await.target, "E");
    }
}
