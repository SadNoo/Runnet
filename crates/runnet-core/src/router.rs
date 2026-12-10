//! Ordered, first-match-wins rule evaluation.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use runnet_config::{Rule, RuleKind};

use crate::address::Address;
use crate::process::{Network, ProcessInfo};
use crate::providers::Providers;

/// Result of matching: which rule fired and where the traffic goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision<'a> {
    pub target: &'a str,
    /// Human readable rule, for logs.
    pub rule: String,
    /// Executable path of the owning process, if a process rule looked it up.
    pub process: Option<String>,
}

/// Where a connection comes from: the app socket's local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub addr: SocketAddr,
    pub network: Network,
}

/// Finds the process owning a local socket (blocking).
pub type ProcessLookup = fn(Network, SocketAddr) -> Option<ProcessInfo>;

pub struct Router {
    rules: Vec<Rule>,
    providers: Option<Arc<Providers>>,
    lookup: ProcessLookup,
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

impl Router {
    /// `rules` must come from a validated config, so the last one is FINAL.
    pub fn new(rules: Vec<Rule>) -> Self {
        Self::with_providers(rules, None)
    }

    /// Router whose RULE-SET / GEOIP rules read from `providers`.
    pub fn with_providers(rules: Vec<Rule>, providers: Option<Arc<Providers>>) -> Self {
        debug_assert!(matches!(rules.last(), Some(Rule { kind: RuleKind::Final, .. })));
        Self { rules, providers, lookup: crate::process::find }
    }

    /// Replaces the process lookup (tests).
    pub fn with_process_lookup(mut self, lookup: ProcessLookup) -> Self {
        self.lookup = lookup;
        self
    }

    /// Whether any rule (or rule set) may need the owning process.
    pub fn uses_process(&self) -> bool {
        self.rules.iter().any(|r| match &r.kind {
            RuleKind::ProcessName(_) | RuleKind::ProcessPath(_) => true,
            RuleKind::RuleSet { name, .. } => {
                self.providers.as_ref().and_then(|p| p.set(name)).is_some_and(|s| s.has_process_rules())
            }
            _ => false,
        })
    }

    pub async fn route<R: Resolve>(&self, target: &Address, resolver: &R) -> RouteDecision<'_> {
        self.route_from(target, None, resolver).await
    }

    /// Like [`Router::route`], with the connection's source for process rules.
    pub async fn route_from<R: Resolve>(
        &self,
        target: &Address,
        source: Option<Source>,
        resolver: &R,
    ) -> RouteDecision<'_> {
        // Looked up lazily, at most once, and only if a process rule is reached.
        let lookup = self.lookup;
        let mut owner: Option<Option<ProcessInfo>> = None;
        let mut process = async || -> Option<ProcessInfo> {
            if owner.is_none() {
                owner = Some(match source {
                    Some(s) => tokio::task::spawn_blocking(move || lookup(s.network, s.addr)).await.ok().flatten(),
                    None => None,
                });
            }
            owner.clone().flatten()
        };

        // Resolved lazily, at most once, and only if an IP rule is reached.
        let mut resolved: Option<Vec<IpAddr>> = None;
        let mut ips = async |no_resolve: bool| -> Vec<IpAddr> {
            match target {
                Address::Ip(a) => vec![a.ip()],
                Address::Domain(_, _) if no_resolve => Vec::new(),
                Address::Domain(h, p) => {
                    if resolved.is_none() {
                        resolved = Some(resolver.resolve(h, *p).await);
                    }
                    resolved.clone().unwrap_or_default()
                }
            }
        };

        for rule in &self.rules {
            let hit = match (&rule.kind, target) {
                (RuleKind::Final, _) => true,
                (RuleKind::Domain(d), Address::Domain(h, _)) => h == d,
                (RuleKind::DomainSuffix(s), Address::Domain(h, _)) => suffix_match(h, s),
                (RuleKind::DomainKeyword(k), Address::Domain(h, _)) => h.contains(k.as_str()),
                (RuleKind::IpCidr { net, no_resolve }, _) => ips(*no_resolve).await.iter().any(|ip| net.contains(ip)),
                (RuleKind::GeoIp { country, no_resolve }, _) => {
                    let candidates = ips(*no_resolve).await;
                    if country == "LAN" {
                        candidates.iter().any(|ip| crate::geoip::is_lan(*ip))
                    } else {
                        match self.providers.as_ref().and_then(|p| p.geoip()) {
                            Some(db) => candidates.iter().any(|ip| db.country(*ip).as_deref() == Some(country)),
                            None => false,
                        }
                    }
                }
                (RuleKind::ProcessName(n), _) => process().await.is_some_and(|p| p.name_matches(n)),
                (RuleKind::ProcessPath(path), _) => process().await.is_some_and(|p| p.path_matches(path)),
                (RuleKind::RuleSet { name, no_resolve }, _) => {
                    match self.providers.as_ref().and_then(|p| p.set(name)) {
                        Some(set) => {
                            let by_domain = target.host().is_some_and(|h| set.matches_domain(h));
                            by_domain
                                || (set.has_ip_rules() && ips(*no_resolve).await.iter().any(|ip| set.matches_ip(*ip)))
                                || (set.has_process_rules() && process().await.is_some_and(|p| set.matches_process(&p)))
                        }
                        None => false,
                    }
                }
                _ => false,
            };
            if hit {
                let process = process_path(&owner);
                return RouteDecision { target: &rule.target, rule: describe(&rule.kind), process };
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

fn process_path(owner: &Option<Option<ProcessInfo>>) -> Option<String> {
    owner.as_ref().and_then(|o| o.as_ref()).map(|p| p.path.clone())
}

fn describe(kind: &RuleKind) -> String {
    match kind {
        RuleKind::Domain(d) => format!("DOMAIN,{d}"),
        RuleKind::DomainSuffix(s) => format!("DOMAIN-SUFFIX,{s}"),
        RuleKind::DomainKeyword(k) => format!("DOMAIN-KEYWORD,{k}"),
        RuleKind::IpCidr { net, .. } => format!("IP-CIDR,{net}"),
        RuleKind::GeoIp { country, .. } => format!("GEOIP,{country}"),
        RuleKind::RuleSet { name, .. } => format!("RULE-SET,{name}"),
        RuleKind::ProcessName(n) => format!("PROCESS-NAME,{n}"),
        RuleKind::ProcessPath(p) => format!("PROCESS-PATH,{p}"),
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

    #[tokio::test]
    async fn process_rules_look_up_once_and_lazily() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn fake(network: Network, addr: SocketAddr) -> Option<ProcessInfo> {
            CALLS.fetch_add(1, Ordering::SeqCst);
            (network == Network::Tcp && addr.port() == 1111)
                .then(|| ProcessInfo { pid: 7, path: "/usr/local/bin/Curl".into() })
        }
        let r = router(&[
            "DOMAIN,direct.com,A",
            "PROCESS-NAME,wget,W",
            "PROCESS-NAME,curl,C",
            "PROCESS-PATH,/usr/bin/x,X",
            "FINAL,E",
        ])
        .with_process_lookup(fake);
        assert!(r.uses_process());
        let none = FakeResolver(vec![]);
        let t = Address::parse_authority("x.com:443").unwrap();
        let src = |port, network| Some(Source { addr: SocketAddr::from(([127, 0, 0, 1], port)), network });

        let d = r.route_from(&t, src(1111, Network::Tcp), &none).await;
        assert_eq!((d.target, d.process.as_deref()), ("C", Some("/usr/local/bin/Curl")));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1, "one lookup for several process rules");

        assert_eq!(r.route_from(&t, src(1111, Network::Udp), &none).await.target, "E");
        assert_eq!(r.route_from(&t, None, &none).await.target, "E");
        let before = CALLS.load(Ordering::SeqCst);
        let d = r.route_from(&Address::parse_authority("direct.com:1").unwrap(), src(1111, Network::Tcp), &none).await;
        assert_eq!((d.target, d.process), ("A", None));
        assert_eq!(CALLS.load(Ordering::SeqCst), before, "no lookup before a process rule is reached");
    }
}
