//! Compiled rule sets: fast membership tests for large lists (tens of
//! thousands of domains / CIDRs), loaded from Surge / Clash style files or
//! sing-box binary `.srs` files (see [`crate::srs`]).

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;
use runnet_config::{Behavior, Rule, RuleKind};

#[derive(Debug, Default)]
pub struct RuleSetData {
    exact: HashSet<String>,
    /// Matches the domain itself and every subdomain.
    suffix: HashSet<String>,
    /// Matches subdomains only (sing-box `.example.com`).
    subdomains: HashSet<String>,
    keywords: Vec<String>,
    /// PROCESS-NAME entries, lowercased.
    process_names: HashSet<String>,
    process_paths: HashSet<String>,
    /// Sorted, merged, inclusive ranges.
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    /// Lines skipped because their rule type is not supported in sets.
    pub skipped: usize,
}

impl RuleSetData {
    /// Parses a rule set. A Clash YAML file (`payload:` list) is detected
    /// automatically; otherwise one entry per line.
    /// A rule set file: sing-box binary (detected by its magic), else text.
    pub fn load(bytes: &[u8], behavior: Behavior) -> Result<RuleSetData, String> {
        if crate::srs::is_srs(bytes) {
            return crate::srs::decode(bytes);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "rule set is neither text nor a .srs file".to_string())?;
        RuleSetData::parse(text, behavior)
    }

    pub fn parse(text: &str, behavior: Behavior) -> Result<RuleSetData, String> {
        let lines = yaml_payload(text).unwrap_or_else(|| text.lines().map(str::to_string).collect());
        let mut set = RuleSetData::default();
        let mut nets = Vec::new();
        for (i, raw) in lines.iter().enumerate() {
            let line = raw.trim().trim_matches(|c| c == '\'' || c == '"');
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let err = |e: String| format!("line {}: {e}", i + 1);
            match behavior {
                Behavior::Classical => match Rule::parse_payload(line).map_err(err)? {
                    Some(RuleKind::Domain(d)) => {
                        set.exact.insert(d);
                    }
                    Some(RuleKind::DomainSuffix(d)) => {
                        set.suffix.insert(d);
                    }
                    Some(RuleKind::DomainKeyword(k)) => set.keywords.push(k),
                    Some(RuleKind::IpCidr { net, .. }) => nets.push(net),
                    Some(RuleKind::ProcessName(n)) => set.add_process_name(&n),
                    Some(RuleKind::ProcessPath(p)) => set.add_process_path(&p),
                    _ => set.skipped += 1,
                },
                Behavior::Domain => {
                    let d = runnet_config::rule::normalize_host(line);
                    if let Some(s) = d.strip_prefix("+.").or_else(|| d.strip_prefix('.')) {
                        set.suffix.insert(s.to_string());
                    } else if let Some(s) = d.strip_prefix("*.") {
                        // Clash: one level of subdomain. Approximated as suffix.
                        set.suffix.insert(s.to_string());
                    } else {
                        set.exact.insert(d);
                    }
                }
                Behavior::Ipcidr => {
                    let net: IpNet = line.parse().map_err(|e| err(format!("bad CIDR `{line}`: {e}")))?;
                    nets.push(net);
                }
            }
        }
        set.set_nets(nets);
        Ok(set)
    }

    pub(crate) fn add_exact(&mut self, d: String) {
        self.exact.insert(d);
    }

    pub(crate) fn add_suffix(&mut self, d: String) {
        self.suffix.insert(d);
    }

    pub(crate) fn add_subdomains(&mut self, d: String) {
        self.subdomains.insert(d);
    }

    /// Fold "exact + subdomains" of one name into a suffix (sing-box v1
    /// stores plain suffixes that way) and drop entries a suffix covers.
    pub(crate) fn normalize_domains(&mut self) {
        let both: Vec<String> = self.exact.intersection(&self.subdomains).cloned().collect();
        for d in both {
            self.exact.remove(&d);
            self.subdomains.remove(&d);
            self.suffix.insert(d);
        }
        let suffix = &self.suffix;
        self.exact.retain(|d| !suffix.contains(d));
        self.subdomains.retain(|d| !suffix.contains(d));
    }

    pub(crate) fn add_keyword(&mut self, k: String) {
        self.keywords.push(k);
    }

    pub(crate) fn add_process_name(&mut self, n: &str) {
        let n = n.to_ascii_lowercase();
        self.process_names.insert(n.strip_suffix(".exe").map(str::to_string).unwrap_or(n));
    }

    pub(crate) fn add_process_path(&mut self, p: &str) {
        self.process_paths.insert(p.to_string());
    }

    /// Adds inclusive address ranges (v4 and v6 mixed) to the CIDR list.
    pub(crate) fn add_ranges(&mut self, v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) {
        self.v4.extend(v4);
        self.v6.extend(v6);
        self.v4 = merge(std::mem::take(&mut self.v4));
        self.v6 = merge(std::mem::take(&mut self.v6));
    }

    pub fn has_process_rules(&self) -> bool {
        !self.process_names.is_empty() || !self.process_paths.is_empty()
    }

    pub fn matches_process(&self, p: &crate::process::ProcessInfo) -> bool {
        let name = p.name().to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        self.process_names.contains(name) || self.process_paths.contains(&p.path)
    }

    /// Classical text lines for the contents (`runnet rule-set dump`).
    pub fn to_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let sorted = |s: &HashSet<String>| {
            let mut v: Vec<&String> = s.iter().collect();
            v.sort();
            v.into_iter().cloned().collect::<Vec<_>>()
        };
        out.extend(sorted(&self.exact).into_iter().map(|d| format!("DOMAIN,{d}")));
        out.extend(sorted(&self.suffix).into_iter().map(|d| format!("DOMAIN-SUFFIX,{d}")));
        // Clash `+.` / Surge have no "subdomains only"; DOMAIN-WILDCARD is closest.
        out.extend(sorted(&self.subdomains).into_iter().map(|d| format!("DOMAIN-WILDCARD,*.{d}")));
        out.extend(self.keywords.iter().map(|k| format!("DOMAIN-KEYWORD,{k}")));
        for &(a, b) in &self.v4 {
            for net in ipnet::Ipv4Subnets::new(a.into(), b.into(), 0) {
                out.push(format!("IP-CIDR,{net}"));
            }
        }
        for &(a, b) in &self.v6 {
            for net in ipnet::Ipv6Subnets::new(a.into(), b.into(), 0) {
                out.push(format!("IP-CIDR6,{net}"));
            }
        }
        out.extend(sorted(&self.process_names).into_iter().map(|n| format!("PROCESS-NAME,{n}")));
        out.extend(sorted(&self.process_paths).into_iter().map(|p| format!("PROCESS-PATH,{p}")));
        out
    }

    fn set_nets(&mut self, nets: Vec<IpNet>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for n in nets {
            match n.trunc() {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        self.v4 = merge(v4);
        self.v6 = merge(v6);
    }

    pub fn has_ip_rules(&self) -> bool {
        !self.v4.is_empty() || !self.v6.is_empty()
    }

    pub fn len(&self) -> usize {
        self.exact.len()
            + self.suffix.len()
            + self.subdomains.len()
            + self.keywords.len()
            + self.v4.len()
            + self.v6.len()
            + self.process_names.len()
            + self.process_paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn matches_domain(&self, host: &str) -> bool {
        if self.exact.contains(host) {
            return true;
        }
        // Check `host` and each parent: a.b.example.com, b.example.com, example.com, com.
        let mut h = host;
        let mut is_parent = false;
        loop {
            if self.suffix.contains(h) || (is_parent && self.subdomains.contains(h)) {
                return true;
            }
            match h.find('.') {
                Some(i) => h = &h[i + 1..],
                None => break,
            }
            is_parent = true;
        }
        self.keywords.iter().any(|k| host.contains(k.as_str()))
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => contains(&self.v4, u32::from(v4)),
                None => contains(&self.v6, u128::from(v6)),
            },
        }
    }
}

fn merge<T: Ord + Copy + num_like::Succ>(mut r: Vec<(T, T)>) -> Vec<(T, T)> {
    r.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(r.len());
    for (a, b) in r {
        match out.last_mut() {
            Some(last) if a <= last.1.succ_saturating() => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn contains<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> bool {
    // Last range starting at or before x.
    let i = ranges.partition_point(|&(a, _)| a <= x);
    i > 0 && x <= ranges[i - 1].1
}

mod num_like {
    pub trait Succ {
        fn succ_saturating(self) -> Self;
    }
    impl Succ for u32 {
        fn succ_saturating(self) -> Self {
            self.saturating_add(1)
        }
    }
    impl Succ for u128 {
        fn succ_saturating(self) -> Self {
            self.saturating_add(1)
        }
    }
}

/// Entries of a Clash YAML rule provider (`payload:` list), if `text` is one.
fn yaml_payload(text: &str) -> Option<Vec<String>> {
    if !text.lines().any(|l| l.trim_start().starts_with("payload:")) {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct P {
        payload: Vec<String>,
    }
    serde_yaml_ng::from_str::<P>(text).ok().map(|p| p.payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical() {
        let s = RuleSetData::parse(
            "# Surge list\nDOMAIN,exact.com\nDOMAIN-SUFFIX,google.com\nDOMAIN-KEYWORD,ads\nIP-CIDR,10.0.0.0/8,no-resolve\nIP-CIDR6,2001:db8::/32\nUSER-AGENT,x*\n",
            Behavior::Classical,
        )
        .unwrap();
        assert!(s.matches_domain("exact.com") && !s.matches_domain("a.exact.com"));
        assert!(s.matches_domain("google.com") && s.matches_domain("www.google.com"));
        assert!(!s.matches_domain("notgoogle.com"));
        assert!(s.matches_domain("myads.net"));
        assert!(s.matches_ip("10.1.2.3".parse().unwrap()) && !s.matches_ip("11.0.0.1".parse().unwrap()));
        assert!(s.matches_ip("2001:db8::5".parse().unwrap()));
        assert!(s.matches_ip("::ffff:10.0.0.1".parse().unwrap()), "v4-mapped v6");
        assert_eq!(s.skipped, 1);
        assert!(s.has_ip_rules());
    }

    #[test]
    fn domain_behavior_and_yaml() {
        let s =
            RuleSetData::parse("payload:\n  - '+.apple.com'\n  - '.icloud.com'\n  - 'exact.org'\n", Behavior::Domain)
                .unwrap();
        assert!(s.matches_domain("apple.com") && s.matches_domain("a.b.apple.com"));
        assert!(s.matches_domain("www.icloud.com"));
        assert!(s.matches_domain("exact.org") && !s.matches_domain("x.exact.org"));
        assert!(!s.has_ip_rules());
    }

    #[test]
    fn cidr_merging() {
        let s = RuleSetData::parse("1.0.0.0/24\n1.0.1.0/24\n1.0.0.128/25\n8.8.8.8/32\n", Behavior::Ipcidr).unwrap();
        assert_eq!(s.v4.len(), 2, "adjacent and nested ranges merge: {:?}", s.v4);
        for ip in ["1.0.0.0", "1.0.1.255", "8.8.8.8"] {
            assert!(s.matches_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["0.255.255.255", "1.0.2.0", "8.8.8.9"] {
            assert!(!s.matches_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(RuleSetData::parse("nope\n", Behavior::Ipcidr).is_err());
    }

    #[test]
    fn large_set_is_fast() {
        let text: String =
            (0..50_000u32).map(|i| format!("{}.{}.{}.0/24\n", i >> 16 & 255, i >> 8 & 255, i & 255)).collect();
        let s = RuleSetData::parse(&text, Behavior::Ipcidr).unwrap();
        let t = std::time::Instant::now();
        for i in 0..100_000u32 {
            s.matches_ip(std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761)).into());
        }
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
    }
}
