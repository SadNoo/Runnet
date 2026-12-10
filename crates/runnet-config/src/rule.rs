//! Rule line syntax: `TYPE,VALUE,TARGET[,OPTION...]`, Surge / Clash style.

use ipnet::IpNet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    /// Exact host match.
    Domain(String),
    /// Host equals the suffix or ends with `.suffix`.
    DomainSuffix(String),
    /// Host contains the keyword.
    DomainKeyword(String),
    /// Destination IP is inside the network. `no_resolve` skips DNS for domain targets.
    IpCidr { net: IpNet, no_resolve: bool },
    /// Destination IP's country (ISO code, uppercase) from the GeoIP
    /// database; `LAN` matches private / local addresses without a database.
    GeoIp { country: String, no_resolve: bool },
    /// Name of the process that owns the connection (case-insensitive;
    /// macOS / Linux / Windows-style `.exe` names alike).
    ProcessName(String),
    /// Full path of the process executable.
    ProcessPath(String),
    /// Any rule of the named rule set (`rule-sets:` section) matches.
    RuleSet { name: String, no_resolve: bool },
    /// Matches everything; must be last.
    Final,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: RuleKind,
    pub target: String,
}

impl Rule {
    pub fn parse(line: &str) -> Result<Rule, String> {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let ty = parts[0].to_ascii_uppercase();

        if ty == "FINAL" || ty == "MATCH" {
            return match parts.as_slice() {
                [_, target] if !target.is_empty() => Ok(Rule { kind: RuleKind::Final, target: target.to_string() }),
                _ => Err("expected `FINAL,<target>`".into()),
            };
        }

        let (value, target, options) = match parts.as_slice() {
            [_, value, target, options @ ..] if !value.is_empty() && !target.is_empty() => (*value, *target, options),
            _ => return Err("expected `TYPE,VALUE,TARGET`".into()),
        };

        let mut no_resolve = false;
        for opt in options {
            match opt.to_ascii_lowercase().as_str() {
                "no-resolve" => no_resolve = true,
                other => return Err(format!("unknown option `{other}`")),
            }
        }
        let is_ip_rule = matches!(ty.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "RULE-SET");
        if no_resolve && !is_ip_rule {
            return Err("`no-resolve` only applies to IP rules".into());
        }

        let kind = match ty.as_str() {
            "DOMAIN" => RuleKind::Domain(normalize_host(value)),
            "DOMAIN-SUFFIX" => RuleKind::DomainSuffix(normalize_host(value.trim_start_matches('.'))),
            "DOMAIN-KEYWORD" => RuleKind::DomainKeyword(value.to_ascii_lowercase()),
            "IP-CIDR" | "IP-CIDR6" => {
                let net: IpNet = value.parse().map_err(|e| format!("bad CIDR `{value}`: {e}"))?;
                RuleKind::IpCidr { net: net.trunc(), no_resolve }
            }
            "GEOIP" => RuleKind::GeoIp { country: value.to_ascii_uppercase(), no_resolve },
            "RULE-SET" => RuleKind::RuleSet { name: value.to_string(), no_resolve },
            // Surge accepts a full path in PROCESS-NAME too.
            "PROCESS-NAME" if value.contains('/') => RuleKind::ProcessPath(value.to_string()),
            "PROCESS-NAME" => RuleKind::ProcessName(value.to_string()),
            "PROCESS-PATH" => RuleKind::ProcessPath(value.to_string()),
            other => return Err(format!("unsupported rule type `{other}`")),
        };
        Ok(Rule { kind, target: target.to_string() })
    }

    /// One line of a `classical` rule set: `TYPE,VALUE[,no-resolve]` (no target).
    /// Returns `Ok(None)` for blank lines, comments, and rule types a rule set
    /// may contain but we do not support (callers count them).
    pub fn parse_payload(line: &str) -> Result<Option<RuleKind>, String> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            return Ok(None);
        }
        let mut parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let ty = parts[0].to_ascii_uppercase();
        if !matches!(
            ty.as_str(),
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "PROCESS-NAME" | "PROCESS-PATH"
        ) {
            return Ok(None);
        }
        // Insert a dummy target so the normal parser can be reused.
        if parts.len() < 2 {
            return Err(format!("expected `TYPE,VALUE` in `{line}`"));
        }
        parts.insert(2, "_");
        Rule::parse(&parts.join(",")).map(|r| Some(r.kind))
    }
}

/// Lowercase and drop a trailing dot so `Example.COM.` matches `example.com`.
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants() {
        assert_eq!(
            Rule::parse("domain-suffix,.Google.com,Proxy").unwrap().kind,
            RuleKind::DomainSuffix("google.com".into())
        );
        let r = Rule::parse("IP-CIDR,192.168.1.7/16,DIRECT,no-resolve").unwrap();
        assert_eq!(r.kind, RuleKind::IpCidr { net: "192.168.0.0/16".parse().unwrap(), no_resolve: true });
        assert_eq!(Rule::parse("MATCH,Proxy").unwrap().kind, RuleKind::Final);
    }

    #[test]
    fn geoip_ruleset() {
        let r = Rule::parse("GEOIP,cn,DIRECT,no-resolve").unwrap();
        assert_eq!(r.kind, RuleKind::GeoIp { country: "CN".into(), no_resolve: true });
        let r = Rule::parse("RULE-SET,ads,REJECT").unwrap();
        assert_eq!(r.kind, RuleKind::RuleSet { name: "ads".into(), no_resolve: false });
    }

    #[test]
    fn process_rules() {
        assert_eq!(Rule::parse("PROCESS-NAME,Telegram,Proxy").unwrap().kind, RuleKind::ProcessName("Telegram".into()));
        assert_eq!(
            Rule::parse("PROCESS-NAME,/usr/bin/curl,DIRECT").unwrap().kind,
            RuleKind::ProcessPath("/usr/bin/curl".into())
        );
        assert_eq!(
            Rule::parse("process-path,/usr/bin/curl,DIRECT").unwrap().kind,
            RuleKind::ProcessPath("/usr/bin/curl".into())
        );
        assert!(Rule::parse("PROCESS-NAME,curl,DIRECT,no-resolve").is_err());
    }

    #[test]
    fn payload_lines() {
        assert_eq!(
            Rule::parse_payload("DOMAIN-SUFFIX,Google.com").unwrap(),
            Some(RuleKind::DomainSuffix("google.com".into()))
        );
        assert_eq!(
            Rule::parse_payload(" IP-CIDR,1.2.3.0/24,no-resolve ").unwrap(),
            Some(RuleKind::IpCidr { net: "1.2.3.0/24".parse().unwrap(), no_resolve: true })
        );
        assert_eq!(Rule::parse_payload("# comment").unwrap(), None);
        assert_eq!(Rule::parse_payload("USER-AGENT,foo*").unwrap(), None, "unsupported types are skipped");
        assert!(Rule::parse_payload("IP-CIDR,nope").is_err());
        assert_eq!(Rule::parse_payload("PROCESS-NAME,curl").unwrap(), Some(RuleKind::ProcessName("curl".into())));
    }

    #[test]
    fn parse_errors() {
        assert!(Rule::parse("DOMAIN,,X").is_err());
        assert!(Rule::parse("DOMAIN,a.com,X,no-resolve").is_err());
        assert!(Rule::parse("IP-CIDR,1.2.3.4/99,X").is_err());
        assert!(Rule::parse("FINAL").is_err());
    }
}
