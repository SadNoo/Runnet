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
        let is_ip_rule = matches!(ty.as_str(), "IP-CIDR" | "IP-CIDR6");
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
            other => return Err(format!("unsupported rule type `{other}`")),
        };
        Ok(Rule { kind, target: target.to_string() })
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
    fn parse_errors() {
        assert!(Rule::parse("DOMAIN,,X").is_err());
        assert!(Rule::parse("GEOIP,CN,DIRECT").is_err());
        assert!(Rule::parse("DOMAIN,a.com,X,no-resolve").is_err());
        assert!(Rule::parse("IP-CIDR,1.2.3.4/99,X").is_err());
        assert!(Rule::parse("FINAL").is_err());
    }
}
