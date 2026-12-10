//! Surge profiles (`[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`, `[Host]`).

use std::collections::HashMap;

use runnet_config::{Behavior, Config, Group, Node, RuleKind, RuleSetConfig, SelectGroup, TestGroup, TlsConfig};

use crate::util::{self, first_port};
use crate::{Draft, Error, RuleLine, Warnings, defaults};

/// Splits on commas outside double quotes and trims; quotes are removed.
fn fields(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            c => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// `key=value` parameters of a line (the parts after the positional ones).
fn params(parts: &[String]) -> (Vec<String>, HashMap<String, String>) {
    let mut pos = vec![];
    let mut kv = HashMap::new();
    for p in parts {
        match p.split_once('=') {
            Some((k, v)) => {
                kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
            None => pos.push(p.clone()),
        }
    }
    (pos, kv)
}

fn truthy(kv: &HashMap<String, String>, k: &str) -> Option<bool> {
    kv.get(k).map(|v| v == "true" || v == "1")
}

fn sections(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = vec![];
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with("//") {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            out.push((l[1..l.len() - 1].trim().to_string(), vec![]));
        } else if let Some(last) = out.last_mut() {
            last.1.push(l.to_string());
        }
    }
    out
}

pub fn import(text: &str) -> Result<Draft, Error> {
    let mut d = Draft::new();
    for (name, lines) in sections(text) {
        match name.as_str() {
            "General" => general(&lines, &mut d),
            "Proxy" => {
                for l in &lines {
                    proxy(l, &mut d);
                }
            }
            "Proxy Group" => {
                for l in &lines {
                    group(l, &mut d);
                }
            }
            "Rule" => {
                for l in &lines {
                    rule(l, &mut d);
                }
            }
            "Host" => {
                for l in &lines {
                    let Some((k, v)) = l.split_once('=') else { continue };
                    match v.trim().parse() {
                        Ok(ip) if !k.contains('*') => {
                            d.cfg.dns.hosts.insert(k.trim().to_string(), ip);
                        }
                        _ => d.warn.add("skipped [Host] entries that are not exact domain → IP"),
                    }
                }
            }
            "Replica" | "MITM" | "Script" | "URL Rewrite" | "Header Rewrite" | "Map Local" | "Body Rewrite"
            | "WireGuard" | "Ponte" | "SSID Setting" | "Snell Server" | "Panel" => {
                d.warn.add(format!("[{name}] section is not supported; ignored"));
            }
            other => d.warn.add(format!("unknown section [{other}] ignored")),
        }
    }
    Ok(d)
}

fn general(lines: &[String], d: &mut Draft) {
    let mut n = 0;
    for l in lines {
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "dns-server" | "encrypted-dns-server" => {
                for a in fields(v) {
                    if a.is_empty() {
                        continue;
                    }
                    if a == "system" {
                        continue; // our default when no servers are given
                    }
                    let addr = if a.starts_with("quic://") || a.starts_with("h3://") {
                        d.warn.add(format!("DNS server `{a}`: DoQ / DoH3 are not supported"));
                        continue;
                    } else {
                        a.clone()
                    };
                    if d.cfg.dns.servers.iter().any(|s| s.address == addr) {
                        continue;
                    }
                    n += 1;
                    d.cfg.dns.servers.push(crate::server(&format!("dns{n}"), &addr, None));
                }
            }
            "loglevel" => {
                d.cfg.general.log_level = match v {
                    "verbose" => "debug",
                    "info" => "info",
                    "warning" => "warn",
                    _ => "info",
                }
                .into();
            }
            _ => {}
        }
    }
    // Hostname DoH servers need a plain one to bootstrap from.
    let servers = &mut d.cfg.dns.servers;
    let boot = servers.iter().find(|s| !needs_bootstrap(&s.address)).map(|s| s.name.clone());
    if servers.iter().any(|s| needs_bootstrap(&s.address)) {
        let boot = boot.unwrap_or_else(|| {
            servers.push(crate::server("bootstrap", "223.5.5.5", None));
            "bootstrap".into()
        });
        for s in servers.iter_mut().filter(|s| needs_bootstrap(&s.address)) {
            s.bootstrap = Some(boot.clone());
        }
    }
    // Surge prefers encrypted servers when both are given: put them first.
    servers.sort_by_key(|s| !(s.address.starts_with("https://") || s.address.starts_with("tls://")));
}

fn needs_bootstrap(addr: &str) -> bool {
    runnet_config::Upstream::parse(addr).ok().and_then(|u| u.endpoint().map(|e| e.ip().is_none())).unwrap_or(false)
}

fn proxy(line: &str, d: &mut Draft) {
    let Some((name, rest)) = line.split_once('=') else { return };
    let name = name.trim().to_string();
    let parts = fields(rest);
    let ty = parts[0].to_ascii_lowercase();
    let (pos, kv) = params(&parts[1..]);
    let builtin = |d: &mut Draft, target: &str| {
        d.aliases.insert(name.clone(), target.into());
    };
    match ty.as_str() {
        "direct" => return builtin(d, "DIRECT"),
        "reject" | "reject-drop" | "reject-tinygif" | "reject-no-drop" => return builtin(d, "REJECT"),
        _ => {}
    }
    let (Some(server), Some(port_s)) = (pos.first(), pos.get(1)) else {
        d.warn.add(format!("skipped node `{name}`: missing server / port"));
        return;
    };
    let mut hop = false;
    let Some(port) = first_port(port_s, &mut hop) else {
        d.warn.add(format!("skipped node `{name}`: bad port"));
        return;
    };
    let tls = || TlsConfig {
        sni: kv.get("sni").filter(|s| !s.is_empty() && *s != "off").cloned(),
        alpn: vec![],
        insecure: truthy(&kv, "skip-cert-verify").unwrap_or(false),
        ca: None,
    };
    let node = match ty.as_str() {
        "ss" => {
            let method = kv.get("encrypt-method").cloned().unwrap_or_default();
            if kv.contains_key("obfs") {
                d.warn.add(format!("skipped node `{name}`: ss obfs is not supported"));
                return;
            }
            if !util::SS_METHODS.contains(&method.to_ascii_lowercase().as_str()) {
                d.warn.add(format!("skipped node `{name}`: cipher `{method}` is not supported"));
                return;
            }
            let udp = truthy(&kv, "udp-relay").unwrap_or(false);
            Node::Ss(util::ss(&name, server, port, &method, kv.get("password").map_or("", |s| s), udp))
        }
        "hysteria2" => {
            let mut h = util::hysteria2(&name, server, port, kv.get("password").map_or("", |s| s));
            h.tls = tls();
            h.down = kv.get("download-bandwidth").and_then(|b| util::parse_mbps(b));
            let spec = kv.get("port-hopping").cloned().or_else(|| hop.then(|| port_s.clone()));
            if let Some(spec) = spec {
                match util::norm_ports(&spec) {
                    Some(p) => h.ports = Some(p),
                    None => d.warn.add(format!("node `{name}`: bad port-hopping `{spec}`; hopping off")),
                }
                h.hop_interval = kv.get("port-hopping-interval").and_then(|i| i.parse::<u64>().ok()).map(|i| i.max(5));
                hop = false;
            }
            Node::Hysteria2(h)
        }
        "anytls" => {
            let mut a = util::anytls(&name, server, port, kv.get("password").map_or("", |s| s));
            a.tls = tls();
            Node::Anytls(a)
        }
        other => {
            d.warn.add(format!("skipped node `{name}`: type `{other}` is not supported"));
            return;
        }
    };
    if hop {
        d.warn.add(format!("node `{name}`: port ranges only work for hysteria2; using port {port}"));
    }
    d.cfg.nodes.push(node);
}

fn group(line: &str, d: &mut Draft) {
    let Some((name, rest)) = line.split_once('=') else { return };
    let name = name.trim().to_string();
    let parts = fields(rest);
    let ty = parts[0].to_ascii_lowercase();
    let (members, kv) = params(&parts[1..]);
    if kv.contains_key("policy-path")
        || kv.contains_key("include-all-proxies")
        || kv.contains_key("include-other-group")
    {
        d.warn.add(format!("group `{name}`: policy-path / include-* members are not supported"));
    }
    if kv.contains_key("policy-regex-filter") {
        d.warn.add(format!("group `{name}`: policy-regex-filter is not supported"));
    }
    let num = |k: &str| kv.get(k).and_then(|v| v.parse::<u64>().ok());
    let test = |members: Vec<String>| TestGroup {
        name: name.clone(),
        members,
        url: kv.get("url").cloned().unwrap_or_else(|| runnet_config::DEFAULT_TEST_URL.into()),
        interval: num("interval").unwrap_or(300).max(10),
        // Surge's timeout is in seconds.
        timeout: num("timeout").map_or(5000, |s| s * 1000),
        tolerance: num("tolerance").unwrap_or(50),
    };
    let g = match ty.as_str() {
        "select" => Group::Select(SelectGroup { name: name.clone(), members }),
        "url-test" => Group::UrlTest(test(members)),
        "fallback" => Group::Fallback(test(members)),
        "load-balance" => {
            d.warn.add(format!("group `{name}`: load-balance imported as url-test"));
            Group::UrlTest(test(members))
        }
        other => {
            d.warn.add(format!("skipped group `{name}`: type `{other}` is not supported"));
            return;
        }
    };
    d.cfg.groups.push(g);
}

fn rule(line: &str, d: &mut Draft) {
    let parts = fields(line);
    let ty = parts[0].to_ascii_uppercase();
    if ty == "FINAL" {
        if let Some(t) = parts.get(1) {
            d.rules.push(RuleLine::final_(t));
        }
        return;
    }
    if parts.len() < 3 {
        d.warn.add(format!("skipped malformed rule `{line}`"));
        return;
    }
    let (value, target) = (parts[1].as_str(), parts[2].as_str());
    let no_resolve = parts[3..].iter().any(|o| o.eq_ignore_ascii_case("no-resolve"));
    match ty.as_str() {
        "RULE-SET" | "DOMAIN-SET" => {
            if value.eq_ignore_ascii_case("LAN") {
                d.rules.push(RuleLine::new("GEOIP", "LAN", target, no_resolve));
                return;
            }
            if value.eq_ignore_ascii_case("SYSTEM") {
                d.warn.add("skipped RULE-SET,SYSTEM (Surge built-in list)");
                return;
            }
            if !(value.starts_with("http://") || value.starts_with("https://")) {
                d.warn.add(format!("skipped {ty} `{value}`: only http(s) URLs are supported"));
                return;
            }
            let behavior = if ty == "DOMAIN-SET" { Behavior::Domain } else { Behavior::Classical };
            let name = rule_set_for(&mut d.cfg, value, behavior);
            d.rules.push(RuleLine::new("RULE-SET", &name, target, no_resolve));
        }
        _ => d.rules.push(RuleLine::new(&ty, value, target, no_resolve)),
    }
}

/// Name of the rule set downloading `url` (created if new).
pub(crate) fn rule_set_for(cfg: &mut Config, url: &str, behavior: Behavior) -> String {
    if let Some((n, _)) = cfg.rule_sets.iter().find(|(_, r)| r.url.as_deref() == Some(url) && r.behavior == behavior) {
        return n.clone();
    }
    let name = util::unique(&util::name_from_url(url), &|n| cfg.rule_sets.contains_key(n));
    let mut rs: RuleSetConfig = defaults("{}");
    rs.url = Some(url.into());
    rs.behavior = behavior;
    cfg.rule_sets.insert(name.clone(), rs);
    name
}

// ---------- export ----------

pub fn export(cfg: &Config, w: &mut Warnings) -> String {
    let mut out = String::from("# converted from runnet by `runnet convert`\n\n[General]\n");
    let level = match cfg.general.log_level.as_str() {
        "trace" | "debug" => "verbose",
        "warn" => "warning",
        "error" => "warning",
        _ => "notify",
    };
    out.push_str(&format!("loglevel = {level}\n"));
    let (plain, enc): (Vec<_>, Vec<_>) = cfg.dns.servers.iter().partition(|s| {
        !(s.address.starts_with("https://") || s.address.starts_with("tls://") || s.address.starts_with("tcp://"))
    });
    let plain: Vec<String> = plain.iter().map(|s| s.address.trim_start_matches("udp://").to_string()).collect();
    out.push_str(&format!("dns-server = {}\n", if plain.is_empty() { "system".into() } else { plain.join(", ") }));
    let enc: Vec<&str> = enc.iter().filter(|s| !s.address.starts_with("tcp://")).map(|s| s.address.as_str()).collect();
    if !enc.is_empty() {
        out.push_str(&format!("encrypted-dns-server = {}\n", enc.join(", ")));
    }
    if cfg.dns.rules.iter().any(|r| !r.starts_with("FINAL")) {
        w.add("dns rules have no Surge equivalent here (use [Host] server = ...); left out");
    }
    if let Some(m) = &cfg.general.mixed {
        out.push_str(&format!("http-listen = {}:{}\nsocks5-listen = {}:{}\n", m.listen, m.port, m.listen, m.port + 1));
        w.add(format!("Surge has no mixed port: HTTP on {}, SOCKS5 on {}", m.port, m.port + 1));
    }
    if cfg.api.is_some() {
        w.add("control api has no Surge equivalent; left out");
    }
    if cfg.tun.is_some() {
        w.add("tun settings left out (Surge uses its own enhanced mode)");
    }

    out.push_str("\n[Proxy]\n");
    let mut dropped = std::collections::HashSet::new();
    for n in &cfg.nodes {
        match proxy_line(n) {
            Ok(l) => {
                out.push_str(&l);
                out.push('\n');
            }
            Err(e) => {
                w.add(format!("dropped node `{}`: {e}", n.name()));
                dropped.insert(n.name().to_string());
            }
        }
    }

    out.push_str("\n[Proxy Group]\n");
    for g in &cfg.groups {
        let members: Vec<&str> = g.members().iter().map(String::as_str).filter(|m| !dropped.contains(*m)).collect();
        if members.is_empty() {
            w.add(format!("dropped group `{}` (no members left)", g.name()));
            dropped.insert(g.name().to_string());
            continue;
        }
        let line = match g {
            Group::Select(x) => format!("{} = select, {}", x.name, members.join(", ")),
            Group::UrlTest(x) | Group::Fallback(x) => {
                let ty = if matches!(g, Group::UrlTest(_)) { "url-test" } else { "fallback" };
                let mut l = format!(
                    "{} = {ty}, {}, url={}, interval={}, timeout={}",
                    x.name,
                    members.join(", "),
                    x.url,
                    x.interval,
                    x.timeout.div_ceil(1000).max(1)
                );
                if ty == "url-test" {
                    l.push_str(&format!(", tolerance={}", x.tolerance));
                }
                l
            }
        };
        out.push_str(&line);
        out.push('\n');
    }

    out.push_str("\n[Rule]\n");
    for r in &cfg.rules {
        let Ok(rule) = runnet_config::Rule::parse(r) else { continue };
        if dropped.contains(&rule.target) {
            w.add(format!("dropped rules for removed target `{}`", rule.target));
            continue;
        }
        let nr = |b: bool| if b { ",no-resolve" } else { "" };
        let line = match &rule.kind {
            RuleKind::RuleSet { name, no_resolve } => {
                let Some(rs) = cfg.rule_sets.get(name) else { continue };
                let Some(url) = &rs.url else {
                    w.add(format!("dropped rule set `{name}`: Surge needs a URL (local path)"));
                    continue;
                };
                if crate::is_srs(rs) {
                    w.add(format!("dropped rule set `{name}`: Surge cannot read sing-box .srs files"));
                    continue;
                }
                if url.ends_with(".yaml") || url.ends_with(".yml") {
                    w.add(format!("rule set `{name}` is a Clash YAML list; Surge only reads plain-text lists"));
                }
                match rs.behavior {
                    Behavior::Classical => format!("RULE-SET,{url},{}{}", rule.target, nr(*no_resolve)),
                    Behavior::Domain => format!("DOMAIN-SET,{url},{}", rule.target),
                    Behavior::Ipcidr => {
                        w.add(format!("dropped rule set `{name}`: Surge has no plain CIDR list format"));
                        continue;
                    }
                }
            }
            RuleKind::GeoIp { country, no_resolve } if country == "LAN" => {
                format!("RULE-SET,LAN,{}{}", rule.target, nr(*no_resolve))
            }
            RuleKind::Final => format!("FINAL,{},dns-failed", rule.target),
            // Surge takes a full path in PROCESS-NAME.
            RuleKind::ProcessPath(p) => format!("PROCESS-NAME,{p},{}", rule.target),
            _ => r.clone(),
        };
        out.push_str(&line);
        out.push('\n');
    }

    if !cfg.dns.hosts.is_empty() {
        out.push_str("\n[Host]\n");
        for (k, v) in &cfg.dns.hosts {
            out.push_str(&format!("{k} = {v}\n"));
        }
    }
    out
}

fn proxy_line(n: &Node) -> Result<String, String> {
    let tls = |t: &TlsConfig| {
        let mut s = String::new();
        if let Some(sni) = &t.sni {
            s.push_str(&format!(", sni={sni}"));
        }
        if t.insecure {
            s.push_str(", skip-cert-verify=true");
        }
        s
    };
    let q = |s: &str| if s.contains(',') || s.contains('"') { format!("\"{}\"", s.replace('"', "")) } else { s.into() };
    Ok(match n {
        Node::Ss(x) => format!(
            "{} = ss, {}, {}, encrypt-method={}, password={}, udp-relay={}",
            x.name,
            x.server,
            x.port,
            x.method,
            q(&x.password),
            x.udp
        ),
        Node::Hysteria2(x) => {
            if x.obfs.is_some() {
                return Err("Surge does not support hysteria2 salamander obfs".into());
            }
            let mut l =
                format!("{} = hysteria2, {}, {}, password={}{}", x.name, x.server, x.port, q(&x.password), tls(&x.tls));
            if let Some(d) = x.down {
                l.push_str(&format!(", download-bandwidth={d}"));
            }
            if let Some(p) = &x.ports {
                l.push_str(&format!(", port-hopping=\"{}\"", p.replace(',', ";")));
                if let Some(i) = x.hop_interval {
                    l.push_str(&format!(", port-hopping-interval={i}"));
                }
            }
            l
        }
        Node::Anytls(x) => {
            format!("{} = anytls, {}, {}, password={}{}", x.name, x.server, x.port, q(&x.password), tls(&x.tls))
        }
        Node::Vless(_) => return Err("Surge does not support VLESS".into()),
        Node::Mieru(_) => return Err("Surge does not support mieru".into()),
    })
}
