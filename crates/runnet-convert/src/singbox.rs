//! sing-box JSON (1.11+ rule actions, 1.12+ DNS server format; the legacy
//! DNS `address` form is read too).

use std::collections::{HashMap, HashSet};

use runnet_config::{
    Config, FakeIp, Group, MixedInbound, Node, RuleKind, RuleSetConfig, SelectGroup, TestGroup, TlsConfig,
};
use serde_json::{Map, Value, json};

use crate::util::{self, fmt_duration, parse_duration_secs};
use crate::{Draft, Error, RuleLine, Warnings, defaults};

type Obj = Map<String, Value>;

fn s(o: &Obj, k: &str) -> Option<String> {
    match o.get(k)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn b(o: &Obj, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn n(o: &Obj, k: &str) -> Option<u64> {
    o.get(k).and_then(Value::as_u64)
}

/// A string or a list of strings.
fn list(o: &Obj, k: &str) -> Vec<String> {
    match o.get(k) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

fn obj<'a>(o: &'a Obj, k: &str) -> Option<&'a Obj> {
    o.get(k).and_then(Value::as_object)
}

fn arr<'a>(o: &'a Obj, k: &str) -> impl Iterator<Item = &'a Obj> {
    o.get(k).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object)
}

/// GeoIP rule sets published by SagerNet (`geoip-cn` → `CN`).
fn geoip_code(tag: &str, url: Option<&str>) -> Option<String> {
    let code = tag.strip_prefix("geoip-")?;
    let official = url.is_none_or(|u| u.contains("sing-geoip"));
    (official && code.len() == 2).then(|| code.to_ascii_uppercase())
}

// ---------- import ----------

pub fn import(text: &str) -> Result<Draft, Error> {
    let v: Value = serde_json::from_str(text).map_err(|e| Error::Parse(e.to_string()))?;
    let root = v.as_object().ok_or_else(|| Error::Parse("top level is not an object".into()))?;
    let mut d = Draft::new();

    if let Some(l) = obj(root, "log").and_then(|l| s(l, "level")) {
        d.cfg.general.log_level = match l.as_str() {
            "warn" | "warning" => "warn",
            "error" | "fatal" | "panic" => "error",
            "debug" => "debug",
            "trace" => "trace",
            _ => "info",
        }
        .into();
    }
    for ib in arr(root, "inbounds") {
        match s(ib, "type").as_deref() {
            Some("mixed" | "http" | "socks") if d.cfg.general.mixed.is_none() => {
                let listen = s(ib, "listen").and_then(|l| l.parse().ok()).unwrap_or([127, 0, 0, 1].into());
                if let Some(port) = n(ib, "listen_port").and_then(|p| u16::try_from(p).ok()) {
                    d.cfg.general.mixed = Some(MixedInbound { listen, port });
                }
            }
            Some("tun") => {
                let mut tun: runnet_config::Tun = defaults("{}");
                if let Some(mtu) = n(ib, "mtu").and_then(|m| u16::try_from(m).ok()) {
                    tun.mtu = mtu;
                }
                tun.auto_route = b(ib, "auto_route");
                d.cfg.tun = Some(tun);
            }
            Some(t) => d.warn.add(format!("inbound `{t}` is not imported")),
            None => {}
        }
    }
    if let Some(api) = obj(root, "experimental").and_then(|e| obj(e, "clash_api"))
        && let Some(c) = s(api, "external_controller")
    {
        match c.parse() {
            Ok(listen) => {
                d.cfg.api = Some(runnet_config::Api { listen, secret: s(api, "secret").filter(|s| !s.is_empty()) })
            }
            Err(_) => d.warn.add(format!("clash_api external_controller `{c}` is not ip:port; left out")),
        }
    }
    if let Some(dns) = obj(root, "dns") {
        import_dns(dns, &mut d);
    }

    // Outbounds.
    let mut first_tag = None;
    for ob in arr(root, "outbounds") {
        let tag = s(ob, "tag").unwrap_or_default();
        let ty = s(ob, "type").unwrap_or_default();
        if first_tag.is_none() && !matches!(ty.as_str(), "dns") {
            first_tag = Some(tag.clone());
        }
        match ty.as_str() {
            "direct" => {
                d.aliases.insert(tag, "DIRECT".into());
            }
            "block" => {
                d.aliases.insert(tag, "REJECT".into());
            }
            "dns" => {}
            "selector" => {
                let mut members = list(ob, "outbounds");
                if let Some(def) = s(ob, "default")
                    && let Some(i) = members.iter().position(|m| *m == def)
                {
                    let m = members.remove(i);
                    members.insert(0, m);
                }
                d.cfg.groups.push(Group::Select(SelectGroup { name: tag, members }));
            }
            "urltest" => {
                d.cfg.groups.push(Group::UrlTest(TestGroup {
                    name: tag,
                    members: list(ob, "outbounds"),
                    url: s(ob, "url").unwrap_or_else(|| runnet_config::DEFAULT_TEST_URL.into()),
                    interval: s(ob, "interval").and_then(|i| parse_duration_secs(&i)).unwrap_or(180).max(10),
                    timeout: 5000,
                    tolerance: n(ob, "tolerance").unwrap_or(50),
                }));
            }
            _ => match outbound(ob, &mut d.warn) {
                Ok(node) => d.cfg.nodes.push(node),
                Err(e) => d.warn.add(format!("skipped outbound `{tag}`: {e}")),
            },
        }
    }

    // Route.
    let route = obj(root, "route");
    let mut sets = RuleSets::default();
    if let Some(r) = route {
        for rs in arr(r, "rule_set") {
            let tag = s(rs, "tag").unwrap_or_default();
            if let Some(code) = geoip_code(&tag, s(rs, "url").as_deref()) {
                sets.geo.insert(tag, code);
                continue;
            }
            let binary = s(rs, "format").as_deref() == Some("binary")
                || [s(rs, "url"), s(rs, "path")].iter().flatten().any(|u| u.ends_with(".srs"));
            let ty = s(rs, "type").unwrap_or_else(|| "remote".into());
            if !binary || !(ty == "remote" || ty == "local") {
                d.warn.add(format!(
                    "rule set `{tag}`: only binary (.srs) rule sets can be read, not {ty} / source ones; its rules were dropped"
                ));
                continue;
            }
            let mut cfg: RuleSetConfig = crate::defaults("{}");
            if ty == "remote" {
                let Some(url) = s(rs, "url") else { continue };
                cfg.url = Some(url);
            } else {
                let Some(path) = s(rs, "path") else { continue };
                cfg.path = Some(path);
            }
            let name = crate::util::unique(&tag, &|n| d.cfg.rule_sets.contains_key(n));
            d.cfg.rule_sets.insert(name.clone(), cfg);
            sets.named.insert(tag, name);
        }
        for rule in arr(r, "rules") {
            route_rule(rule, &sets, &mut d);
        }
    }
    let fin = route.and_then(|r| s(r, "final")).or(first_tag);
    if let Some(f) = fin {
        d.rules.push(RuleLine::final_(&f));
    }
    Ok(d)
}

fn tls_in(o: &Obj) -> TlsConfig {
    let t = obj(o, "tls").cloned().unwrap_or_default();
    TlsConfig {
        sni: s(&t, "server_name").filter(|s| !s.is_empty()),
        alpn: list(&t, "alpn"),
        insecure: b(&t, "insecure"),
        ca: s(&t, "certificate_path"),
    }
}

fn outbound(o: &Obj, w: &mut Warnings) -> Result<Node, String> {
    let ty = s(o, "type").unwrap_or_default();
    let tag = s(o, "tag").unwrap_or_default();
    if o.contains_key("transport") {
        return Err("transports (ws / grpc / http...) are not supported".into());
    }
    if obj(o, "multiplex").is_some_and(|m| b(m, "enabled")) {
        w.add(format!("outbound `{tag}`: multiplex is ignored"));
    }
    let server = s(o, "server").ok_or("missing server")?;
    let port = n(o, "server_port").and_then(|p| u16::try_from(p).ok());
    let hop_ports = (ty == "hysteria2").then(|| list(o, "server_ports").join(",")).filter(|p| !p.is_empty());
    if o.contains_key("server_ports") && ty != "hysteria2" {
        w.add(format!("outbound `{tag}`: server_ports ignored"));
    }
    let udp = s(o, "network").is_none_or(|n| n != "tcp");
    let port_or = |d: u16| port.unwrap_or(d);
    Ok(match ty.as_str() {
        "shadowsocks" => {
            if o.contains_key("plugin") {
                return Err("ss plugins are not supported".into());
            }
            let method = s(o, "method").ok_or("missing method")?;
            if !util::SS_METHODS.contains(&method.as_str()) {
                return Err(format!("method `{method}` is not supported"));
            }
            Node::Ss(util::ss(
                &tag,
                &server,
                port.ok_or("missing server_port")?,
                &method,
                &s(o, "password").unwrap_or_default(),
                udp,
            ))
        }
        "vless" => {
            let mut v =
                util::vless(&tag, &server, port.ok_or("missing server_port")?, &s(o, "uuid").ok_or("missing uuid")?);
            v.udp = udp;
            v.flow = s(o, "flow").filter(|f| !f.is_empty());
            if let Some(t) = obj(o, "tls").filter(|t| b(t, "enabled")) {
                if let Some(r) = obj(t, "reality").filter(|r| b(r, "enabled")) {
                    v.reality = Some(util::reality(
                        &s(r, "public_key").ok_or("reality without public_key")?,
                        &s(r, "short_id").unwrap_or_default(),
                    ));
                    v.tls = Some(TlsConfig { sni: tls_in(o).sni, ..Default::default() });
                } else {
                    v.tls = Some(tls_in(o));
                }
            }
            Node::Vless(v)
        }
        "anytls" => {
            let mut a = util::anytls(&tag, &server, port_or(443), &s(o, "password").ok_or("missing password")?);
            a.tls = tls_in(o);
            if let Some(t) = s(o, "idle_session_timeout").and_then(|t| parse_duration_secs(&t)) {
                a.idle_session_timeout = t;
            }
            Node::Anytls(a)
        }
        "hysteria2" => {
            let mut h = util::hysteria2(&tag, &server, port_or(443), &s(o, "password").unwrap_or_default());
            h.tls = tls_in(o);
            h.udp = udp;
            if let Some(ob) = obj(o, "obfs") {
                match s(ob, "type").as_deref() {
                    Some("salamander") => {
                        h.obfs = Some("salamander".into());
                        h.obfs_password = s(ob, "password");
                    }
                    Some(t) => return Err(format!("obfs `{t}` is not supported")),
                    None => {}
                }
            }
            h.up = n(o, "up_mbps");
            h.down = n(o, "down_mbps");
            if let Some(p) = hop_ports {
                let norm = util::norm_ports(&p).ok_or_else(|| format!("bad server_ports `{p}`"))?;
                if port.is_none() {
                    h.port = runnet_config::parse_ports(&norm).map_err(|e| e.to_string())?[0].0;
                }
                h.ports = Some(norm);
                h.hop_interval = s(o, "hop_interval").and_then(|i| parse_duration_secs(&i)).map(|i| i.max(5));
            }
            Node::Hysteria2(h)
        }
        other => return Err(format!("type `{other}` is not supported")),
    })
}

/// Condition keys we can express (OR-ed together, like sing-box does).
const RULE_KEYS: [&str; 7] =
    ["domain", "domain_suffix", "domain_keyword", "ip_cidr", "ip_is_private", "rule_set", "geoip"];
/// Process keys: their own group (AND-ed with the one above by sing-box).
const PROCESS_KEYS: [&str; 2] = ["process_name", "process_path"];

/// sing-box rule set tags we imported: GeoIP lists, and rule sets.
#[derive(Default)]
struct RuleSets {
    geo: HashMap<String, String>,
    named: HashMap<String, String>,
}

fn route_rule(r: &Obj, sets: &RuleSets, d: &mut Draft) {
    let action = s(r, "action").unwrap_or_else(|| "route".into());
    let target = match action.as_str() {
        "route" => match s(r, "outbound") {
            Some(o) => o,
            None => return,
        },
        "reject" => "REJECT".into(),
        // Plumbing that our core does by itself.
        "sniff" | "hijack-dns" | "resolve" | "route-options" => return,
        a => {
            d.warn.add(format!("skipped route rules with action `{a}`"));
            return;
        }
    };
    if s(r, "protocol").as_deref() == Some("dns") || s(r, "outbound").as_deref() == Some("dns-out") {
        return; // legacy DNS hijack
    }
    if s(r, "type").as_deref() == Some("logical") || b(r, "invert") {
        d.warn.add("skipped logical / inverted route rules");
        return;
    }
    let extra: Vec<&String> = r
        .keys()
        .filter(|k| {
            !RULE_KEYS.contains(&k.as_str())
                && !PROCESS_KEYS.contains(&k.as_str())
                && !["outbound", "action"].contains(&k.as_str())
        })
        .collect();
    let has_dest = r.keys().any(|k| RULE_KEYS.contains(&k.as_str()));
    let has_process = r.keys().any(|k| PROCESS_KEYS.contains(&k.as_str()));
    if has_dest && has_process {
        d.warn.add("skipped route rules matching on both destination and process");
        return;
    }
    for v in list(r, "process_name") {
        d.rules.push(RuleLine::new("PROCESS-NAME", &v, &target, false));
    }
    for v in list(r, "process_path") {
        d.rules.push(RuleLine::new("PROCESS-PATH", &v, &target, false));
    }
    if !extra.is_empty() {
        d.warn.add(format!(
            "skipped route rules matching on {}",
            extra.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" / ")
        ));
        return;
    }
    for v in list(r, "domain") {
        d.rules.push(RuleLine::new("DOMAIN", &v, &target, false));
    }
    for v in list(r, "domain_suffix") {
        d.rules.push(RuleLine::new("DOMAIN-SUFFIX", v.trim_start_matches('.'), &target, false));
    }
    for v in list(r, "domain_keyword") {
        d.rules.push(RuleLine::new("DOMAIN-KEYWORD", &v, &target, false));
    }
    // sing-box never resolves for IP rules unless told to: no-resolve.
    for v in list(r, "ip_cidr") {
        d.rules.push(RuleLine::new("IP-CIDR", &v, &target, true));
    }
    if b(r, "ip_is_private") {
        d.rules.push(RuleLine::new("GEOIP", "LAN", &target, true));
    }
    for v in list(r, "geoip") {
        let code = if v == "private" { "LAN".to_string() } else { v.to_ascii_uppercase() };
        d.rules.push(RuleLine::new("GEOIP", &code, &target, true));
    }
    for tag in list(r, "rule_set") {
        if let Some(code) = sets.geo.get(&tag) {
            d.rules.push(RuleLine::new("GEOIP", code, &target, true));
        } else if let Some(name) = sets.named.get(&tag) {
            d.rules.push(RuleLine::new("RULE-SET", name, &target, true));
        }
    }
}

fn import_dns(dns: &Obj, d: &mut Draft) {
    let mut fake_tags = HashSet::new();
    let mut tags: HashMap<String, String> = HashMap::new(); // sing-box tag → our name
    let mut resolvers: Vec<(String, String)> = vec![];
    for sv in arr(dns, "servers") {
        let tag = s(sv, "tag").unwrap_or_else(|| format!("dns{}", d.cfg.dns.servers.len() + 1));
        let (addr, resolver) = if let Some(ty) = s(sv, "type") {
            // 1.12+ format.
            let server = s(sv, "server").unwrap_or_default();
            let host = if server.contains(':') { format!("[{server}]") } else { server.clone() };
            let port = n(sv, "server_port").map(|p| format!(":{p}")).unwrap_or_default();
            let a = match ty.as_str() {
                "local" | "dhcp" => Some("system".to_string()),
                "udp" => Some(format!("udp://{host}{port}")),
                "tcp" => Some(format!("tcp://{host}{port}")),
                "tls" => Some(format!("tls://{host}{port}")),
                "https" => {
                    Some(format!("https://{host}{port}{}", s(sv, "path").unwrap_or_else(|| "/dns-query".into())))
                }
                "fakeip" => {
                    fake_tags.insert(tag.clone());
                    let mut f: FakeIp = defaults("{}");
                    if let Some(r) =
                        s(sv, "inet4_range").and_then(|r| r.parse::<ipnet::Ipv4Net>().ok()).map(|r| r.trunc())
                    {
                        f.range = r;
                    }
                    d.cfg.dns.fake_ip = Some(f);
                    None
                }
                t => {
                    d.warn.add(format!("DNS server `{tag}`: type `{t}` is not supported"));
                    None
                }
            };
            (a, s(sv, "domain_resolver"))
        } else {
            let a = s(sv, "address").unwrap_or_default();
            let a = match a.as_str() {
                "local" => Some("system".into()),
                "fakeip" => {
                    fake_tags.insert(tag.clone());
                    None
                }
                x if x.starts_with("dhcp://") => Some("system".into()),
                x if x.starts_with("rcode://") || x.starts_with("quic://") || x.starts_with("h3://") => {
                    d.warn.add(format!("DNS server `{tag}`: `{x}` is not supported"));
                    None
                }
                x => Some(x.to_string()),
            };
            (a, s(sv, "address_resolver"))
        };
        let Some(addr) = addr else { continue };
        let sni = obj(sv, "tls").and_then(|t| s(t, "server_name"));
        d.cfg.dns.servers.push(crate::server(&tag, &addr, sni.as_deref()));
        tags.insert(tag.clone(), tag.clone());
        if let Some(r) = resolver {
            resolvers.push((tag, r));
        }
    }
    for (tag, r) in resolvers {
        if tags.contains_key(&r)
            && let Some(sv) = d.cfg.dns.servers.iter_mut().find(|s| s.name == tag)
        {
            sv.bootstrap = Some(r);
        }
    }
    // Hostname servers with no resolver given.
    let first_ip = d.cfg.dns.servers.iter().find(|s| !needs_bootstrap(&s.address)).map(|s| s.name.clone());
    for sv in d.cfg.dns.servers.iter_mut().filter(|s| s.bootstrap.is_none() && needs_bootstrap(&s.address)) {
        sv.bootstrap = first_ip.clone();
    }
    if let Some(f) = obj(dns, "fakeip").filter(|f| b(f, "enabled")) {
        let mut fake: FakeIp = defaults("{}");
        if let Some(r) = s(f, "inet4_range").and_then(|r| r.parse::<ipnet::Ipv4Net>().ok()).map(|r| r.trunc()) {
            fake.range = r;
        }
        d.cfg.dns.fake_ip = Some(fake);
    }
    // Rules before the fake-ip rule that send to the final server are the
    // fake-ip exclusions (that is how we export them, too).
    let fin = s(dns, "final").filter(|f| tags.contains_key(f));
    let mut before_fake = true;
    for r in arr(dns, "rules") {
        let Some(server) = s(r, "server") else { continue };
        if fake_tags.contains(&server) {
            before_fake = false;
            continue; // fake-ip is a global switch here
        }
        if !tags.contains_key(&server) {
            continue;
        }
        if before_fake
            && fin.as_ref() == Some(&server)
            && let Some(f) = d.cfg.dns.fake_ip.as_mut()
        {
            let pats = list(r, "domain")
                .into_iter()
                .chain(list(r, "domain_suffix").into_iter().map(|x| format!("+.{}", x.trim_start_matches('.'))));
            for p in pats {
                if !f.exclude.contains(&p) {
                    f.exclude.push(p);
                }
            }
            continue;
        }
        let extra = r.keys().any(|k| !["domain", "domain_suffix", "server", "action"].contains(&k.as_str()));
        if extra {
            d.warn.add("skipped DNS rules other than domain / domain_suffix");
            continue;
        }
        for v in list(r, "domain") {
            d.cfg.dns.rules.push(format!("DOMAIN,{v},{server}"));
        }
        for v in list(r, "domain_suffix") {
            d.cfg.dns.rules.push(format!("DOMAIN-SUFFIX,{},{server}", v.trim_start_matches('.')));
        }
    }
    if let Some(f) = fin {
        d.cfg.dns.rules.push(format!("FINAL,{f}"));
    } else if !d.cfg.dns.rules.is_empty()
        && let Some(first) = d.cfg.dns.servers.first()
    {
        let f = first.name.clone();
        d.cfg.dns.rules.push(format!("FINAL,{f}"));
    }
    d.cfg.dns.strategy = match s(dns, "strategy").as_deref() {
        Some("prefer_ipv6") => runnet_config::Strategy::Ipv6First,
        Some("ipv4_only") => runnet_config::Strategy::Ipv4Only,
        Some("ipv6_only") => runnet_config::Strategy::Ipv6Only,
        _ => runnet_config::Strategy::Ipv4First,
    };
}

fn needs_bootstrap(addr: &str) -> bool {
    runnet_config::Upstream::parse(addr).ok().and_then(|u| u.endpoint().map(|e| e.ip().is_none())).unwrap_or(false)
}

// ---------- export ----------

fn tls_out(t: &TlsConfig) -> Value {
    let mut o = json!({ "enabled": true });
    if let Some(s) = &t.sni {
        o["server_name"] = s.as_str().into();
    }
    if t.insecure {
        o["insecure"] = true.into();
    }
    if !t.alpn.is_empty() {
        o["alpn"] = t.alpn.clone().into();
    }
    if let Some(ca) = &t.ca {
        o["certificate_path"] = ca.as_str().into();
    }
    o
}

fn node_out(n: &Node) -> Result<Value, String> {
    let mut o = match n {
        Node::Ss(x) => json!({
            "type": "shadowsocks", "tag": x.name, "server": x.server, "server_port": x.port,
            "method": x.method, "password": x.password,
        }),
        Node::Vless(x) => {
            let mut o =
                json!({ "type": "vless", "tag": x.name, "server": x.server, "server_port": x.port, "uuid": x.uuid });
            if let Some(f) = x.flow.as_ref().filter(|f| !f.is_empty()) {
                o["flow"] = f.as_str().into();
            }
            if let Some(r) = &x.reality {
                let sni = x.tls.as_ref().and_then(|t| t.sni.clone());
                let mut t = json!({
                    "enabled": true,
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                    "reality": { "enabled": true, "public_key": r.public_key, "short_id": r.short_id },
                });
                if let Some(sni) = sni {
                    t["server_name"] = sni.into();
                }
                o["tls"] = t;
            } else if let Some(t) = &x.tls {
                o["tls"] = tls_out(t);
            }
            o["packet_encoding"] = "xudp".into();
            o
        }
        Node::Anytls(x) => json!({
            "type": "anytls", "tag": x.name, "server": x.server, "server_port": x.port, "password": x.password,
            "tls": tls_out(&x.tls), "idle_session_timeout": fmt_duration(x.idle_session_timeout),
        }),
        Node::Hysteria2(x) => {
            let mut o = json!({
                "type": "hysteria2", "tag": x.name, "server": x.server, "server_port": x.port,
                "password": x.password, "tls": tls_out(&x.tls),
            });
            if let Some(ob) = &x.obfs {
                o["obfs"] = json!({ "type": ob, "password": x.obfs_password.clone().unwrap_or_default() });
            }
            if let Some(u) = x.up {
                o["up_mbps"] = u.into();
            }
            if let Some(d) = x.down {
                o["down_mbps"] = d.into();
            }
            if let Some(p) = &x.ports {
                let ranges: Vec<String> =
                    runnet_config::parse_ports(p).unwrap_or_default().iter().map(|(a, b)| format!("{a}:{b}")).collect();
                o["server_ports"] = ranges.into();
                if let Some(i) = x.hop_interval {
                    o["hop_interval"] = fmt_duration(i).into();
                }
            }
            o
        }
        Node::Mieru(_) => return Err("sing-box does not support mieru".into()),
    };
    let udp = match n {
        Node::Ss(x) => x.udp,
        Node::Vless(x) => x.udp,
        Node::Hysteria2(x) => x.udp,
        _ => true,
    };
    if !udp {
        o["network"] = "tcp".into();
    }
    Ok(o)
}

fn dns_server_out(sv: &runnet_config::DnsServer) -> Option<Value> {
    let up = runnet_config::Upstream::parse(&sv.address).ok()?;
    let mut o = match &up {
        runnet_config::Upstream::System => json!({ "type": "local" }),
        runnet_config::Upstream::Udp(e) => json!({ "type": "udp", "server": e.host, "server_port": e.port }),
        runnet_config::Upstream::Tcp(e) => json!({ "type": "tcp", "server": e.host, "server_port": e.port }),
        runnet_config::Upstream::Tls(e) => json!({ "type": "tls", "server": e.host, "server_port": e.port }),
        runnet_config::Upstream::Https { endpoint: e, path } => {
            json!({ "type": "https", "server": e.host, "server_port": e.port, "path": path })
        }
    };
    o["tag"] = sv.name.as_str().into();
    if let Some(sni) = &sv.sni {
        o["tls"] = json!({ "enabled": true, "server_name": sni });
    }
    if let Some(b) = &sv.bootstrap {
        o["domain_resolver"] = b.as_str().into();
    }
    Some(o)
}

pub fn export(cfg: &Config, w: &mut Warnings) -> String {
    let mut outbounds = vec![];
    let mut dropped: HashSet<String> = HashSet::new();
    for n in &cfg.nodes {
        match node_out(n) {
            Ok(o) => outbounds.push(o),
            Err(e) => {
                w.add(format!("dropped node `{}`: {e}", n.name()));
                dropped.insert(n.name().to_string());
            }
        }
    }
    // Groups: REJECT cannot be a member (no block outbound since 1.13),
    // and removing dropped members can empty a group.
    let mut groups: Vec<(String, Vec<String>, &Group)> =
        cfg.groups.iter().map(|g| (g.name().to_string(), g.members().to_vec(), g)).collect();
    for (name, members, _) in &mut groups {
        if members.iter().any(|m| m == "REJECT") {
            w.add(format!("group `{name}`: REJECT member removed (sing-box has no block outbound)"));
            members.retain(|m| m != "REJECT");
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (name, members, _) in &mut groups {
            let before = members.len();
            members.retain(|m| !dropped.contains(m));
            if members.len() != before {
                changed = true;
            }
            if members.is_empty() && !dropped.contains(name) {
                w.add(format!("dropped group `{name}` (no members left)"));
                dropped.insert(name.clone());
                changed = true;
            }
        }
    }
    for (name, members, g) in &groups {
        if dropped.contains(name) {
            continue;
        }
        outbounds.push(match g {
            Group::Select(_) => {
                json!({ "type": "selector", "tag": name, "outbounds": members, "default": members[0] })
            }
            Group::UrlTest(x) | Group::Fallback(x) => {
                if matches!(g, Group::Fallback(_)) {
                    w.add(format!("group `{name}`: sing-box has no fallback group; exported as urltest"));
                }
                json!({
                    "type": "urltest", "tag": name, "outbounds": members, "url": x.url,
                    "interval": fmt_duration(x.interval), "tolerance": x.tolerance,
                })
            }
        });
    }
    outbounds.push(json!({ "type": "direct", "tag": "DIRECT" }));

    // Route rules.
    let mut rules = vec![json!({ "action": "sniff" })];
    if cfg.tun.is_some() {
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    }
    let mut rule_sets: Vec<Value> = vec![];
    let mut geo_added = HashSet::new();
    let mut resolved = false;
    let mut fin = "DIRECT".to_string();
    let target = |t: &str| -> Option<Value> {
        if t == "REJECT" {
            Some(json!({ "action": "reject" }))
        } else if dropped.contains(t) {
            None
        } else {
            Some(json!({ "outbound": t }))
        }
    };
    for r in &cfg.rules {
        let Ok(rule) = runnet_config::Rule::parse(r) else { continue };
        let Some(mut out) = target(&rule.target) else {
            w.add(format!("dropped rules for removed target `{}`", rule.target));
            continue;
        };
        let (key, val, no_resolve): (&str, Value, bool) = match &rule.kind {
            RuleKind::Domain(d) => ("domain", json!([d]), true),
            RuleKind::DomainSuffix(d) => ("domain_suffix", json!([d]), true),
            RuleKind::DomainKeyword(d) => ("domain_keyword", json!([d]), true),
            RuleKind::IpCidr { net, no_resolve } => ("ip_cidr", json!([net.to_string()]), *no_resolve),
            RuleKind::GeoIp { country, no_resolve } if country == "LAN" => ("ip_is_private", json!(true), *no_resolve),
            RuleKind::GeoIp { country, no_resolve } => {
                let tag = format!("geoip-{}", country.to_ascii_lowercase());
                if geo_added.insert(tag.clone()) {
                    rule_sets.push(json!({
                        "type": "remote", "tag": tag, "format": "binary",
                        "url": format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"),
                    }));
                }
                ("rule_set", json!([tag]), *no_resolve)
            }
            RuleKind::RuleSet { name, no_resolve } => {
                let Some(rs) = cfg.rule_sets.get(name).filter(|rs| crate::is_srs(rs)) else {
                    w.add(format!("dropped rule set `{name}`: sing-box cannot read text rule lists"));
                    continue;
                };
                if geo_added.insert(name.clone()) {
                    let mut def = json!({ "tag": name, "format": "binary" });
                    match (&rs.url, &rs.path) {
                        (Some(u), _) => {
                            def["type"] = "remote".into();
                            def["url"] = u.as_str().into();
                            if rs.via != "DIRECT" {
                                def["download_detour"] = rs.via.as_str().into();
                            }
                        }
                        (None, Some(p)) => {
                            def["type"] = "local".into();
                            def["path"] = p.as_str().into();
                        }
                        _ => continue,
                    }
                    rule_sets.push(def);
                }
                ("rule_set", json!([name]), *no_resolve)
            }
            RuleKind::ProcessName(n) => ("process_name", json!([n]), true),
            RuleKind::ProcessPath(p) => ("process_path", json!([p]), true),
            RuleKind::Final => {
                if rule.target == "REJECT" {
                    w.add("FINAL,REJECT exported as a final reject rule");
                    rules.push(json!({ "action": "reject" }));
                } else if !dropped.contains(&rule.target) {
                    fin = rule.target.clone();
                }
                continue;
            }
        };
        if !no_resolve && !resolved {
            // Clash-style IP rules resolve domains first.
            rules.push(json!({ "action": "resolve" }));
            resolved = true;
        }
        out[key] = val;
        rules.push(out);
    }

    let mut root = json!({
        "log": { "level": match cfg.general.log_level.as_str() { "warn" => "warn", l => l } },
        "inbounds": [],
        "outbounds": outbounds,
        "route": { "rules": rules, "final": fin, "auto_detect_interface": true },
    });
    if !rule_sets.is_empty() {
        root["route"]["rule_set"] = rule_sets.into();
    }

    // DNS.
    let mut servers: Vec<Value> = cfg.dns.servers.iter().filter_map(dns_server_out).collect();
    let mut dns_rules: Vec<Value> = vec![];
    let mut dns_final = cfg.dns.servers.first().map(|s| s.name.clone());
    for r in &cfg.dns.rules {
        let Ok(rule) = runnet_config::Rule::parse(r) else { continue };
        match rule.kind {
            RuleKind::Domain(d) => dns_rules.push(json!({ "domain": [d], "server": rule.target })),
            RuleKind::DomainSuffix(d) => dns_rules.push(json!({ "domain_suffix": [d], "server": rule.target })),
            RuleKind::DomainKeyword(d) => dns_rules.push(json!({ "domain_keyword": [d], "server": rule.target })),
            RuleKind::Final => dns_final = Some(rule.target.clone()),
            _ => {}
        }
    }
    if let Some(f) = &cfg.dns.fake_ip {
        servers.push(json!({ "type": "fakeip", "tag": "fakeip", "inet4_range": f.range.to_string() }));
        let mut excl = vec![];
        let mut excl_sfx = vec![];
        for e in &f.exclude {
            match e.strip_prefix("+.") {
                Some(sfx) => excl_sfx.push(sfx.to_string()),
                None => excl.push(e.clone()),
            }
        }
        if let Some(real) = &dns_final {
            let mut ex = json!({ "server": real });
            if !excl.is_empty() {
                ex["domain"] = excl.into();
            }
            if !excl_sfx.is_empty() {
                ex["domain_suffix"] = excl_sfx.into();
            }
            dns_rules.insert(0, ex);
        }
        dns_rules.push(json!({ "query_type": ["A", "AAAA"], "server": "fakeip" }));
    }
    if !servers.is_empty() {
        let mut dns = json!({ "servers": servers, "rules": dns_rules });
        if let Some(f) = &dns_final {
            dns["final"] = f.as_str().into();
            root["route"]["default_domain_resolver"] = f.as_str().into();
        }
        dns["strategy"] = match cfg.dns.strategy {
            runnet_config::Strategy::Ipv4First => "prefer_ipv4",
            runnet_config::Strategy::Ipv6First => "prefer_ipv6",
            runnet_config::Strategy::Ipv4Only => "ipv4_only",
            runnet_config::Strategy::Ipv6Only => "ipv6_only",
        }
        .into();
        root["dns"] = dns;
    }

    // Inbounds.
    let mut inbounds = vec![];
    if let Some(m) = &cfg.general.mixed {
        inbounds
            .push(json!({ "type": "mixed", "tag": "mixed", "listen": m.listen.to_string(), "listen_port": m.port }));
    }
    if let Some(t) = &cfg.tun {
        inbounds.push(json!({
            "type": "tun", "tag": "tun", "address": [t.address.to_string()], "mtu": t.mtu,
            "auto_route": t.auto_route, "strict_route": t.auto_route,
            "route_exclude_address": t.exclude_routes.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
        }));
    }
    root["inbounds"] = inbounds.into();
    if let Some(api) = &cfg.api {
        let mut c = json!({ "external_controller": api.listen.to_string() });
        if let Some(s) = &api.secret {
            c["secret"] = s.as_str().into();
        }
        root["experimental"] = json!({ "clash_api": c });
    }
    serde_json::to_string_pretty(&root).unwrap() + "\n"
}
