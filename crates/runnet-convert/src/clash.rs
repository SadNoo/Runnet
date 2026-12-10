//! Clash / mihomo YAML.

use runnet_config::{
    Behavior, Config, DnsServer, FakeIp, Group, MixedInbound, Node, RuleKind, RuleSetConfig, SelectGroup, TestGroup,
    TlsConfig,
};
use serde_yaml_ng::{Mapping, Value};

use crate::util::{self, first_port};
use crate::{Draft, Error, RuleLine, Warnings, defaults};

// ---------- reading helpers ----------

fn get<'a>(m: &'a Mapping, k: &str) -> Option<&'a Value> {
    m.get(k)
}

fn s(m: &Mapping, k: &str) -> Option<String> {
    match get(m, k)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn b(m: &Mapping, k: &str) -> Option<bool> {
    match get(m, k)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => Some(s == "true"),
        _ => None,
    }
}

fn u(m: &Mapping, k: &str) -> Option<u64> {
    match get(m, k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn list(m: &Mapping, k: &str) -> Vec<String> {
    match get(m, k) {
        Some(Value::Sequence(v)) => v
            .iter()
            .filter_map(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    }
}

// ---------- import ----------

pub fn import(text: &str) -> Result<Draft, Error> {
    let v: Value = serde_yaml_ng::from_str(text).map_err(|e| Error::Parse(e.to_string()))?;
    let root = v.as_mapping().ok_or_else(|| Error::Parse("top level is not a mapping".into()))?;
    let mut d = Draft::new();

    // General.
    let port = u(root, "mixed-port").or_else(|| u(root, "port")).or_else(|| u(root, "socks-port"));
    if let Some(p) = port.and_then(|p| u16::try_from(p).ok()) {
        let listen = if b(root, "allow-lan") == Some(true) {
            s(root, "bind-address").filter(|a| a != "*").and_then(|a| a.parse().ok()).unwrap_or([0, 0, 0, 0].into())
        } else {
            [127, 0, 0, 1].into()
        };
        if u(root, "mixed-port").is_none() && u(root, "port").is_some() && u(root, "socks-port").is_some() {
            d.warn.add("separate http / socks ports merged into one mixed port");
        }
        d.cfg.general.mixed = Some(MixedInbound { listen, port: p });
    }
    if let Some(l) = s(root, "log-level") {
        d.cfg.general.log_level = match l.as_str() {
            "silent" => "error".into(),
            "warning" => "warn".into(),
            o => o.into(),
        };
    }
    if let Some(c) = s(root, "external-controller").filter(|c| !c.is_empty()) {
        let c = if c.starts_with(':') { format!("127.0.0.1{c}") } else { c };
        match c.parse() {
            Ok(listen) => {
                d.cfg.api = Some(runnet_config::Api { listen, secret: s(root, "secret").filter(|s| !s.is_empty()) })
            }
            Err(_) => d.warn.add(format!("external-controller `{c}` is not ip:port; api left out")),
        }
    }
    if let Some(Value::Mapping(t)) = get(root, "tun")
        && b(t, "enable") == Some(true)
    {
        let mut tun: runnet_config::Tun = defaults("{}");
        if let Some(mtu) = u(t, "mtu").and_then(|m| u16::try_from(m).ok()) {
            tun.mtu = mtu;
        }
        tun.auto_route = b(t, "auto-route").unwrap_or(true);
        d.cfg.tun = Some(tun);
    }
    if let Some(Value::Mapping(h)) = get(root, "hosts") {
        hosts(h, &mut d);
    }
    if let Some(Value::Mapping(dns)) = get(root, "dns") {
        import_dns(dns, &mut d);
    }

    // Nodes.
    if let Some(Value::Sequence(ps)) = get(root, "proxies") {
        for p in ps {
            let Some(p) = p.as_mapping() else { continue };
            let name = s(p, "name").unwrap_or_default();
            match proxy(p, &mut d.warn) {
                Ok(Some(n)) => d.cfg.nodes.push(n),
                Ok(None) => {}
                Err(e) => d.warn.add(format!("skipped node `{name}`: {e}")),
            }
        }
    }
    if get(root, "proxy-providers").is_some() {
        d.warn.add("proxy-providers are not supported; import the subscription itself (`runnet convert` takes links)");
    }

    // Groups.
    if let Some(Value::Sequence(gs)) = get(root, "proxy-groups") {
        for g in gs {
            let Some(g) = g.as_mapping() else { continue };
            if let Some(g) = group(g, &mut d.warn) {
                d.cfg.groups.push(g);
            }
        }
    }

    // Rule providers.
    if let Some(Value::Mapping(rp)) = get(root, "rule-providers") {
        for (k, p) in rp {
            let (Some(name), Some(p)) = (k.as_str(), p.as_mapping()) else { continue };
            match provider(p) {
                Ok(rs) => {
                    d.cfg.rule_sets.insert(name.to_string(), rs);
                }
                Err(e) => d.warn.add(format!("skipped rule provider `{name}`: {e}")),
            }
        }
    }

    // Rules.
    for r in list(root, "rules") {
        if let Some(r) = rule(&r, &mut d.warn) {
            d.rules.push(r);
        }
    }
    Ok(d)
}

fn hosts(h: &Mapping, d: &mut Draft) {
    for (k, v) in h {
        let (Some(k), Some(v)) = (k.as_str(), v.as_str()) else { continue };
        match v.parse() {
            Ok(ip) if !k.contains('*') && !k.starts_with("+.") => {
                d.cfg.dns.hosts.insert(k.to_string(), ip);
            }
            _ => d.warn.add("skipped hosts entries that are not exact domain → IP"),
        }
    }
}

/// Clash DNS address → ours (`https://`, `tls://`, `tcp://`, `udp://`, bare).
fn dns_address(a: &str) -> Option<String> {
    let a = a.split('#').next()?.trim();
    if a == "system" || a.starts_with("dhcp://") {
        return Some("system".into());
    }
    let (scheme, _) = a.split_once("://").unwrap_or(("udp", a));
    matches!(scheme, "udp" | "tcp" | "tls" | "https").then(|| a.to_string())
}

fn import_dns(dns: &Mapping, d: &mut Draft) {
    if b(dns, "enable") == Some(false) {
        return;
    }
    // default-nameserver: plain IP servers that resolve the others' hostnames.
    let boot: Vec<String> = list(dns, "default-nameserver").iter().filter_map(|a| dns_address(a)).collect();
    let mut servers: Vec<DnsServer> = vec![];
    let add = |addr: &str, w: &mut Warnings, servers: &mut Vec<DnsServer>| -> Option<String> {
        let Some(a) = dns_address(addr) else {
            w.add(format!("skipped DNS server `{addr}` (unsupported scheme)"));
            return None;
        };
        if let Some(s) = servers.iter().find(|s| s.address == a) {
            return Some(s.name.clone());
        }
        let name = format!("dns{}", servers.len() + 1);
        servers.push(crate::server(&name, &a, None));
        Some(name)
    };
    let main: Vec<String> = list(dns, "nameserver").iter().filter_map(|a| add(a, &mut d.warn, &mut servers)).collect();
    if !list(dns, "fallback").is_empty() {
        d.warn.add("dns fallback servers are not supported; using nameserver only");
    }
    if let Some(Value::Mapping(policy)) = get(dns, "nameserver-policy") {
        for (k, v) in policy {
            let Some(k) = k.as_str() else { continue };
            let addrs = match v {
                Value::String(s) => vec![s.clone()],
                Value::Sequence(_) => {
                    let mut m = Mapping::new();
                    m.insert("x".into(), v.clone());
                    list(&m, "x")
                }
                _ => vec![],
            };
            let Some(target) = addrs.first().and_then(|a| add(a, &mut d.warn, &mut servers)) else { continue };
            for pat in k.split(',') {
                let pat = pat.trim();
                let rule = if let Some(sfx) = pat.strip_prefix("+.") {
                    format!("DOMAIN-SUFFIX,{sfx},{target}")
                } else if pat.contains(':') || pat.contains('*') {
                    d.warn.add(format!("skipped nameserver-policy `{pat}` (geosite / rule-set / wildcards)"));
                    continue;
                } else {
                    format!("DOMAIN,{pat},{target}")
                };
                d.cfg.dns.rules.push(rule);
            }
        }
    }
    if !d.cfg.dns.rules.is_empty()
        && let Some(m) = main.first()
    {
        d.cfg.dns.rules.push(format!("FINAL,{m}"));
    }
    // Hostname servers need a bootstrap with an IP address.
    let needs_boot = servers.iter().any(|s| needs_bootstrap(&s.address));
    if needs_boot {
        let boot_addr = boot.iter().find(|a| !needs_bootstrap(a)).cloned().unwrap_or_else(|| {
            d.warn.add("DNS servers use hostnames but no IP default-nameserver; bootstrap set to 223.5.5.5");
            "223.5.5.5".into()
        });
        let name = match servers.iter().find(|s| s.address == boot_addr) {
            Some(s) => s.name.clone(),
            None => {
                servers.push(crate::server("bootstrap", &boot_addr, None));
                "bootstrap".into()
            }
        };
        for s in servers.iter_mut().filter(|s| needs_bootstrap(&s.address)) {
            s.bootstrap = Some(name.clone());
        }
    }
    d.cfg.dns.servers = servers;
    if s(dns, "enhanced-mode").as_deref() == Some("fake-ip") {
        let mut f: FakeIp = defaults("{}");
        if let Some(r) = s(dns, "fake-ip-range").and_then(|r| r.parse::<ipnet::Ipv4Net>().ok()).map(|r| r.trunc()) {
            f.range = r;
        }
        let filter = list(dns, "fake-ip-filter");
        for p in filter {
            let p = p.strip_prefix("*.").map(|x| format!("+.{x}")).unwrap_or(p);
            if p.contains(':') || p.contains('*') {
                d.warn.add("skipped fake-ip-filter entries with geosite / wildcards");
                continue;
            }
            if !f.exclude.contains(&p) {
                f.exclude.push(p);
            }
        }
        d.cfg.dns.fake_ip = Some(f);
    }
}

fn needs_bootstrap(addr: &str) -> bool {
    runnet_config::Upstream::parse(addr).ok().and_then(|u| u.endpoint().map(|e| e.ip().is_none())).unwrap_or(false)
}

fn tls(p: &Mapping, sni_key: &str) -> TlsConfig {
    TlsConfig {
        sni: s(p, sni_key).or_else(|| s(p, "sni")).filter(|s| !s.is_empty()),
        alpn: list(p, "alpn"),
        insecure: b(p, "skip-cert-verify").unwrap_or(false),
        ca: None,
    }
}

/// `Ok(None)` for built-in pseudo proxies (`direct`).
fn proxy(p: &Mapping, w: &mut Warnings) -> Result<Option<Node>, String> {
    let ty = s(p, "type").unwrap_or_default().to_ascii_lowercase();
    let name = s(p, "name").ok_or("missing name")?;
    let server = s(p, "server").ok_or("missing server")?;
    let mut hopping = false;
    let port_s = s(p, "port").or_else(|| s(p, "ports")).ok_or("missing port")?;
    let port = first_port(&port_s, &mut hopping).ok_or("bad port")?;
    if s(p, "ports").is_some() || s(p, "port-range").is_some() {
        hopping = true;
    }
    let udp = b(p, "udp").unwrap_or(true);
    let node = match ty.as_str() {
        "ss" => {
            if get(p, "plugin").is_some() {
                return Err("ss plugins are not supported".into());
            }
            let method = s(p, "cipher").ok_or("missing cipher")?;
            if !util::SS_METHODS.contains(&method.to_ascii_lowercase().as_str()) {
                return Err(format!("cipher `{method}` is not supported"));
            }
            Node::Ss(util::ss(&name, &server, port, &method, &s(p, "password").unwrap_or_default(), udp))
        }
        "vless" => {
            let net = s(p, "network").unwrap_or_else(|| "tcp".into());
            if net != "tcp" {
                return Err(format!("transport `{net}` is not supported"));
            }
            if s(p, "encryption").is_some_and(|e| !e.is_empty() && e != "none") {
                return Err("vless encryption is not supported".into());
            }
            let mut v = util::vless(&name, &server, port, &s(p, "uuid").ok_or("missing uuid")?);
            v.udp = udp;
            v.flow = s(p, "flow").filter(|f| !f.is_empty());
            if let Some(Value::Mapping(r)) = get(p, "reality-opts") {
                v.reality = Some(util::reality(
                    &s(r, "public-key").ok_or("reality-opts without public-key")?,
                    &s(r, "short-id").unwrap_or_default(),
                ));
                v.tls = Some(TlsConfig { sni: tls(p, "servername").sni, ..Default::default() });
            } else if b(p, "tls") == Some(true) {
                v.tls = Some(tls(p, "servername"));
            }
            Node::Vless(v)
        }
        "anytls" => {
            let mut a = util::anytls(&name, &server, port, &s(p, "password").ok_or("missing password")?);
            a.tls = tls(p, "sni");
            a.udp = udp;
            if let Some(t) = u(p, "idle-session-timeout") {
                a.idle_session_timeout = t;
            }
            Node::Anytls(a)
        }
        "hysteria2" | "hy2" => {
            let mut h =
                util::hysteria2(&name, &server, port, &s(p, "password").or_else(|| s(p, "auth")).unwrap_or_default());
            h.tls = tls(p, "sni");
            if let Some(o) = s(p, "obfs").filter(|o| !o.is_empty()) {
                if o != "salamander" {
                    return Err(format!("obfs `{o}` is not supported"));
                }
                h.obfs = Some(o);
                h.obfs_password = s(p, "obfs-password");
            }
            h.up = s(p, "up").and_then(|x| util::parse_mbps(&x));
            h.down = s(p, "down").and_then(|x| util::parse_mbps(&x));
            let spec = s(p, "ports").or_else(|| s(p, "port").filter(|p| util::is_multi(p)));
            if let Some(spec) = spec {
                h.ports = Some(util::norm_ports(&spec).ok_or_else(|| format!("bad ports `{spec}`"))?);
                h.hop_interval = u(p, "hop-interval").map(|i| i.max(5));
                hopping = false;
            }
            Node::Hysteria2(h)
        }
        "mieru" => {
            let t = s(p, "transport").unwrap_or_else(|| "TCP".into());
            if !t.eq_ignore_ascii_case("tcp") && !t.eq_ignore_ascii_case("udp") {
                return Err(format!("mieru transport `{t}` is not supported (TCP or UDP)"));
            }
            let mut m = util::mieru(
                &name,
                &server,
                port,
                &s(p, "username").ok_or("missing username")?,
                &s(p, "password").ok_or("missing password")?,
            );
            m.udp = udp;
            m.transport = t.to_ascii_lowercase();
            Node::Mieru(m)
        }
        "direct" => return Ok(None),
        other => return Err(format!("type `{other}` is not supported")),
    };
    if hopping {
        w.add(format!("node `{name}`: port ranges only work for hysteria2; using port {port}"));
    }
    Ok(Some(node))
}

fn group(g: &Mapping, w: &mut Warnings) -> Option<Group> {
    let name = s(g, "name")?;
    let ty = s(g, "type").unwrap_or_default();
    let members = list(g, "proxies");
    if get(g, "use").is_some() || b(g, "include-all") == Some(true) || b(g, "include-all-proxies") == Some(true) {
        w.add(format!("group `{name}`: provider / include-all members are not supported"));
    }
    if get(g, "filter").is_some() {
        w.add(format!("group `{name}`: filter is not supported"));
    }
    let test = |members: Vec<String>| TestGroup {
        name: name.clone(),
        members,
        url: s(g, "url").unwrap_or_else(|| runnet_config::DEFAULT_TEST_URL.into()),
        interval: u(g, "interval").unwrap_or(300).max(10),
        timeout: u(g, "timeout").unwrap_or(5000),
        tolerance: u(g, "tolerance").unwrap_or(50),
    };
    Some(match ty.as_str() {
        "select" => Group::Select(SelectGroup { name, members }),
        "url-test" => Group::UrlTest(test(members)),
        "fallback" => Group::Fallback(test(members)),
        "load-balance" => {
            w.add(format!("group `{name}`: load-balance imported as url-test"));
            Group::UrlTest(test(members))
        }
        other => {
            w.add(format!("skipped group `{name}`: type `{other}` is not supported"));
            return None;
        }
    })
}

fn provider(p: &Mapping) -> Result<RuleSetConfig, String> {
    let behavior = match s(p, "behavior").as_deref() {
        Some("domain") => Behavior::Domain,
        Some("ipcidr") => Behavior::Ipcidr,
        _ => Behavior::Classical,
    };
    if s(p, "format").as_deref() == Some("mrs") {
        return Err("mrs (binary) format is not supported".into());
    }
    let mut rs: RuleSetConfig = defaults("{}");
    rs.behavior = behavior;
    match s(p, "type").as_deref() {
        Some("http") => rs.url = Some(s(p, "url").ok_or("missing url")?),
        Some("file") => rs.path = Some(s(p, "path").ok_or("missing path")?),
        Some("inline") => return Err("inline providers are not supported".into()),
        t => return Err(format!("type `{}` is not supported", t.unwrap_or(""))),
    }
    if let Some(i) = u(p, "interval").filter(|i| *i > 0) {
        rs.interval = i;
    }
    if let Some(via) = s(p, "proxy") {
        rs.via = via;
    }
    Ok(rs)
}

fn rule(line: &str, w: &mut Warnings) -> Option<RuleLine> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    let ty = parts.first()?.to_ascii_uppercase();
    if ty == "MATCH" || ty == "FINAL" {
        return Some(RuleLine::final_(parts.get(1)?));
    }
    if parts.len() < 3 {
        w.add(format!("skipped malformed rule `{line}`"));
        return None;
    }
    let no_resolve = parts[3..].iter().any(|o| o.eq_ignore_ascii_case("no-resolve"));
    // Unsupported types are reported (and dropped) in `Draft::finish`.
    Some(RuleLine::new(&ty, parts[1], parts[2], no_resolve))
}

// ---------- export ----------

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Mapping::new();
    for (k, v) in pairs {
        if !v.is_null() {
            m.insert(k.into(), v);
        }
    }
    Value::Mapping(m)
}

fn strs(v: &[String]) -> Value {
    Value::Sequence(v.iter().map(|s| Value::from(s.as_str())).collect())
}

fn opt(s: &Option<String>) -> Value {
    s.as_deref().map(Value::from).unwrap_or(Value::Null)
}

fn tls_fields(t: &TlsConfig, sni_key: &'static str, out: &mut Vec<(&'static str, Value)>) {
    out.push((sni_key, opt(&t.sni)));
    if !t.alpn.is_empty() {
        out.push(("alpn", strs(&t.alpn)));
    }
    if t.insecure {
        out.push(("skip-cert-verify", true.into()));
    }
}

fn export_node(n: &Node) -> Value {
    let mut f: Vec<(&str, Value)> = vec![("name", n.name().into())];
    match n {
        Node::Ss(x) => {
            f.extend([
                ("type", "ss".into()),
                ("server", x.server.as_str().into()),
                ("port", x.port.into()),
                ("cipher", x.method.as_str().into()),
                ("password", x.password.as_str().into()),
                ("udp", x.udp.into()),
            ]);
        }
        Node::Vless(x) => {
            f.extend([
                ("type", "vless".into()),
                ("server", x.server.as_str().into()),
                ("port", x.port.into()),
                ("uuid", x.uuid.as_str().into()),
                ("network", "tcp".into()),
                ("udp", x.udp.into()),
            ]);
            if let Some(flow) = x.flow.as_ref().filter(|f| !f.is_empty()) {
                f.push(("flow", flow.as_str().into()));
            }
            if let Some(r) = &x.reality {
                f.push(("tls", true.into()));
                f.push(("servername", opt(&x.tls.as_ref().and_then(|t| t.sni.clone()))));
                f.push(("client-fingerprint", "chrome".into()));
                f.push((
                    "reality-opts",
                    map(vec![("public-key", r.public_key.as_str().into()), ("short-id", r.short_id.as_str().into())]),
                ));
            } else if let Some(t) = &x.tls {
                f.push(("tls", true.into()));
                tls_fields(t, "servername", &mut f);
            }
        }
        Node::Anytls(x) => {
            f.extend([
                ("type", "anytls".into()),
                ("server", x.server.as_str().into()),
                ("port", x.port.into()),
                ("password", x.password.as_str().into()),
                ("udp", x.udp.into()),
                ("idle-session-timeout", x.idle_session_timeout.into()),
            ]);
            tls_fields(&x.tls, "sni", &mut f);
        }
        Node::Hysteria2(x) => {
            f.extend([
                ("type", "hysteria2".into()),
                ("server", x.server.as_str().into()),
                ("port", x.port.into()),
                ("password", x.password.as_str().into()),
            ]);
            tls_fields(&x.tls, "sni", &mut f);
            if let Some(o) = &x.obfs {
                f.push(("obfs", o.as_str().into()));
                f.push(("obfs-password", opt(&x.obfs_password)));
            }
            if let Some(up) = x.up {
                f.push(("up", format!("{up} Mbps").into()));
            }
            if let Some(down) = x.down {
                f.push(("down", format!("{down} Mbps").into()));
            }
            if let Some(p) = &x.ports {
                f.push(("ports", p.as_str().into()));
                if let Some(i) = x.hop_interval {
                    f.push(("hop-interval", i.into()));
                }
            }
        }
        Node::Mieru(x) => {
            f.extend([
                ("type", "mieru".into()),
                ("server", x.server.as_str().into()),
                ("port", x.port.into()),
                ("transport", x.transport.to_ascii_uppercase().into()),
                ("username", x.username.as_str().into()),
                ("password", x.password.as_str().into()),
                ("udp", x.udp.into()),
            ]);
        }
    }
    map(f)
}

fn export_group(g: &Group) -> Value {
    match g {
        Group::Select(x) => {
            map(vec![("name", x.name.as_str().into()), ("type", "select".into()), ("proxies", strs(&x.members))])
        }
        Group::UrlTest(x) | Group::Fallback(x) => {
            let ty = if matches!(g, Group::UrlTest(_)) { "url-test" } else { "fallback" };
            let mut f = vec![
                ("name", x.name.as_str().into()),
                ("type", ty.into()),
                ("proxies", strs(&x.members)),
                ("url", x.url.as_str().into()),
                ("interval", x.interval.into()),
                ("timeout", x.timeout.into()),
            ];
            if ty == "url-test" {
                f.push(("tolerance", x.tolerance.into()));
            }
            map(f)
        }
    }
}

pub fn export(cfg: &Config, w: &mut Warnings) -> String {
    let mut top: Vec<(&str, Value)> = vec![];
    if let Some(m) = &cfg.general.mixed {
        top.push(("mixed-port", m.port.into()));
        let lan = !m.listen.is_loopback();
        top.push(("allow-lan", lan.into()));
        if lan && !m.listen.is_unspecified() {
            top.push(("bind-address", m.listen.to_string().into()));
        }
    }
    top.push(("mode", "rule".into()));
    let level = match cfg.general.log_level.as_str() {
        "warn" => "warning",
        "trace" => "debug",
        o => o,
    };
    top.push(("log-level", level.into()));
    if let Some(api) = &cfg.api {
        top.push(("external-controller", api.listen.to_string().into()));
        top.push(("secret", opt(&api.secret)));
    }
    if let Some(t) = &cfg.tun {
        top.push((
            "tun",
            map(vec![
                ("enable", true.into()),
                ("stack", "mixed".into()),
                ("mtu", t.mtu.into()),
                ("auto-route", t.auto_route.into()),
                ("auto-detect-interface", true.into()),
                ("dns-hijack", strs(&["any:53".to_string()])),
            ]),
        ));
    }
    if let Some(dns) = export_dns(cfg, w) {
        top.push(("dns", dns));
    }
    if !cfg.dns.hosts.is_empty() {
        let mut h = Mapping::new();
        for (k, v) in &cfg.dns.hosts {
            h.insert(k.as_str().into(), v.to_string().into());
        }
        top.push(("hosts", Value::Mapping(h)));
    }
    top.push(("proxies", Value::Sequence(cfg.nodes.iter().map(export_node).collect())));
    top.push(("proxy-groups", Value::Sequence(cfg.groups.iter().map(export_group).collect())));
    if !cfg.rule_sets.is_empty() {
        let mut rp = Mapping::new();
        for (name, rs) in &cfg.rule_sets {
            if crate::is_srs(rs) {
                w.add(format!("dropped rule set `{name}`: Clash / mihomo cannot read sing-box .srs files"));
                continue;
            }
            let behavior = match rs.behavior {
                Behavior::Classical => "classical",
                Behavior::Domain => "domain",
                Behavior::Ipcidr => "ipcidr",
            };
            let src = rs.url.as_deref().or(rs.path.as_deref()).unwrap_or("");
            let format = if src.ends_with(".yaml") || src.ends_with(".yml") { "yaml" } else { "text" };
            let mut f = vec![("behavior", behavior.into()), ("format", format.into())];
            match (&rs.url, &rs.path) {
                (Some(u), _) => {
                    f.insert(0, ("type", "http".into()));
                    f.push(("url", u.as_str().into()));
                    f.push((
                        "path",
                        format!("./ruleset/{name}.{}", if format == "yaml" { "yaml" } else { "txt" }).into(),
                    ));
                    f.push(("interval", rs.interval.into()));
                    if rs.via != "DIRECT" {
                        f.push(("proxy", rs.via.as_str().into()));
                    }
                }
                (None, Some(p)) => {
                    f.insert(0, ("type", "file".into()));
                    f.push(("path", p.as_str().into()));
                }
                _ => {}
            }
            rp.insert(name.as_str().into(), map(f));
        }
        if !rp.is_empty() {
            top.push(("rule-providers", Value::Mapping(rp)));
        }
    }
    let srs_sets: Vec<&String> = cfg.rule_sets.iter().filter(|(_, rs)| crate::is_srs(rs)).map(|(n, _)| n).collect();
    let rules: Vec<String> = cfg
        .rules
        .iter()
        .filter(|r| match runnet_config::Rule::parse(r).map(|r| r.kind) {
            Ok(runnet_config::RuleKind::RuleSet { name, .. }) => !srs_sets.contains(&&name),
            _ => true,
        })
        .map(|r| match r.split_once(',') {
            Some((t, rest)) if t.eq_ignore_ascii_case("FINAL") => format!("MATCH,{rest}"),
            _ => r.clone(),
        })
        .collect();
    top.push(("rules", strs(&rules)));
    let body = serde_yaml_ng::to_string(&map(top)).unwrap();
    format!("# converted from runnet by `runnet convert`\n{body}")
}

fn export_dns(cfg: &Config, w: &mut Warnings) -> Option<Value> {
    let dns = &cfg.dns;
    if dns.servers.is_empty() && dns.fake_ip.is_none() {
        return None;
    }
    let addr = |name: &str| dns.servers.iter().find(|s| s.name == name).map(|s| s.address.clone());
    // FINAL target (or the first server) answers everything else.
    let final_name = dns
        .rules
        .iter()
        .find_map(|r| r.strip_prefix("FINAL,").map(str::to_string))
        .or_else(|| dns.servers.first().map(|s| s.name.clone()));
    let mut nameserver = vec![];
    if let Some(a) = final_name.as_deref().and_then(addr) {
        nameserver.push(a);
    }
    let used_as_boot: Vec<&str> = dns.servers.iter().filter_map(|s| s.bootstrap.as_deref()).collect();
    let boot: Vec<String> = used_as_boot.iter().filter_map(|b| addr(b)).collect();
    let mut policy = Mapping::new();
    for r in &dns.rules {
        let Ok(rule) = runnet_config::Rule::parse(r) else { continue };
        let Some(a) = addr(&rule.target) else { continue };
        let key = match rule.kind {
            RuleKind::Domain(d) => d,
            RuleKind::DomainSuffix(d) => format!("+.{d}"),
            RuleKind::Final => continue,
            _ => {
                w.add("dns rules other than DOMAIN / DOMAIN-SUFFIX were left out");
                continue;
            }
        };
        policy.insert(key.into(), a.into());
    }
    if dns.servers.iter().any(|s| s.sni.is_some()) {
        w.add("DNS server `sni` has no Clash equivalent; left out");
    }
    let mut f = vec![("enable", true.into()), ("ipv6", (dns.strategy != runnet_config::Strategy::Ipv4Only).into())];
    if !boot.is_empty() {
        f.push(("default-nameserver", strs(&boot)));
    }
    if let Some(fake) = &dns.fake_ip {
        f.push(("enhanced-mode", "fake-ip".into()));
        f.push(("fake-ip-range", fake.range.to_string().into()));
        f.push(("fake-ip-filter", strs(&fake.exclude)));
    }
    if !nameserver.is_empty() {
        f.push(("nameserver", strs(&nameserver)));
    }
    if !policy.is_empty() {
        f.push(("nameserver-policy", Value::Mapping(policy)));
    }
    Some(map(f))
}
