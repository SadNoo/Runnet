//! Share links: `ss://` (SIP002 and the legacy all-base64 form),
//! `vless://`, `hysteria2://` / `hy2://`, `anytls://`. A subscription body
//! is either such lines or their base64 encoding.

use std::collections::HashMap;

use runnet_config::{Config, Group, Node, SelectGroup, TlsConfig};

use crate::util::{self, b64_decode, pct_decode, pct_encode};
use crate::{Draft, Error, Warnings};

const SCHEMES: [&str; 13] = [
    "ss://",
    "ssr://",
    "vless://",
    "vmess://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "hysteria://",
    "anytls://",
    "tuic://",
    "socks://",
    "socks5://",
    "wireguard://",
];

fn is_link(l: &str) -> bool {
    let l = l.trim().to_ascii_lowercase();
    SCHEMES.iter().any(|s| l.starts_with(s))
}

fn decoded_body(text: &str) -> Option<String> {
    let t = text.trim();
    if t.contains("://") {
        return None;
    }
    let b = b64_decode(t)?;
    let s = String::from_utf8(b).ok()?;
    s.lines().any(is_link).then_some(s)
}

pub fn looks_like_links(text: &str) -> bool {
    text.lines().any(is_link) || decoded_body(text).is_some()
}

pub fn import(text: &str) -> Result<Draft, Error> {
    let body = decoded_body(text).unwrap_or_else(|| text.to_string());
    let mut d = Draft::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match parse(line) {
            Ok(Some(node)) => d.cfg.nodes.push(node),
            Ok(None) => {
                let scheme = line.split("://").next().unwrap_or(line);
                d.warn.add(format!("skipped unsupported {scheme}:// link"));
            }
            Err(e) => d.warn.add(format!("skipped bad link: {e}")),
        }
    }
    if d.cfg.nodes.is_empty() {
        return Err(Error::Empty);
    }
    // A selector over everything, as a ready-to-use default.
    let members = d.cfg.nodes.iter().map(|n| n.name().to_string()).collect();
    d.cfg.groups.push(Group::Select(SelectGroup { name: "Proxy".into(), members }));
    Ok(d)
}

/// The pieces of `scheme://userinfo@host:port/path?query#fragment`.
struct Url<'a> {
    scheme: String,
    user: Option<&'a str>,
    host: String,
    port: Option<u16>,
    /// The port part when it lists several (`443,20000-30000`).
    ports: Option<String>,
    query: HashMap<String, String>,
    name: String,
    rest: &'a str,
}

fn split(link: &str) -> Result<Url<'_>, String> {
    let (scheme, rest) = link.split_once("://").ok_or("no scheme")?;
    let (rest, frag) = match rest.split_once('#') {
        Some((r, f)) => (r, pct_decode(f)),
        None => (rest, String::new()),
    };
    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, q),
        None => (rest, ""),
    };
    let main = main.trim_end_matches('/');
    let (user, hostport) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };
    let hostport = hostport.split('/').next().unwrap_or(hostport);
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or("bad IPv6 host")?;
        (h.to_string(), p.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (hostport.to_string(), None),
        }
    };
    let (port, ports) = match port {
        Some(p) if util::is_multi(p) => {
            let norm = util::norm_ports(p).ok_or_else(|| format!("bad port `{p}`"))?;
            let first = runnet_config::parse_ports(&norm).map_err(|e| e.to_string())?[0].0;
            (Some(first), Some(norm))
        }
        Some(p) => (Some(p.parse::<u16>().map_err(|_| format!("bad port `{p}`"))?), None),
        None => (None, None),
    };
    let query = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct_decode(k), pct_decode(&v.replace('+', " ")))
        })
        .collect();
    Ok(Url { scheme: scheme.to_ascii_lowercase(), user, host: pct_decode(&host), port, ports, query, name: frag, rest })
}

fn tls_from(q: &HashMap<String, String>) -> TlsConfig {
    let truthy = |k: &str| q.get(k).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    TlsConfig {
        sni: q.get("sni").or(q.get("peer")).filter(|s| !s.is_empty()).cloned(),
        alpn: q.get("alpn").map(|a| a.split(',').map(str::trim).map(String::from).collect()).unwrap_or_default(),
        insecure: truthy("insecure") || truthy("allowInsecure") || truthy("allow_insecure"),
        ca: None,
    }
}

/// `Ok(None)`: a link of a protocol we do not support.
pub fn parse(link: &str) -> Result<Option<Node>, String> {
    let u = split(link)?;
    let name = |u: &Url| if u.name.is_empty() { format!("{}:{}", u.host, u.port.unwrap_or(0)) } else { u.name.clone() };
    let need_port = |u: &Url| u.port.ok_or_else(|| "missing port".to_string());
    Ok(Some(match u.scheme.as_str() {
        "ss" => {
            if u.query.contains_key("plugin") {
                return Err("ss plugins (obfs / v2ray-plugin) are not supported".into());
            }
            let (method, password, host, port) = match u.user {
                Some(user) => {
                    // SIP002: base64url(method:password) or percent-encoded.
                    let creds = b64_decode(user)
                        .and_then(|b| String::from_utf8(b).ok())
                        .filter(|s| s.contains(':'))
                        .unwrap_or_else(|| pct_decode(user));
                    let (m, p) = creds.split_once(':').ok_or("ss: missing method:password")?;
                    (m.to_string(), p.to_string(), u.host.clone(), need_port(&u)?)
                }
                None => {
                    // Legacy: base64(method:password@host:port).
                    let main = u.rest.split(['?', '#']).next().unwrap_or("");
                    let plain = b64_decode(main).and_then(|b| String::from_utf8(b).ok()).ok_or("ss: bad base64")?;
                    let (creds, hp) = plain.rsplit_once('@').ok_or("ss: missing @")?;
                    let (m, p) = creds.split_once(':').ok_or("ss: missing method:password")?;
                    let (h, port) = hp.rsplit_once(':').ok_or("ss: missing port")?;
                    let port = port.parse().map_err(|_| "ss: bad port")?;
                    (m.into(), p.into(), h.trim_matches(['[', ']']).into(), port)
                }
            };
            if !util::SS_METHODS.contains(&method.to_ascii_lowercase().as_str()) {
                return Err(format!("ss cipher `{method}` is not supported"));
            }
            let n = if u.name.is_empty() { format!("{host}:{port}") } else { u.name.clone() };
            Node::Ss(util::ss(&n, &host, port, &method, &password, true))
        }
        "vless" => {
            let uuid = pct_decode(u.user.ok_or("vless: missing uuid")?);
            let q = &u.query;
            let net = q.get("type").map(String::as_str).unwrap_or("tcp");
            if net != "tcp" && net != "raw" {
                return Err(format!("vless transport `{net}` is not supported"));
            }
            if q.get("encryption").is_some_and(|e| e != "none" && !e.is_empty()) {
                return Err("vless encryption is not supported".into());
            }
            let mut v = util::vless(&name(&u), &u.host, need_port(&u)?, &uuid);
            match q.get("security").map(String::as_str).unwrap_or("none") {
                "tls" => v.tls = Some(tls_from(q)),
                "reality" => {
                    let pbk = q.get("pbk").ok_or("vless reality: missing pbk")?;
                    v.reality = Some(util::reality(pbk, q.get("sid").map(String::as_str).unwrap_or("")));
                    v.tls = Some(TlsConfig { sni: tls_from(q).sni, ..Default::default() });
                }
                "none" | "" => {}
                s => return Err(format!("vless security `{s}` is not supported")),
            }
            if let Some(flow) = q.get("flow").filter(|f| !f.is_empty()) {
                v.flow = Some(flow.clone());
            }
            Node::Vless(v)
        }
        "hysteria2" | "hy2" => {
            let password = pct_decode(u.user.unwrap_or(""));
            let q = &u.query;
            let mut h = util::hysteria2(&name(&u), &u.host, u.port.unwrap_or(443), &password);
            h.tls = tls_from(q);
            if let Some(o) = q.get("obfs").filter(|o| !o.is_empty()) {
                if o != "salamander" {
                    return Err(format!("hysteria2 obfs `{o}` is not supported"));
                }
                h.obfs = Some("salamander".into());
                h.obfs_password = q.get("obfs-password").cloned();
            }
            // Several ports in the authority (official form) or `mport=`.
            if let Some(p) = u.ports.clone().or_else(|| q.get("mport").and_then(|m| util::norm_ports(m))) {
                h.ports = Some(p);
            }
            Node::Hysteria2(h)
        }
        "anytls" => {
            let password = pct_decode(u.user.ok_or("anytls: missing password")?);
            let mut a = util::anytls(&name(&u), &u.host, need_port(&u)?, &password);
            a.tls = tls_from(&u.query);
            Node::Anytls(a)
        }
        _ => return Ok(None),
    }))
}

pub fn export(cfg: &Config, w: &mut Warnings) -> String {
    let mut out = String::new();
    for node in &cfg.nodes {
        if let Node::Hysteria2(h) = node
            && h.ports.is_some()
            && h.hop_interval.is_some()
        {
            w.add(format!("node `{}`: links have no hop interval; the default (30 s) applies", h.name));
        }
        match link(node) {
            Some(l) => {
                out.push_str(&l);
                out.push('\n');
            }
            None => w.add(format!("{} nodes have no share link format; skipped", kind(node))),
        }
    }
    let rest = cfg.groups.len() + cfg.rules.len();
    if rest > 0 {
        w.add("share links carry nodes only; groups, rules and DNS were left out");
    }
    out
}

fn kind(n: &Node) -> &'static str {
    match n {
        Node::Ss(_) => "ss",
        Node::Mieru(_) => "mieru",
        Node::Vless(_) => "vless",
        Node::Anytls(_) => "anytls",
        Node::Hysteria2(_) => "hysteria2",
    }
}

fn host(h: &str) -> String {
    if h.contains(':') { format!("[{h}]") } else { h.to_string() }
}

fn tls_query(t: &TlsConfig, q: &mut Vec<(String, String)>) {
    if let Some(s) = &t.sni {
        q.push(("sni".into(), s.clone()));
    }
    if !t.alpn.is_empty() {
        q.push(("alpn".into(), t.alpn.join(",")));
    }
    if t.insecure {
        q.push(("insecure".into(), "1".into()));
    }
}

fn finish(scheme: &str, user: &str, server: &str, port: u16, q: Vec<(String, String)>, name: &str) -> String {
    finish_port(scheme, user, server, &port.to_string(), q, name)
}

fn finish_port(scheme: &str, user: &str, server: &str, port: &str, q: Vec<(String, String)>, name: &str) -> String {
    let query: Vec<String> = q.iter().map(|(k, v)| format!("{k}={}", pct_encode(v))).collect();
    let qs = if query.is_empty() { String::new() } else { format!("?{}", query.join("&")) };
    let path = if scheme == "vless" || scheme == "ss" { "" } else { "/" };
    format!("{scheme}://{user}@{}:{port}{path}{qs}#{}", host(server), pct_encode(name))
}

pub fn link(node: &Node) -> Option<String> {
    Some(match node {
        Node::Ss(s) => {
            let user = if s.method.starts_with("2022-") {
                format!("{}:{}", pct_encode(&s.method), pct_encode(&s.password))
            } else {
                util::b64url_encode(format!("{}:{}", s.method, s.password).as_bytes())
            };
            finish("ss", &user, &s.server, s.port, vec![], &s.name)
        }
        Node::Vless(v) => {
            let mut q = vec![("encryption".into(), "none".into()), ("type".into(), "tcp".into())];
            if let Some(r) = &v.reality {
                q.push(("security".into(), "reality".into()));
                q.push(("pbk".into(), r.public_key.clone()));
                q.push(("sid".into(), r.short_id.clone()));
                q.push(("fp".into(), "chrome".into()));
                if let Some(s) = v.tls.as_ref().and_then(|t| t.sni.clone()) {
                    q.push(("sni".into(), s));
                }
            } else if let Some(t) = &v.tls {
                q.push(("security".into(), "tls".into()));
                tls_query(t, &mut q);
            }
            if let Some(f) = v.flow.as_ref().filter(|f| !f.is_empty()) {
                q.push(("flow".into(), f.clone()));
            }
            finish("vless", &v.uuid, &v.server, v.port, q, &v.name)
        }
        Node::Hysteria2(h) => {
            let mut q = vec![];
            tls_query(&h.tls, &mut q);
            if let Some(o) = &h.obfs {
                q.push(("obfs".into(), o.clone()));
                q.push(("obfs-password".into(), h.obfs_password.clone().unwrap_or_default()));
            }
            // Official URI form: the port list replaces the port.
            let port = h.ports.clone().unwrap_or_else(|| h.port.to_string());
            finish_port("hysteria2", &pct_encode(&h.password), &h.server, &port, q, &h.name)
        }
        Node::Anytls(a) => {
            let mut q = vec![];
            tls_query(&a.tls, &mut q);
            finish("anytls", &pct_encode(&a.password), &a.server, a.port, q, &a.name)
        }
        Node::Mieru(_) => return None,
    })
}
