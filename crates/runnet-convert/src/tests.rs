//! Conversion tests: each importer, each exporter, round trips.

use runnet_config::{Config, Group, Node};

use crate::*;

const CLASH: &str = include_str!("../fixtures/clash.yaml");
const SURGE: &str = include_str!("../fixtures/surge.conf");
const SING_BOX: &str = include_str!("../fixtures/sing-box.json");
const LINKS: &str = include_str!("../fixtures/links.txt");

fn names(cfg: &Config) -> Vec<&str> {
    cfg.nodes.iter().map(Node::name).collect()
}

fn group<'a>(cfg: &'a Config, name: &str) -> &'a Group {
    cfg.groups.iter().find(|g| g.name() == name).unwrap_or_else(|| panic!("group {name}"))
}

fn has_warning(w: &[String], needle: &str) -> bool {
    w.iter().any(|x| x.contains(needle))
}

#[test]
fn detects_formats() {
    assert_eq!(detect(CLASH), Some(Format::Clash));
    assert_eq!(detect(SURGE), Some(Format::Surge));
    assert_eq!(detect(SING_BOX), Some(Format::SingBox));
    assert_eq!(detect(LINKS), Some(Format::Links));
    let b64 = crate::util::b64url_encode(LINKS.as_bytes());
    assert_eq!(detect(&b64), Some(Format::Links));
    assert_eq!(detect(include_str!("../../../config/example.yaml")), Some(Format::Runnet));
}

#[test]
fn clash_import() {
    let r = import(CLASH, None).unwrap();
    let (c, w) = (&r.value, &r.warnings);
    assert_eq!(names(c), ["HK 01", "HK 02， backup", "US reality", "JP anytls", "SG hy2", "TW mieru"]);
    let Node::Vless(v) = &c.nodes[2] else { panic!() };
    assert_eq!(v.flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(v.reality.as_ref().unwrap().short_id, "0123abcd");
    assert_eq!(v.tls.as_ref().unwrap().sni.as_deref(), Some("www.example.com"));
    let Node::Hysteria2(h) = &c.nodes[4] else { panic!() };
    assert_eq!((h.up, h.down, h.obfs.as_deref()), (Some(30), Some(200), Some("salamander")));
    assert_eq!(h.ports.as_deref(), Some("20000-30000"));
    let Node::Anytls(a) = &c.nodes[3] else { panic!() };
    assert!(a.tls.insecure);
    assert_eq!(a.idle_session_timeout, 30);

    // Groups: dangling members removed, the vmess-only group dropped.
    assert_eq!(group(c, "Proxy").members(), ["Auto", "HK 01", "HK 02， backup", "US reality", "DIRECT"]);
    assert_eq!(group(c, "Auto").members(), ["HK 01", "JP anytls", "SG hy2", "TW mieru"]);
    let Group::UrlTest(t) = group(c, "Auto") else { panic!() };
    assert_eq!((t.interval, t.tolerance, t.url.as_str()), (600, 80, "https://cp.cloudflare.com"));
    assert!(matches!(group(c, "Balance"), Group::UrlTest(_)));
    assert!(c.groups.iter().all(|g| g.name() != "Only vmess"));

    assert_eq!(
        c.rules,
        [
            "DOMAIN-SUFFIX,google.com,Proxy",
            "DOMAIN,ad.example.com,REJECT",
            "DOMAIN-KEYWORD,openai,US reality",
            "RULE-SET,apple,DIRECT",
            "PROCESS-NAME,curl,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT",
            "RULE-SET,cncidr,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "FINAL,Proxy",
        ]
    );
    assert_eq!(c.rule_sets["apple"].behavior, runnet_config::Behavior::Domain);
    assert_eq!(c.rule_sets["cncidr"].interval, 43200);

    // General / DNS.
    assert_eq!(c.general.mixed.as_ref().unwrap().port, 7890);
    assert_eq!(c.general.log_level, "warn");
    assert_eq!(c.api.as_ref().unwrap().secret.as_deref(), Some("s3cret"));
    assert!(c.tun.is_some());
    let fake = c.dns.fake_ip.as_ref().unwrap();
    assert_eq!(fake.range.to_string(), "198.18.0.0/16");
    assert!(fake.exclude.contains(&"+.lan".to_string()));
    let ali = c.dns.servers.iter().find(|s| s.address.contains("alidns")).unwrap();
    assert!(ali.bootstrap.is_some());
    assert!(c.dns.rules.contains(&"DOMAIN-SUFFIX,corp.example,dns3".to_string()), "{:?}", c.dns.rules);
    assert_eq!(c.dns.hosts.len(), 1);

    for needle in [
        "ss plugins",
        "transport `ws`",
        "type `vmess`",
        "GEOSITE",
        "DST-PORT",
        "mrs",
        "dropped group `Only vmess`",
        "load-balance",
        "renamed `HK 02, backup`",
        "fallback",
        "geosite",
    ] {
        assert!(has_warning(w, needle), "missing warning `{needle}` in {w:#?}");
    }
}

#[test]
fn surge_import() {
    let r = import(SURGE, None).unwrap();
    let (c, w) = (&r.value, &r.warnings);
    assert_eq!(names(c), ["HK", "JP", "SG"]);
    let Node::Ss(s) = &c.nodes[0] else { panic!() };
    assert_eq!(s.password, "KXjU/wu5xCpZ+AHKBRGerw==");
    let Node::Hysteria2(h) = &c.nodes[2] else { panic!() };
    assert_eq!((h.ports.as_deref(), h.hop_interval), (Some("5000-6000,7044"), Some(45)));
    assert!(s.udp);
    assert_eq!(group(c, "Proxy").members(), ["Auto", "HK", "JP", "DIRECT"]);
    let Group::UrlTest(t) = group(c, "Auto") else { panic!() };
    assert_eq!((t.interval, t.timeout, t.tolerance), (600, 3000, 100));
    assert!(c.groups.iter().all(|g| g.name() != "Sub" && g.name() != "Only Trojan"));
    assert_eq!(
        c.rules,
        [
            "DOMAIN-SUFFIX,google.com,Proxy",
            "DOMAIN,ad.example.com,REJECT",
            "RULE-SET,chinamax,DIRECT",
            "RULE-SET,reject,REJECT",
            "GEOIP,LAN,DIRECT",
            "PROCESS-NAME,curl,DIRECT",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "FINAL,Proxy",
        ]
    );
    assert_eq!(c.rule_sets["reject"].behavior, runnet_config::Behavior::Domain);
    assert_eq!(c.dns.servers[0].address, "https://dns.alidns.com/dns-query");
    assert!(c.dns.servers[0].bootstrap.is_some());
    assert_eq!(c.dns.hosts.len(), 1);
    for needle in ["rc4-md5", "snell", "trojan", "policy-path", "SYSTEM", "USER-AGENT", "[MITM]"] {
        assert!(has_warning(w, needle), "missing warning `{needle}` in {w:#?}");
    }
}

#[test]
fn sing_box_import() {
    let r = import(SING_BOX, None).unwrap();
    let (c, w) = (&r.value, &r.warnings);
    assert_eq!(names(c), ["hk", "us-reality", "jp", "sg"]);
    assert_eq!(group(c, "proxy").members(), ["hk", "auto", "us-reality", "DIRECT"]);
    let Group::UrlTest(t) = group(c, "auto") else { panic!() };
    assert_eq!((t.interval, t.tolerance), (300, 30));
    let Node::Hysteria2(h) = &c.nodes[3] else { panic!() };
    assert_eq!(h.tls.alpn, ["h3"]);
    assert_eq!((h.ports.as_deref(), h.hop_interval), (Some("20000-30000,40000"), Some(60)));
    assert_eq!(
        c.rules,
        [
            "DOMAIN,openai.com,proxy",
            "DOMAIN-SUFFIX,google.com,proxy",
            "DOMAIN-SUFFIX,youtube.com,proxy",
            "DOMAIN-KEYWORD,ads,REJECT",
            "GEOIP,LAN,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "RULE-SET,geosite-cn,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT,no-resolve",
            "FINAL,proxy",
        ]
    );
    assert!(c.rule_sets["geosite-cn"].url.as_deref().unwrap().ends_with("geosite-cn.srs"));
    assert_eq!(c.general.mixed.as_ref().unwrap().port, 2080);
    assert_eq!(c.tun.as_ref().unwrap().mtu, 9000);
    assert!(c.dns.fake_ip.is_some());
    assert_eq!(c.dns.rules, ["DOMAIN-SUFFIX,cn,ali", "FINAL,google"]);
    let g = c.dns.servers.iter().find(|s| s.name == "google").unwrap();
    assert_eq!((g.address.as_str(), g.bootstrap.as_deref()), ("tls://dns.google", Some("local")));
    assert_eq!(c.dns.servers[0].sni.as_deref(), Some("dns.alidns.com"));
    assert_eq!(c.dns.strategy, runnet_config::Strategy::Ipv4Only);
    for needle in ["transports", "type `trojan`", "port", "logical", "dropped rules for unknown target"] {
        assert!(has_warning(w, needle), "missing warning `{needle}` in {w:#?}");
    }
}

#[test]
fn links_import() {
    for text in [LINKS.to_string(), crate::util::b64url_encode(LINKS.as_bytes())] {
        let r = import(&text, None).unwrap();
        let (c, w) = (&r.value, &r.warnings);
        assert_eq!(names(c), ["HK 01", "legacy", "US reality", "SG hy2", "v6", "JP"]);
        let Node::Ss(s) = &c.nodes[1] else { panic!() };
        assert_eq!((s.server.as_str(), s.port, s.password.as_str()), ("1.2.3.4", 8388, "pw"));
        let Node::Hysteria2(h) = &c.nodes[4] else { panic!() };
        assert_eq!((h.server.as_str(), h.port, h.password.as_str()), ("2001:db8::1", 8443, "p@ss"));
        let Node::Hysteria2(h) = &c.nodes[3] else { panic!() };
        assert!(h.tls.insecure);
        assert_eq!(h.obfs_password.as_deref(), Some("ob"));
        assert_eq!(group(c, "Proxy").members().len(), 6);
        for needle in ["plugins", "transport `ws`", "vmess://"] {
            assert!(has_warning(w, needle), "missing warning `{needle}` in {w:#?}");
        }
    }
}

const RUNNET: &str = include_str!("../fixtures/runnet.yaml");

fn runnet() -> Config {
    Config::from_yaml(RUNNET).unwrap().config
}

fn yaml<T: serde::Serialize>(t: &T) -> serde_yaml_ng::Value {
    serde_yaml_ng::to_value(t).unwrap()
}

/// Exports `runnet.yaml` to `f` and imports it back.
fn round_trip(f: Format) -> (Config, Vec<String>) {
    let out = export(&runnet(), f).unwrap();
    let back = import(&out.value, Some(f)).unwrap_or_else(|e| panic!("re-import {f:?}: {e}\n{}", out.value));
    assert_eq!(detect(&out.value), Some(f), "{}", out.value);
    let mut w = out.warnings;
    w.extend(back.warnings);
    (back.value, w)
}

fn nodes_named<'a>(c: &'a Config, names: &[&str]) -> Vec<&'a Node> {
    names.iter().map(|n| c.nodes.iter().find(|x| x.name() == *n).unwrap_or_else(|| panic!("node {n}"))).collect()
}

#[test]
fn runnet_round_trip_is_exact() {
    let out = export(&runnet(), Format::Runnet).unwrap();
    assert!(out.warnings.is_empty());
    let back = Config::from_yaml(&out.value).unwrap().config;
    assert_eq!(yaml(&back), yaml(&runnet()));
    assert!(!out.value.contains("null"), "defaults left in:\n{}", out.value);
    assert!(out.value.len() < RUNNET.len() * 3, "{}", out.value);
}

#[test]
fn clash_round_trip() {
    let (c, w) = round_trip(Format::Clash);
    let orig = runnet();
    assert_eq!(yaml(&c.nodes), yaml(&orig.nodes), "{w:#?}");
    assert_eq!(yaml(&c.groups), yaml(&orig.groups));
    assert_eq!(c.rules, orig.rules);
    assert_eq!(yaml(&c.rule_sets), yaml(&orig.rule_sets));
    assert_eq!(yaml(&c.general), yaml(&orig.general));
    assert_eq!(yaml(&c.api), yaml(&orig.api));
    assert_eq!(c.dns.fake_ip.as_ref().unwrap().range, orig.dns.fake_ip.as_ref().unwrap().range);
    let addrs = |c: &Config| c.dns.servers.iter().map(|s| s.address.clone()).collect::<Vec<_>>();
    assert_eq!(addrs(&c), ["tls://1.1.1.1", "https://223.5.5.5/dns-query"]);
    assert!(c.dns.rules.iter().any(|r| r.starts_with("DOMAIN-SUFFIX,cn,")));
}

#[test]
fn sing_box_round_trip() {
    let (c, w) = round_trip(Format::SingBox);
    let orig = runnet();
    let keep = ["hk-ss", "jp-ss", "us-vless", "us-reality", "jp-anytls", "sg-hy2", "sg-hy2-obfs"];
    assert_eq!(yaml(&nodes_named(&c, &keep)), yaml(&nodes_named(&orig, &keep)));
    assert!(has_warning(&w, "mieru"));
    assert!(has_warning(&w, "fallback"));
    assert!(has_warning(&w, "rule set `china`"));
    assert_eq!(
        c.rules,
        [
            "DOMAIN-SUFFIX,google.com,Proxy",
            "DOMAIN,ad.example.com,REJECT",
            "DOMAIN-KEYWORD,openai,us-reality",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT,no-resolve",
            "FINAL,Proxy",
        ]
    );
    assert_eq!(c.dns.rules, ["DOMAIN-SUFFIX,cn,ali", "FINAL,cf"]);
    assert!(c.dns.fake_ip.is_some());
    assert_eq!(yaml(&c.api), yaml(&orig.api));
}

#[test]
fn surge_round_trip() {
    let (c, w) = round_trip(Format::Surge);
    let orig = runnet();
    let keep = ["hk-ss", "jp-ss", "jp-anytls", "sg-hy2"];
    assert_eq!(names(&c), keep);
    assert_eq!(yaml(&nodes_named(&c, &keep)), yaml(&nodes_named(&orig, &keep)));
    for needle in ["VLESS", "salamander", "mieru", "mixed port"] {
        assert!(has_warning(&w, needle), "missing `{needle}` in {w:#?}");
    }
    assert_eq!(group(&c, "Proxy").members(), ["Auto", "hk-ss", "DIRECT"]);
    assert_eq!(
        c.rules,
        [
            "DOMAIN-SUFFIX,google.com,Proxy",
            "DOMAIN,ad.example.com,REJECT",
            "RULE-SET,ads,REJECT",
            "RULE-SET,chinamax,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "GEOIP,LAN,DIRECT",
            "GEOIP,CN,DIRECT",
            "FINAL,Proxy",
        ]
    );
}

#[test]
fn links_round_trip() {
    let (c, w) = round_trip(Format::Links);
    let orig = runnet();
    let keep = ["hk-ss", "jp-ss", "us-vless", "us-reality", "jp-anytls", "sg-hy2", "sg-hy2-obfs"];
    assert_eq!(names(&c), keep);
    // Links carry no udp switch, no bandwidth and no hop interval.
    let mut expect = yaml(&nodes_named(&orig, &keep));
    for n in expect.as_sequence_mut().unwrap() {
        let m = n.as_mapping_mut().unwrap();
        m.insert("udp".into(), true.into());
        if m.get("name").unwrap() == "sg-hy2" {
            m.insert("hop-interval".into(), serde_yaml_ng::Value::Null);
        }
        if m.get("name").unwrap() == "sg-hy2-obfs" {
            m.insert("up".into(), serde_yaml_ng::Value::Null);
            m.insert("down".into(), serde_yaml_ng::Value::Null);
        }
    }
    assert_eq!(yaml(&nodes_named(&c, &keep)), expect);
    assert!(has_warning(&w, "mieru"));
    assert!(has_warning(&w, "hop interval"));
}

#[test]
fn hop_ports_in_links() {
    for (link, ports) in [
        ("hysteria2://pw@h.com:443,20000-30000/?sni=h.com#a", "443,20000-30000"),
        ("hy2://pw@h.com:20000-30000#b", "20000-30000"),
        ("hysteria2://pw@h.com:443/?mport=5000-6000#c", "5000-6000"),
    ] {
        let Some(Node::Hysteria2(h)) = links::parse(link).unwrap() else { panic!() };
        assert_eq!(h.ports.as_deref(), Some(ports), "{link}");
        let first: u16 = ports.split([',', '-']).next().unwrap().parse().unwrap();
        if !link.contains("mport") {
            assert_eq!(h.port, first);
        }
    }
}

#[test]
fn bad_input() {
    assert!(matches!(import("hello", None), Err(Error::UnknownFormat)));
    assert!(matches!(import("{ nope", Some(Format::SingBox)), Err(Error::Parse(_))));
    assert!(matches!(import("vmess://abc", None), Err(Error::Empty)));
}

#[test]
fn merge_keeps_base_settings() {
    let base = include_str!("../../../config/example.yaml");
    let out = merge_into(CLASH, None, base).unwrap();
    let c = Config::from_yaml(&out.value).unwrap().config;
    let b = Config::from_yaml(base).unwrap().config;
    assert_eq!(yaml(&c.tun), yaml(&b.tun));
    assert_eq!(yaml(&c.dns), yaml(&b.dns));
    assert_eq!(yaml(&c.api), yaml(&b.api));
    assert_eq!(names(&c)[0], "HK 01");
    assert_eq!(c.rules.last().unwrap(), "FINAL,Proxy");
    assert!(!out.warnings.is_empty());
}

#[test]
fn clash_mieru_udp_transport() {
    let y =
        "proxies:\n  - { name: m, type: mieru, server: a.com, port: 1, transport: UDP, username: u, password: p }\n";
    let c = import(y, Some(Format::Clash)).unwrap().value;
    let Node::Mieru(m) = &c.nodes[0] else { panic!("mieru node") };
    assert_eq!(m.transport, "udp");
    let out = export(&c, Format::Clash).unwrap().value;
    assert!(out.contains("transport: UDP"), "{out}");
    let bad = y.replace("UDP", "QUIC");
    assert!(matches!(import(&bad, Some(Format::Clash)), Err(Error::Empty)));
}

#[test]
fn process_rules_and_srs_sets() {
    let runnet = "version: 1\nrule-sets:\n  geo: { url: \"https://example.com/geosite-cn.srs\" }\n  txt: { url: \"https://example.com/a.list\" }\n\
rules:\n  - \"PROCESS-NAME,curl,DIRECT\"\n  - \"PROCESS-PATH,/usr/bin/wget,DIRECT\"\n  - \"RULE-SET,geo,DIRECT\"\n  - \"RULE-SET,txt,DIRECT\"\n  - \"FINAL,DIRECT\"\n";
    let c = import(runnet, Some(Format::Runnet)).unwrap().value;

    // sing-box: process keys, binary rule set kept, text list dropped.
    let out = export(&c, Format::SingBox).unwrap();
    let j: serde_json::Value = serde_json::from_str(&out.value).unwrap();
    let rules = j["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["process_name"] == serde_json::json!(["curl"])));
    assert!(rules.iter().any(|r| r["process_path"] == serde_json::json!(["/usr/bin/wget"])));
    assert!(rules.iter().any(|r| r["rule_set"] == serde_json::json!(["geo"])));
    let sets = j["route"]["rule_set"].as_array().unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!((sets[0]["format"].as_str(), sets[0]["type"].as_str()), (Some("binary"), Some("remote")));
    assert!(has_warning(&out.warnings, "txt"));
    // ... and back.
    let back = import(&out.value, Some(Format::SingBox)).unwrap().value;
    for r in ["PROCESS-NAME,curl,DIRECT", "PROCESS-PATH,/usr/bin/wget,DIRECT", "RULE-SET,geo,DIRECT,no-resolve"] {
        assert!(back.rules.contains(&r.to_string()), "{r} in {:?}", back.rules);
    }

    // Clash keeps process rules, drops the .srs set; Surge folds the path.
    let clash = export(&c, Format::Clash).unwrap();
    assert!(clash.value.contains("PROCESS-PATH,/usr/bin/wget,DIRECT"));
    assert!(!clash.value.contains("RULE-SET,geo,") && has_warning(&clash.warnings, ".srs"));
    let surge = export(&c, Format::Surge).unwrap();
    assert!(surge.value.contains("PROCESS-NAME,/usr/bin/wget,DIRECT"));
    assert!(has_warning(&surge.warnings, ".srs"));
}
