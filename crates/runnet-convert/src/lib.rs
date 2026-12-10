//! Config import / export: Clash (mihomo) YAML, Surge profiles, sing-box
//! JSON and share links (`ss://`, `vless://`, `hysteria2://`, `anytls://`).
//!
//! Imports produce our [`Config`] and a list of warnings for everything
//! that could not be carried over (unsupported protocols, rule types...).
//! Nothing is dropped silently. Exports do the same in the other direction.
//! The result of an import always passes [`Config::validate`].

use std::collections::{BTreeMap, HashMap, HashSet};

use runnet_config::{BUILTIN_OUTBOUNDS, Config, Group, Node};
use serde::de::DeserializeOwned;

mod clash;
mod links;
mod runnet_yaml;
mod singbox;
mod surge;
mod util;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Our own YAML.
    Runnet,
    /// Clash / mihomo YAML.
    Clash,
    /// Surge profile (`.conf`).
    Surge,
    /// sing-box JSON.
    SingBox,
    /// Share links, one per line (also base64-encoded subscription bodies).
    Links,
}

impl std::str::FromStr for Format {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "runnet" | "tv" | "testv" => Format::Runnet,
            "clash" | "mihomo" | "clash-meta" => Format::Clash,
            "surge" => Format::Surge,
            "sing-box" | "singbox" | "sing_box" => Format::SingBox,
            "links" | "link" | "uri" | "subscription" => Format::Links,
            o => return Err(format!("unknown format `{o}` (runnet, clash, surge, sing-box, links)")),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot tell the input format; pass it explicitly")]
    UnknownFormat,
    #[error("parse error: {0}")]
    Parse(String),
    #[error("nothing usable in the input")]
    Empty,
    #[error("converted config is invalid: {0}")]
    Invalid(#[from] runnet_config::ConfigError),
}

/// Output of a conversion: the text and what was lost on the way.
#[derive(Debug)]
pub struct Converted<T> {
    pub value: T,
    pub warnings: Vec<String>,
}

/// Guesses the format of `text`.
pub fn detect(text: &str) -> Option<Format> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.starts_with('{') {
        return Some(Format::SingBox);
    }
    let has_line = |p: &str| t.lines().any(|l| l.trim().eq_ignore_ascii_case(p));
    if has_line("[Proxy]") || has_line("[General]") || has_line("[Rule]") || has_line("[Proxy Group]") {
        return Some(Format::Surge);
    }
    if links::looks_like_links(t) {
        return Some(Format::Links);
    }
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(t).ok()?;
    let m = v.as_mapping()?;
    let has = |k: &str| m.contains_key(k);
    if has("nodes") || (has("version") && !has("proxies")) {
        Some(Format::Runnet)
    } else if has("proxies") || has("proxy-groups") || has("proxy-providers") || has("mixed-port") || has("rules") {
        Some(Format::Clash)
    } else {
        None
    }
}

/// Parses `text` (format given or detected) into our config.
pub fn import(text: &str, format: Option<Format>) -> Result<Converted<Config>, Error> {
    let format = format.or_else(|| detect(text)).ok_or(Error::UnknownFormat)?;
    let text = text.trim_start_matches('\u{feff}');
    let draft = match format {
        Format::Runnet => {
            let cfg = Config::from_yaml(text)?.config;
            return Ok(Converted { value: cfg, warnings: vec![] });
        }
        Format::Clash => clash::import(text)?,
        Format::Surge => surge::import(text)?,
        Format::SingBox => singbox::import(text)?,
        Format::Links => links::import(text)?,
    };
    draft.finish()
}

/// Writes `cfg` in `format`.
pub fn export(cfg: &Config, format: Format) -> Result<Converted<String>, Error> {
    let mut w = Warnings::default();
    let text = match format {
        Format::Runnet => runnet_yaml::export(cfg),
        Format::Clash => clash::export(cfg, &mut w),
        Format::Surge => surge::export(cfg, &mut w),
        Format::SingBox => singbox::export(cfg, &mut w),
        Format::Links => links::export(cfg, &mut w),
    };
    Ok(Converted { value: text, warnings: w.into_vec() })
}

/// Imports `text` and puts its proxy content (nodes, groups, rules, rule
/// sets) into `base`, keeping every other section of `base` (general, tun,
/// dns, api, sniff, geoip). Returns our YAML.
pub fn merge_into(text: &str, format: Option<Format>, base_yaml: &str) -> Result<Converted<String>, Error> {
    let mut base = Config::from_yaml(base_yaml)?.config;
    let imported = import(text, format)?;
    let c = imported.value;
    base.nodes = c.nodes;
    base.groups = c.groups;
    base.rules = c.rules;
    base.rule_sets = c.rule_sets;
    let base = base.validate()?.config;
    Ok(Converted { value: runnet_yaml::export(&base), warnings: imported.warnings })
}

/// Import then export.
pub fn convert(text: &str, from: Option<Format>, to: Format) -> Result<Converted<String>, Error> {
    let imported = import(text, from)?;
    let mut out = export(&imported.value, to)?;
    let mut warnings = imported.warnings;
    warnings.append(&mut out.warnings);
    out.warnings = warnings;
    Ok(out)
}

/// Warnings with repeats folded into a count.
#[derive(Default)]
pub(crate) struct Warnings(BTreeMap<String, usize>, Vec<String>);

impl Warnings {
    pub fn add(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        let n = self.0.entry(msg.clone()).or_insert(0);
        if *n == 0 {
            self.1.push(msg);
        }
        *n += 1;
    }

    pub fn into_vec(self) -> Vec<String> {
        self.1
            .into_iter()
            .map(|m| match self.0[&m] {
                1 => m,
                n => format!("{m} (×{n})"),
            })
            .collect()
    }
}

/// A rule before names are final: `ty,value,target[,no-resolve]`.
#[derive(Debug, Clone)]
pub(crate) struct RuleLine {
    pub ty: String,
    pub value: String,
    pub target: String,
    pub no_resolve: bool,
}

impl RuleLine {
    pub fn new(ty: &str, value: &str, target: &str, no_resolve: bool) -> Self {
        Self { ty: ty.to_ascii_uppercase(), value: value.into(), target: target.into(), no_resolve }
    }
    pub fn final_(target: &str) -> Self {
        Self::new("FINAL", "", target, false)
    }
}

/// Rule types we can run. The rest is skipped with a warning.
pub(crate) const RULE_TYPES: [&str; 9] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "RULE-SET",
    "PROCESS-NAME",
    "PROCESS-PATH",
];

/// A rule set in sing-box's binary format (by file name).
pub(crate) fn is_srs(rs: &runnet_config::RuleSetConfig) -> bool {
    rs.url.as_deref().or(rs.path.as_deref()).is_some_and(|s| s.split(['?', '#']).next().unwrap_or(s).ends_with(".srs"))
}

/// What an importer builds; [`Draft::finish`] fixes names and references.
pub(crate) struct Draft {
    pub cfg: Config,
    pub rules: Vec<RuleLine>,
    pub warn: Warnings,
    /// Outbound names in the source that mean DIRECT / REJECT.
    pub aliases: HashMap<String, String>,
}

impl Draft {
    pub fn new() -> Self {
        Self { cfg: empty_config(), rules: vec![], warn: Warnings::default(), aliases: HashMap::new() }
    }

    /// Makes names safe and unique, drops dangling references, validates.
    pub fn finish(mut self) -> Result<Converted<Config>, Error> {
        let w = &mut self.warn;
        if self.cfg.nodes.is_empty() && self.cfg.groups.is_empty() && self.rules.is_empty() {
            return Err(Error::Empty);
        }

        // 1. Names: no commas (rule syntax), not builtin, unique.
        let mut renames: HashMap<String, String> = HashMap::new();
        let mut taken: HashSet<String> = HashSet::new();
        let mut fix = |name: &mut String, w: &mut Warnings| {
            let orig = name.clone();
            let mut n = orig.replace(',', "，").trim().to_string();
            if n.is_empty() {
                n = "node".into();
            }
            if BUILTIN_OUTBOUNDS.iter().any(|b| b.eq_ignore_ascii_case(&n)) {
                n = format!("{n}-1");
            }
            let base = n.clone();
            let mut i = 2;
            while taken.contains(&n) {
                n = format!("{base} {i}");
                i += 1;
            }
            taken.insert(n.clone());
            if n != orig {
                w.add(format!("renamed `{orig}` to `{n}`"));
                renames.entry(orig).or_insert_with(|| n.clone());
            }
            *name = n;
        };
        for node in &mut self.cfg.nodes {
            fix(node_name_mut(node), w);
        }
        for g in &mut self.cfg.groups {
            fix(group_name_mut(g), w);
        }
        let aliases = std::mem::take(&mut self.aliases);
        let map = |n: &str| -> String {
            if let Some(a) = aliases.get(n) {
                return a.clone();
            }
            let up = n.to_ascii_uppercase();
            if BUILTIN_OUTBOUNDS.contains(&up.as_str()) {
                return up;
            }
            if up.starts_with("REJECT") {
                return "REJECT".into(); // REJECT-DROP, REJECT-TINYGIF...
            }
            renames.get(n).cloned().unwrap_or_else(|| n.to_string())
        };

        // 2. Groups: map members, drop unknown ones, drop groups that end
        //    up empty (repeat: removing a group can empty another).
        for g in &mut self.cfg.groups {
            for m in group_members_mut(g) {
                *m = map(m);
            }
        }
        loop {
            let known: HashSet<String> = self
                .cfg
                .nodes
                .iter()
                .map(|n| n.name().to_string())
                .chain(self.cfg.groups.iter().map(|g| g.name().to_string()))
                .chain(BUILTIN_OUTBOUNDS.iter().map(|s| s.to_string()))
                .collect();
            let mut changed = false;
            for g in &mut self.cfg.groups {
                let name = g.name().to_string();
                let ms = group_members_mut(g);
                let before = ms.len();
                ms.retain(|m| {
                    let ok = known.contains(m);
                    if !ok {
                        w.add(format!("group `{name}`: removed unknown member `{m}`"));
                    }
                    ok
                });
                let mut seen = HashSet::new();
                ms.retain(|m| seen.insert(m.clone()));
                changed |= ms.len() != before;
            }
            let before = self.cfg.groups.len();
            self.cfg.groups.retain(|g| {
                if g.members().is_empty() {
                    w.add(format!("dropped group `{}` (no usable members)", g.name()));
                }
                !g.members().is_empty()
            });
            changed |= self.cfg.groups.len() != before;
            if !changed {
                break;
            }
        }

        // 3. Rules.
        let known: HashSet<String> = self
            .cfg
            .nodes
            .iter()
            .map(|n| n.name().to_string())
            .chain(self.cfg.groups.iter().map(|g| g.name().to_string()))
            .chain(BUILTIN_OUTBOUNDS.iter().map(|s| s.to_string()))
            .collect();
        let mut out = Vec::new();
        let mut has_final = false;
        for r in self.rules {
            if has_final {
                w.add("ignored rules after FINAL");
                continue;
            }
            let target = map(&r.target);
            if !known.contains(&target) {
                w.add(format!("dropped rules for unknown target `{}`", r.target));
                continue;
            }
            if r.ty == "FINAL" {
                has_final = true;
                out.push(format!("FINAL,{target}"));
                continue;
            }
            if !RULE_TYPES.contains(&r.ty.as_str()) {
                w.add(format!("skipped unsupported rule type {}", r.ty));
                continue;
            }
            if r.ty == "RULE-SET" && !self.cfg.rule_sets.contains_key(&r.value) {
                w.add(format!("dropped rules using missing rule set `{}`", r.value));
                continue;
            }
            let ip_rule = matches!(r.ty.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "RULE-SET");
            let line = format!(
                "{},{},{target}{}",
                r.ty,
                r.value.replace(',', ""),
                if r.no_resolve && ip_rule { ",no-resolve" } else { "" }
            );
            match runnet_config::Rule::parse(&line) {
                Ok(_) => out.push(line),
                Err(e) => w.add(format!("skipped rule `{line}`: {e}")),
            }
        }
        if !has_final {
            let target = self.cfg.groups.first().map(|g| g.name().to_string()).unwrap_or_else(|| "DIRECT".into());
            out.push(format!("FINAL,{target}"));
        }
        self.cfg.rules = out;

        // Rule sets are fetched through DIRECT unless told otherwise.
        for rs in self.cfg.rule_sets.values_mut() {
            rs.via = map(&rs.via);
            if !known.contains(&rs.via) {
                rs.via = "DIRECT".into();
            }
        }

        // 4. TUN needs real DNS servers (the system resolver would loop).
        if self.cfg.tun.is_some() && self.cfg.dns.servers.is_empty() {
            w.add("tun is on but no DNS servers were given; added AliDNS and Cloudflare DoH");
            self.cfg.dns.servers = vec![
                server("ali", "https://223.5.5.5/dns-query", Some("dns.alidns.com")),
                server("cf", "https://1.1.1.1/dns-query", None),
            ];
        }

        let cfg = self.cfg.validate()?.config;
        Ok(Converted { value: cfg, warnings: self.warn.into_vec() })
    }
}

pub(crate) fn server(name: &str, address: &str, sni: Option<&str>) -> runnet_config::DnsServer {
    runnet_config::DnsServer { name: name.into(), address: address.into(), sni: sni.map(Into::into), bootstrap: None }
}

/// A section with all defaults, built from YAML so private default
/// functions in runnet-config stay private.
pub(crate) fn defaults<T: DeserializeOwned>(yaml: &str) -> T {
    serde_yaml_ng::from_str(yaml).expect("default section")
}

pub(crate) fn empty_config() -> Config {
    defaults("version: 1")
}

fn node_name_mut(n: &mut Node) -> &mut String {
    match n {
        Node::Ss(x) => &mut x.name,
        Node::Mieru(x) => &mut x.name,
        Node::Vless(x) => &mut x.name,
        Node::Anytls(x) => &mut x.name,
        Node::Hysteria2(x) => &mut x.name,
    }
}

fn group_name_mut(g: &mut Group) -> &mut String {
    match g {
        Group::Select(x) => &mut x.name,
        Group::UrlTest(x) | Group::Fallback(x) => &mut x.name,
    }
}

fn group_members_mut(g: &mut Group) -> &mut Vec<String> {
    match g {
        Group::Select(x) => &mut x.members,
        Group::UrlTest(x) | Group::Fallback(x) => &mut x.members,
    }
}

#[cfg(test)]
mod tests;
