//! Configuration model for runnet.
//!
//! The YAML file is the single source of truth. Every platform core reads the
//! same document; platform specific tweaks will live under `platform.*`.
//!
//! Parsing is strict on purpose: unknown fields are an error, so a typo never
//! silently turns a setting off.

pub mod dns;
pub mod rule;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use dns::{Api, Dns, DnsServer, Endpoint, FakeIp, Strategy, Tun, Upstream};
pub use rule::{Rule, RuleKind};

/// Names that are always available as rule targets / group members.
pub const BUILTIN_OUTBOUNDS: [&str; 2] = ["DIRECT", "REJECT"];

/// Outbound into the tailnet; exists when the config has a `tailscale:` section.
pub const TAILSCALE: &str = "TAILSCALE";

pub const CURRENT_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("yaml: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("unsupported config version {0} (this build understands version {CURRENT_VERSION})")]
    Version(u32),
    #[error("duplicate name `{0}` (node and group names must be unique)")]
    DuplicateName(String),
    #[error("`{0}` is a builtin outbound and cannot be redefined")]
    ReservedName(String),
    #[error("group `{group}` references unknown member `{member}`")]
    UnknownMember { group: String, member: String },
    #[error("group `{0}` has no members")]
    EmptyGroup(String),
    #[error("group cycle detected: {0}")]
    GroupCycle(String),
    #[error("rule #{index} `{text}`: {reason}")]
    Rule { index: usize, text: String, reason: String },
    #[error("dns: {0}")]
    Dns(String),
    #[error("node `{name}`: {reason}")]
    Node { name: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// Config schema version. Currently `1`.
    pub version: u32,
    #[serde(default)]
    pub general: General,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub groups: Vec<Group>,
    /// Ordered rule list, first match wins, e.g. `"DOMAIN-SUFFIX,google.com,Proxy"`.
    /// A trailing `FINAL,<target>` is recommended; without it unmatched traffic goes DIRECT.
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub dns: Dns,
    /// TUN inbound. On macOS the Network Extension provides the device.
    #[serde(default)]
    pub tun: Option<Tun>,
    /// Clash-compatible control API.
    #[serde(default)]
    pub api: Option<Api>,
    /// Recover domains from TLS SNI / HTTP Host for TUN connections to IPs.
    #[serde(default)]
    pub sniff: Sniff,
    /// Named rule sets used by `RULE-SET,<name>,<target>` rules.
    #[serde(default)]
    pub rule_sets: std::collections::BTreeMap<String, RuleSetConfig>,
    /// GeoIP database for `GEOIP,<country>,<target>` rules.
    #[serde(default)]
    pub geoip: GeoIpConfig,
    /// Built-in Tailscale node. Tailnet addresses (100.64.0.0/10,
    /// fd7a:115c:a1e0::/48, MagicDNS names, accepted subnet routes) always go
    /// through it, in every mode; rules can also use `TAILSCALE` as a target
    /// (with `exit-node`, to reach the internet through an exit node).
    #[serde(default)]
    pub tailscale: Option<Tailscale>,
}

impl Config {
    /// True when the built-in Tailscale node is configured and enabled.
    pub fn tailscale_enabled(&self) -> bool {
        self.tailscale.as_ref().is_some_and(|t| t.enabled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Tailscale {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Device name in the tailnet. Default: `runnet-<this computer's name>`.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Pre-authentication key for signing in without a browser (only used the
    /// first time; the login is then kept in `state-dir`). Without one, sign
    /// in once from the app; later starts sign in automatically.
    #[serde(default)]
    pub auth_key: Option<String>,
    /// Coordination server; default Tailscale's. Set it for Headscale.
    #[serde(default)]
    pub control_url: Option<String>,
    /// Remove the device from the tailnet when it goes offline.
    #[serde(default)]
    pub ephemeral: bool,
    /// Use subnet routes that other devices advertise.
    #[serde(default = "yes")]
    pub accept_routes: bool,
    /// Exit node (Tailscale IP or device name) for traffic that rules send to `TAILSCALE`.
    #[serde(default)]
    pub exit_node: Option<String>,
    /// Where the login and node key are stored. Default: `tailscale` in the data directory.
    #[serde(default)]
    pub state_dir: Option<String>,
}

/// How rule set lines are interpreted (Clash `behavior`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Behavior {
    /// `TYPE,VALUE[,no-resolve]` per line (Surge lists, Clash classical).
    #[default]
    Classical,
    /// One domain per line: `example.com` exact, `+.example.com` / `.example.com` suffix.
    Domain,
    /// One CIDR per line.
    Ipcidr,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RuleSetConfig {
    /// Download from this http(s) URL (cached in the data directory) ...
    #[serde(default)]
    pub url: Option<String>,
    /// ... or read a local file (relative to the data directory).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub behavior: Behavior,
    /// Seconds between refreshes of a remote set.
    #[serde(default = "default_refresh")]
    pub interval: u64,
    /// Outbound (node, group or DIRECT) used to download.
    #[serde(default = "default_via")]
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeoIpConfig {
    /// Local MaxMind `.mmdb` file (relative to the data directory) ...
    #[serde(default)]
    pub path: Option<String>,
    /// ... or download it (country database, e.g. GeoLite2-Country or Loyalsoldier Country.mmdb).
    #[serde(default = "default_geoip_url")]
    pub url: Option<String>,
    #[serde(default = "default_refresh_week")]
    pub interval: u64,
    #[serde(default = "default_via")]
    pub via: String,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self { path: None, url: default_geoip_url(), interval: default_refresh_week(), via: default_via() }
    }
}

pub const DEFAULT_GEOIP_URL: &str = "https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb";

fn default_geoip_url() -> Option<String> {
    Some(DEFAULT_GEOIP_URL.into())
}
fn default_refresh() -> u64 {
    86_400
}
fn default_refresh_week() -> u64 {
    7 * 86_400
}
fn default_via() -> String {
    "DIRECT".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Sniff {
    #[serde(default = "yes")]
    pub enable: bool,
    /// Destination ports to sniff. Other ports (SSH, mail...) are never delayed.
    #[serde(default = "default_sniff_ports")]
    pub ports: Vec<u16>,
    /// Connect to the sniffed domain instead of the IP (the proxy server
    /// resolves it). `false`: use the domain only for rule matching.
    #[serde(default = "yes")]
    pub override_destination: bool,
    /// Milliseconds to wait for the first bytes.
    #[serde(default = "default_sniff_timeout")]
    pub timeout: u64,
}

impl Default for Sniff {
    fn default() -> Self {
        Self {
            enable: true,
            ports: default_sniff_ports(),
            override_destination: true,
            timeout: default_sniff_timeout(),
        }
    }
}

fn default_sniff_ports() -> Vec<u16> {
    vec![80, 443, 8080, 8443]
}

fn default_sniff_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct General {
    /// trace / debug / info / warn / error
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Mixed HTTP + SOCKS5 inbound on one port.
    #[serde(default)]
    pub mixed: Option<MixedInbound>,
    /// Where downloaded rule sets / GeoIP databases are cached and relative
    /// paths are resolved. Default: the config file's directory (CLI) or the
    /// app's shared container (macOS app).
    #[serde(default)]
    pub data_dir: Option<String>,
    /// Bind outgoing sockets to this interface (e.g. `en0`). Required in TUN
    /// mode on platforms where the core's own traffic would loop back into
    /// the TUN; the macOS shell sets it automatically.
    #[serde(default)]
    pub interface: Option<String>,
}

impl Default for General {
    fn default() -> Self {
        Self { log_level: default_log_level(), mixed: None, data_dir: None, interface: None }
    }
}

fn yes() -> bool {
    true
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MixedInbound {
    #[serde(default = "default_listen")]
    pub listen: IpAddr,
    pub port: u16,
}

fn default_listen() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// A proxy server. The `type` field selects the protocol.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Node {
    /// Shadowsocks (AEAD and AEAD-2022 ciphers).
    Ss(SsNode),
    /// mieru (TCP or UDP transport).
    Mieru(MieruNode),
    /// VLESS over TLS (or plain TCP without `tls`).
    Vless(VlessNode),
    /// AnyTLS (TLS with padding and session reuse).
    Anytls(AnytlsNode),
    /// Hysteria 2 (QUIC).
    Hysteria2(Hysteria2Node),
}

impl Node {
    pub fn name(&self) -> &str {
        match self {
            Node::Ss(n) => &n.name,
            Node::Mieru(n) => &n.name,
            Node::Vless(n) => &n.name,
            Node::Anytls(n) => &n.name,
            Node::Hysteria2(n) => &n.name,
        }
    }

    pub fn server(&self) -> &str {
        match self {
            Node::Ss(n) => &n.server,
            Node::Mieru(n) => &n.server,
            Node::Vless(n) => &n.server,
            Node::Anytls(n) => &n.server,
            Node::Hysteria2(n) => &n.server,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MieruNode {
    pub name: String,
    /// Hostname or IP address of the server.
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Underlay transport: `tcp` (default) or `udp`.
    #[serde(default = "default_mieru_transport")]
    pub transport: String,
    /// Relay UDP (SOCKS5 UDP associate inside a mieru session).
    #[serde(default = "yes")]
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VlessNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    /// UUID, or any string (mapped to a UUIDv5 like Xray does).
    pub uuid: String,
    /// Flow control: empty, `xtls-rprx-vision` or `xtls-rprx-vision-udp443`
    /// (Vision needs `tls` or `reality`).
    #[serde(default)]
    pub flow: Option<String>,
    /// TLS settings. Omit for plain TCP (not recommended).
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// REALITY instead of ordinary TLS. The server name comes from
    /// `tls.sni` (or `server`); other `tls` options are not used.
    #[serde(default)]
    pub reality: Option<RealityConfig>,
    #[serde(default = "yes")]
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RealityConfig {
    /// Server public key (X25519, base64url as printed by `xray x25519`).
    pub public_key: String,
    /// Short ID in hex, 0 to 16 characters.
    #[serde(default)]
    pub short_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AnytlsNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub tls: TlsConfig,
    /// Close reusable sessions idle for longer than this many seconds.
    #[serde(default = "default_anytls_idle")]
    pub idle_session_timeout: u64,
    #[serde(default = "yes")]
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hysteria2Node {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    /// TLS settings; ALPN defaults to `h3`.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Obfuscation: only `salamander` is supported.
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    /// Upload bandwidth in Mbps. Set it to use Brutal congestion control;
    /// leave it out to use BBR.
    #[serde(default)]
    pub up: Option<u64>,
    /// Download bandwidth in Mbps, told to the server (0 / unset = unknown).
    #[serde(default)]
    pub down: Option<u64>,
    /// Port hopping: ports the server listens on, e.g. `"20000-50000"` or
    /// `"443,8443,20000-30000"`. Each hop sends to a random one of them.
    #[serde(default)]
    pub ports: Option<String>,
    /// Seconds between hops (default 30, minimum 5).
    #[serde(default)]
    pub hop_interval: Option<u64>,
    #[serde(default = "yes")]
    pub udp: bool,
}

/// Parses a port list like `"443,20000-30000"` (`:` also works as the
/// range separator) into inclusive ranges.
pub fn parse_ports(s: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once(['-', ':']) {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let a: u16 = a.parse().map_err(|_| format!("bad port `{a}`"))?;
        let b: u16 = b.parse().map_err(|_| format!("bad port `{b}`"))?;
        if a == 0 || a > b {
            return Err(format!("bad port range `{part}`"));
        }
        out.push((a, b));
    }
    if out.is_empty() {
        return Err("no ports".into());
    }
    Ok(out)
}

fn default_anytls_idle() -> u64 {
    60
}

fn default_mieru_transport() -> String {
    "tcp".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SsNode {
    pub name: String,
    /// Hostname or IP address of the server.
    pub server: String,
    pub port: u16,
    /// e.g. `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
    /// `2022-blake3-chacha20-poly1305`, `aes-128-gcm`, `chacha20-ietf-poly1305`.
    pub method: String,
    /// For 2022 ciphers: base64 key (multi-user: `iPSK:uPSK`).
    pub password: String,
    /// Relay UDP through this node. Set `false` if the server has UDP disabled.
    #[serde(default = "yes")]
    pub udp: bool,
}

/// TLS settings of a node (VLESS, AnyTLS, Hysteria2).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TlsConfig {
    /// Server name for SNI and certificate checks (default: the server address).
    #[serde(default)]
    pub sni: Option<String>,
    /// ALPN protocols, e.g. `[h2, http/1.1]`.
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Skip certificate verification (self-signed servers). Insecure.
    #[serde(default)]
    pub insecure: bool,
    /// Extra trusted CA certificate (PEM file path).
    #[serde(default)]
    pub ca: Option<String>,
}

/// A policy group. It behaves like an outbound and can be used in rules.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Group {
    /// Manually selected member; the first one is the default.
    Select(SelectGroup),
    /// Periodically tests every member and uses the fastest one.
    UrlTest(TestGroup),
    /// Uses the first member that passes the health check, in order.
    Fallback(TestGroup),
}

impl Group {
    pub fn name(&self) -> &str {
        match self {
            Group::Select(g) => &g.name,
            Group::UrlTest(g) | Group::Fallback(g) => &g.name,
        }
    }
    pub fn members(&self) -> &[String] {
        match self {
            Group::Select(g) => &g.members,
            Group::UrlTest(g) | Group::Fallback(g) => &g.members,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SelectGroup {
    pub name: String,
    /// Node names, group names, `DIRECT` or `REJECT`.
    #[serde(rename = "use")]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TestGroup {
    pub name: String,
    /// Node names, group names, `DIRECT` or `REJECT`.
    #[serde(rename = "use")]
    pub members: Vec<String>,
    /// Health check URL (http or https); the delay is the time to the first response byte.
    #[serde(default = "default_test_url")]
    pub url: String,
    /// Seconds between health checks (minimum 10).
    #[serde(default = "default_interval")]
    pub interval: u64,
    /// Milliseconds before a check counts as failed.
    #[serde(default = "default_test_timeout")]
    pub timeout: u64,
    /// url-test only: switch only if another member is faster by more than this (ms).
    #[serde(default = "default_tolerance")]
    pub tolerance: u64,
}

pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

fn default_test_url() -> String {
    DEFAULT_TEST_URL.into()
}
fn default_interval() -> u64 {
    300
}
fn default_test_timeout() -> u64 {
    5000
}
fn default_tolerance() -> u64 {
    50
}

/// A config that passed validation, with rules already parsed.
#[derive(Debug, Clone)]
pub struct Validated {
    pub config: Config,
    pub rules: Vec<Rule>,
    /// Parsed `dns.servers[*].address`, same order as the config.
    pub dns_upstreams: Vec<Upstream>,
    /// DNS rules; always ends with FINAL (defaults to the first server).
    pub dns_rules: Vec<Rule>,
}

impl Config {
    pub fn from_yaml(text: &str) -> Result<Validated, ConfigError> {
        let config: Config = serde_yaml_ng::from_str(text)?;
        config.validate()
    }

    pub fn validate(self) -> Result<Validated, ConfigError> {
        if self.version != CURRENT_VERSION {
            return Err(ConfigError::Version(self.version));
        }

        let mut names: HashSet<&str> = HashSet::new();
        for name in self.nodes.iter().map(Node::name).chain(self.groups.iter().map(Group::name)) {
            if BUILTIN_OUTBOUNDS.contains(&name) || name == TAILSCALE {
                return Err(ConfigError::ReservedName(name.into()));
            }
            if !names.insert(name) {
                return Err(ConfigError::DuplicateName(name.into()));
            }
        }
        let tailscale = self.tailscale_enabled();
        let known = |n: &str| BUILTIN_OUTBOUNDS.contains(&n) || names.contains(n) || (tailscale && n == TAILSCALE);

        for node in &self.nodes {
            if node.server().is_empty() {
                return Err(ConfigError::Node { name: node.name().into(), reason: "server is empty".into() });
            }
            if let Node::Hysteria2(h) = node {
                let err = |reason: String| ConfigError::Node { name: h.name.clone(), reason };
                if let Some(p) = &h.ports {
                    parse_ports(p).map_err(|e| err(format!("ports: {e}")))?;
                }
                if h.hop_interval.is_some_and(|i| i < 5) {
                    return Err(err("hop-interval must be at least 5 seconds".into()));
                }
            }
            if let Node::Vless(v) = node {
                match v.flow.as_deref().unwrap_or_default() {
                    "" => {}
                    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" if v.reality.is_some() || v.tls.is_some() => {}
                    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {
                        return Err(ConfigError::Node {
                            name: v.name.clone(),
                            reason: "vless flow xtls-rprx-vision needs `tls` or `reality`".into(),
                        });
                    }
                    f => {
                        return Err(ConfigError::Node {
                            name: v.name.clone(),
                            reason: format!("vless flow `{f}` is not supported"),
                        });
                    }
                }
            }
            if let Node::Vless(v) = node
                && let Some(r) = &v.reality
            {
                let sid_ok = r.short_id.len() <= 16
                    && r.short_id.len().is_multiple_of(2)
                    && r.short_id.chars().all(|c| c.is_ascii_hexdigit());
                if !sid_ok {
                    return Err(ConfigError::Node {
                        name: v.name.clone(),
                        reason: "reality short-id must be 0 to 16 hex characters (even length)".into(),
                    });
                }
                if r.public_key.trim().is_empty() {
                    return Err(ConfigError::Node {
                        name: v.name.clone(),
                        reason: "reality public-key is empty".into(),
                    });
                }
            }
            if let Node::Hysteria2(h) = node {
                match h.obfs.as_deref() {
                    None | Some("") => {}
                    Some(o) if o.eq_ignore_ascii_case("salamander") => {
                        if h.obfs_password.as_deref().unwrap_or_default().is_empty() {
                            return Err(ConfigError::Node {
                                name: h.name.clone(),
                                reason: "obfs salamander needs obfs-password".into(),
                            });
                        }
                    }
                    Some(o) => {
                        return Err(ConfigError::Node {
                            name: h.name.clone(),
                            reason: format!("hysteria2 obfs `{o}` is not supported (use salamander)"),
                        });
                    }
                }
            }
            if let Node::Mieru(m) = node {
                if !m.transport.eq_ignore_ascii_case("tcp") && !m.transport.eq_ignore_ascii_case("udp") {
                    return Err(ConfigError::Node {
                        name: m.name.clone(),
                        reason: format!("mieru transport `{}` is not supported (use tcp or udp)", m.transport),
                    });
                }
                if m.username.is_empty() || m.password.is_empty() {
                    return Err(ConfigError::Node {
                        name: m.name.clone(),
                        reason: "username and password are required".into(),
                    });
                }
            }
        }

        for group in &self.groups {
            if group.members().is_empty() {
                return Err(ConfigError::EmptyGroup(group.name().into()));
            }
            if let Group::UrlTest(t) | Group::Fallback(t) = group {
                if t.interval < 10 {
                    return Err(ConfigError::Node {
                        name: t.name.clone(),
                        reason: "interval must be at least 10 seconds".into(),
                    });
                }
                if !(t.url.starts_with("http://") || t.url.starts_with("https://")) {
                    return Err(ConfigError::Node { name: t.name.clone(), reason: "url must be http(s)://".into() });
                }
            }
            for m in group.members() {
                if !known(m) {
                    return Err(ConfigError::UnknownMember { group: group.name().into(), member: m.clone() });
                }
            }
        }
        check_group_cycles(&self.groups)?;

        let mut rules = Vec::with_capacity(self.rules.len() + 1);
        for (i, text) in self.rules.iter().enumerate() {
            let index = i + 1;
            let rule = Rule::parse(text).map_err(|reason| ConfigError::Rule { index, text: text.clone(), reason })?;
            if !known(&rule.target) {
                return Err(ConfigError::Rule {
                    index,
                    text: text.clone(),
                    reason: format!("unknown target `{}`", rule.target),
                });
            }
            if matches!(rule.kind, RuleKind::Final) && index != self.rules.len() {
                return Err(ConfigError::Rule {
                    index,
                    text: text.clone(),
                    reason: "FINAL must be the last rule".into(),
                });
            }
            rules.push(rule);
        }
        if !matches!(rules.last(), Some(Rule { kind: RuleKind::Final, .. })) {
            rules.push(Rule { kind: RuleKind::Final, target: "DIRECT".into() });
        }
        for (name, rs) in &self.rule_sets {
            let reason = match (&rs.url, &rs.path) {
                (None, None) => Some("needs `url` or `path`"),
                (Some(_), Some(_)) => Some("use either `url` or `path`, not both"),
                (Some(u), None) if !(u.starts_with("http://") || u.starts_with("https://")) => {
                    Some("url must be http(s)://")
                }
                _ if !known(&rs.via) => Some("unknown `via` outbound"),
                _ => None,
            };
            if let Some(reason) = reason {
                return Err(ConfigError::Node { name: format!("rule-sets.{name}"), reason: reason.into() });
            }
        }
        if !known(&self.geoip.via) {
            return Err(ConfigError::Node { name: "geoip".into(), reason: "unknown `via` outbound".into() });
        }
        for (i, r) in rules.iter().enumerate() {
            if let RuleKind::RuleSet { name, .. } = &r.kind
                && !self.rule_sets.contains_key(name)
            {
                return Err(ConfigError::Rule {
                    index: i + 1,
                    text: self.rules.get(i).cloned().unwrap_or_default(),
                    reason: format!("unknown rule set `{name}` (define it under `rule-sets:`)"),
                });
            }
        }

        let (dns_upstreams, dns_rules) = validate_dns(&self.dns)?;
        if let Some(fake) = &self.dns.fake_ip
            && fake.range.prefix_len() > 30
        {
            return Err(ConfigError::Dns("fake-ip range is too small".into()));
        }
        // In TUN mode the OS resolver points at the TUN itself: using it as
        // an upstream would loop.
        if self.tun.is_some() && dns_rules.iter().any(|r| r.target == "system") {
            return Err(ConfigError::Dns(
                "tun mode needs explicit dns.servers (the `system` resolver would loop through the TUN)".into(),
            ));
        }
        Ok(Validated { config: self, rules, dns_upstreams, dns_rules })
    }
}

fn validate_dns(dns: &Dns) -> Result<(Vec<Upstream>, Vec<Rule>), ConfigError> {
    let err = |m: String| ConfigError::Dns(m);
    let mut names = HashSet::new();
    let mut upstreams = Vec::new();
    for s in &dns.servers {
        if !names.insert(s.name.as_str()) {
            return Err(err(format!("duplicate server name `{}`", s.name)));
        }
        upstreams.push(Upstream::parse(&s.address).map_err(|e| err(format!("server `{}`: {e}", s.name)))?);
    }
    for (s, up) in dns.servers.iter().zip(&upstreams) {
        let needs_bootstrap = up.endpoint().is_some_and(|e| e.ip().is_none());
        match (&s.bootstrap, needs_bootstrap) {
            (None, true) => {
                return Err(err(format!(
                    "server `{}` uses a hostname; add `bootstrap: <server with an IP address>`",
                    s.name
                )));
            }
            (Some(b), _) => {
                let Some(i) = dns.servers.iter().position(|x| &x.name == b) else {
                    return Err(err(format!("server `{}`: unknown bootstrap `{b}`", s.name)));
                };
                if upstreams[i].endpoint().is_some_and(|e| e.ip().is_none()) {
                    return Err(err(format!("bootstrap `{b}` must use an IP address")));
                }
            }
            _ => {}
        }
    }

    let mut rules = Vec::new();
    for (i, text) in dns.rules.iter().enumerate() {
        let rule = Rule::parse(text).map_err(|e| err(format!("rule #{} `{text}`: {e}", i + 1)))?;
        if matches!(rule.kind, RuleKind::IpCidr { .. } | RuleKind::GeoIp { .. } | RuleKind::RuleSet { .. }) {
            return Err(err(format!("rule #{} `{text}`: only domain rules are supported for DNS", i + 1)));
        }
        if !names.contains(rule.target.as_str()) {
            return Err(err(format!("rule #{} `{text}`: unknown server `{}`", i + 1, rule.target)));
        }
        rules.push(rule);
    }
    if !rules.is_empty() && dns.servers.is_empty() {
        return Err(err("rules need at least one server".into()));
    }
    if !matches!(rules.last(), Some(Rule { kind: RuleKind::Final, .. })) {
        let default = dns.servers.first().map_or("system".to_string(), |s| s.name.clone());
        rules.push(Rule { kind: RuleKind::Final, target: default });
    }
    Ok((upstreams, rules))
}

fn check_group_cycles(groups: &[Group]) -> Result<(), ConfigError> {
    let by_name: HashMap<&str, &Group> = groups.iter().map(|g| (g.name(), g)).collect();
    // 0 = unvisited, 1 = on stack, 2 = done
    let mut state: HashMap<&str, u8> = HashMap::new();

    fn visit<'a>(
        name: &'a str,
        by_name: &HashMap<&'a str, &'a Group>,
        state: &mut HashMap<&'a str, u8>,
        path: &mut Vec<&'a str>,
    ) -> Result<(), ConfigError> {
        match state.get(name) {
            Some(2) => return Ok(()),
            Some(1) => {
                path.push(name);
                return Err(ConfigError::GroupCycle(path.join(" -> ")));
            }
            _ => {}
        }
        let Some(group) = by_name.get(name) else { return Ok(()) };
        state.insert(name, 1);
        path.push(name);
        for m in group.members() {
            visit(m, by_name, state, path)?;
        }
        path.pop();
        state.insert(name, 2);
        Ok(())
    }

    for g in groups {
        visit(g.name(), &by_name, &mut state, &mut Vec::new())?;
    }
    Ok(())
}

/// JSON Schema for editor completion / validation of the YAML file.
pub fn json_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(Config)).expect("schema serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
version: 1
general:
  mixed: { port: 7890 }
nodes:
  - { name: hk, type: ss, server: 1.2.3.4, port: 443, method: 2022-blake3-aes-128-gcm, password: "AAAAAAAAAAAAAAAAAAAAAA==" }
groups:
  - { name: Proxy, type: select, use: [hk, DIRECT] }
rules:
  - "DOMAIN-SUFFIX,google.com,Proxy"
  - "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
  - "FINAL,Proxy"
"#;

    #[test]
    fn parses_sample() {
        let v = Config::from_yaml(SAMPLE).unwrap();
        assert_eq!(v.config.nodes.len(), 1);
        assert_eq!(v.rules.len(), 3);
        assert_eq!(v.config.general.mixed.unwrap().port, 7890);
    }

    #[test]
    fn parses_example_tls_nodes() {
        // The commented TLS examples in config/example.yaml must stay valid.
        let ex = include_str!("../../../config/example.yaml");
        let lines: Vec<&str> = ex
            .lines()
            .filter(|l| ["type: vless", "type: anytls", "type: hysteria2"].iter().any(|t| l.contains(t)))
            .map(|l| l.trim_start().trim_start_matches("# "))
            .collect();
        assert_eq!(lines.len(), 5);
        let extra: String = lines.iter().map(|l| format!("  {l}\n")).collect();
        let yaml = SAMPLE.replace("nodes:\n", &format!("nodes:\n{extra}"));
        let v = Config::from_yaml(&yaml).unwrap();
        assert_eq!(v.config.nodes.len(), 6);
    }

    #[test]
    fn hysteria2_ports() {
        assert_eq!(parse_ports("443, 20000-30000,5000:5001").unwrap(), [(443, 443), (20000, 30000), (5000, 5001)]);
        for bad in ["", "0", "30000-20000", "a-b", "70000"] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
        let node = |extra: &str| {
            let n = format!("  - {{ name: h, type: hysteria2, server: a.com, port: 443, password: p{extra} }}\n");
            Config::from_yaml(&SAMPLE.replace("nodes:\n", &format!("nodes:\n{n}")))
        };
        assert!(node(", ports: \"20000-30000\", hop-interval: 10").is_ok());
        assert!(node(", ports: \"20000-\"").is_err());
        assert!(node(", hop-interval: 1").is_err());
    }

    #[test]
    fn vision_flow_needs_tls() {
        let node = |extra: &str| {
            let n = format!(
                "  - {{ name: v, type: vless, server: a.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, flow: xtls-rprx-vision{extra} }}\n"
            );
            SAMPLE.replace("nodes:\n", &format!("nodes:\n{n}"))
        };
        let reality = ", reality: { public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0, short-id: ab }";
        assert!(Config::from_yaml(&node(reality)).is_ok());
        assert!(matches!(Config::from_yaml(&node("")), Err(ConfigError::Node { .. })));
        assert!(Config::from_yaml(&node(", tls: {}")).is_ok());
        let unknown = node(reality).replace("xtls-rprx-vision", "xtls-rprx-direct");
        assert!(matches!(Config::from_yaml(&unknown), Err(ConfigError::Node { .. })));
    }

    #[test]
    fn rejects_unknown_field() {
        let bad = SAMPLE.replace("port: 443,", "port: 443, pasword: x,");
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn rejects_unknown_target() {
        let bad = SAMPLE.replace("FINAL,Proxy", "FINAL,Nope");
        assert!(matches!(Config::from_yaml(&bad), Err(ConfigError::Rule { .. })));
    }

    #[test]
    fn rejects_cycle() {
        let bad = SAMPLE.replace(
            "groups:\n  - { name: Proxy, type: select, use: [hk, DIRECT] }",
            "groups:\n  - { name: Proxy, type: select, use: [B] }\n  - { name: B, type: select, use: [Proxy] }",
        );
        assert!(matches!(Config::from_yaml(&bad), Err(ConfigError::GroupCycle(_))));
    }

    #[test]
    fn implicit_final_direct() {
        let v = Config::from_yaml("version: 1\nrules: []\n").unwrap();
        assert_eq!(v.rules.len(), 1);
        assert_eq!(v.rules[0].target, "DIRECT");
    }

    #[test]
    fn test_groups() {
        let y = SAMPLE.replace(
            "groups:\n  - { name: Proxy, type: select, use: [hk, DIRECT] }",
            "groups:\n  - { name: Proxy, type: select, use: [Auto, DIRECT] }\n  - { name: Auto, type: url-test, use: [hk, DIRECT], interval: 60 }\n  - { name: F, type: fallback, use: [Auto, hk] }",
        );
        let v = Config::from_yaml(&y).unwrap();
        let Group::UrlTest(t) = &v.config.groups[1] else { panic!() };
        assert_eq!((t.interval, t.timeout, t.tolerance, t.url.as_str()), (60, 5000, 50, DEFAULT_TEST_URL));
        assert!(matches!(v.config.groups[2], Group::Fallback(_)));
        assert!(Config::from_yaml(&y.replace("interval: 60", "interval: 1")).is_err());
        assert!(Config::from_yaml(&y.replace("interval: 60", "interval: 60, url: ftp://x")).is_err());
    }

    #[test]
    fn rule_sets() {
        let y = SAMPLE.replace(
            "rules:\n",
            "rule-sets:\n  ads: { url: \"https://example.com/ads.list\" }\n  cn: { path: cn.txt, behavior: ipcidr, via: Proxy }\nrules:\n  - \"RULE-SET,ads,REJECT\"\n  - \"GEOIP,CN,DIRECT\"\n",
        );
        let v = Config::from_yaml(&y).unwrap();
        assert_eq!(v.config.rule_sets["cn"].behavior, Behavior::Ipcidr);
        assert_eq!(v.config.rule_sets["ads"].interval, 86_400);
        assert_eq!(v.config.geoip.url.as_deref(), Some(DEFAULT_GEOIP_URL));
        assert!(Config::from_yaml(&y.replace("RULE-SET,ads", "RULE-SET,nope")).is_err());
        assert!(Config::from_yaml(&y.replace("path: cn.txt, ", "")).is_err(), "needs url or path");
        assert!(Config::from_yaml(&y.replace("via: Proxy", "via: Nope")).is_err());
    }

    #[test]
    fn dns_section() {
        let y = r#"
version: 1
dns:
  servers:
    - { name: ali, address: "223.5.5.5" }
    - { name: g, address: "https://dns.google/dns-query", bootstrap: ali }
  rules: ["DOMAIN-SUFFIX,cn,ali"]
  fake-ip: {}
tun: {}
"#;
        assert!(matches!(Config::from_yaml("version: 1\ntun: {}\n"), Err(ConfigError::Dns(_))));
        let v = Config::from_yaml(y).unwrap();
        assert_eq!(v.dns_rules.len(), 2);
        assert_eq!(v.dns_rules[1].target, "ali");
        assert_eq!(v.config.dns.fake_ip.unwrap().range.to_string(), "198.18.0.0/15");
        assert_eq!(v.config.tun.unwrap().dns.to_string(), "172.19.0.2");

        let no_boot = y.replace(", bootstrap: ali", "");
        assert!(matches!(Config::from_yaml(&no_boot), Err(ConfigError::Dns(_))));
        let bad_target = y.replace("cn,ali", "cn,nope");
        assert!(matches!(Config::from_yaml(&bad_target), Err(ConfigError::Dns(_))));
        let v = Config::from_yaml("version: 1\n").unwrap();
        assert_eq!(v.dns_rules[0].target, "system");
    }

    #[test]
    fn tailscale_target() {
        let base = "version: 1\ngeneral: { mixed: { port: 7890 } }\nrules: [\"IP-CIDR,10.1.0.0/16,TAILSCALE\", \"FINAL,DIRECT\"]\n";
        assert!(Config::from_yaml(base).is_err(), "TAILSCALE needs a tailscale section");
        let on = format!("{base}tailscale: {{ hostname: mac, exit-node: vps }}\n");
        let v = Config::from_yaml(&on).unwrap();
        let t = v.config.tailscale.as_ref().unwrap();
        assert!(t.enabled && t.accept_routes && !t.ephemeral);
        assert_eq!(t.exit_node.as_deref(), Some("vps"));
        assert!(Config::from_yaml(&format!("{base}tailscale: {{ enabled: false }}\n")).is_err());
        let reserved = "version: 1\ngroups: [{ name: TAILSCALE, type: select, use: [DIRECT] }]\n";
        assert!(matches!(Config::from_yaml(reserved), Err(ConfigError::ReservedName(_))));
    }

    #[test]
    fn schema_builds() {
        let s = json_schema();
        assert!(s.to_string().contains("2022-blake3"));
    }
}
