//! Small parsing helpers shared by the formats.

use base64::Engine;

/// `%XX` decoding (and `+` kept as is).
pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Percent-encodes everything except unreserved characters.
pub fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// Base64 in any of the usual flavours (standard / url-safe, padded or not).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = clean.trim_end_matches('=');
    let e = base64::engine::general_purpose::STANDARD_NO_PAD;
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    e.decode(trimmed).or_else(|_| u.decode(trimmed)).ok()
}

pub fn b64url_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Go-style duration (`30s`, `3m`, `1h30m`, `500ms`) or a bare number of
/// seconds, in seconds (rounded down, sub-second values to 1).
pub fn parse_duration_secs(s: &str) -> Option<u64> {
    parse_duration_ms(s).map(|ms| if ms > 0 && ms < 1000 { 1 } else { ms / 1000 })
}

pub fn parse_duration_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Some(n * 1000);
    }
    let mut total = 0f64;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphabetic() {
                unit.push(n);
                chars.next();
            } else {
                break;
            }
        }
        let v: f64 = num.parse().ok()?;
        num.clear();
        total += v * match unit.as_str() {
            "ms" => 1.0,
            "s" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            _ => return None,
        };
        any = true;
    }
    if !num.is_empty() || !any {
        return None;
    }
    Some(total as u64)
}

/// Seconds as a Go duration: `90` → `1m30s`.
pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let mut out = String::new();
    if h > 0 {
        out.push_str(&format!("{h}h"));
    }
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if s > 0 || out.is_empty() {
        out.push_str(&format!("{s}s"));
    }
    out
}

/// Bandwidth in Mbps from `100`, `100 Mbps`, `1 Gbps`, `500kbps`...
pub fn parse_mbps(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    let split = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let v: f64 = s[..split].parse().ok()?;
    let unit = s[split..].trim().trim_end_matches("/s").trim_end_matches("ps");
    let mbps = match unit {
        "" | "m" | "mb" | "mbit" => v,
        "g" | "gb" | "gbit" => v * 1000.0,
        "k" | "kb" | "kbit" => v / 1000.0,
        "t" | "tb" | "tbit" => v * 1_000_000.0,
        _ => return None,
    };
    Some((mbps.round() as u64).max(1))
}

/// A short rule-set name from its URL: `.../ChinaMax.list` → `chinamax`.
pub fn name_from_url(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("rules");
    let stem = last.split('.').next().unwrap_or(last);
    let n: String = stem
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    if n.is_empty() { "rules".into() } else { n }
}

/// Picks `base`, `base-2`, `base-3`... not yet in `taken`.
pub fn unique(base: &str, taken: &impl Fn(&str) -> bool) -> String {
    if !taken(base) {
        return base.into();
    }
    (2..).map(|i| format!("{base}-{i}")).find(|n| !taken(n)).unwrap()
}

// ---- node constructors (all optional fields at their defaults) ----

use runnet_config::{AnytlsNode, Hysteria2Node, MieruNode, RealityConfig, SsNode, TlsConfig, VlessNode};

pub fn ss(name: &str, server: &str, port: u16, method: &str, password: &str, udp: bool) -> SsNode {
    SsNode {
        name: name.into(),
        server: server.into(),
        port,
        method: method.to_ascii_lowercase(),
        password: password.into(),
        udp,
    }
}

pub fn vless(name: &str, server: &str, port: u16, uuid: &str) -> VlessNode {
    VlessNode {
        name: name.into(),
        server: server.into(),
        port,
        uuid: uuid.into(),
        flow: None,
        tls: None,
        reality: None,
        udp: true,
    }
}

pub fn reality(public_key: &str, short_id: &str) -> RealityConfig {
    RealityConfig { public_key: public_key.into(), short_id: short_id.into() }
}

pub fn anytls(name: &str, server: &str, port: u16, password: &str) -> AnytlsNode {
    AnytlsNode {
        name: name.into(),
        server: server.into(),
        port,
        password: password.into(),
        tls: TlsConfig::default(),
        idle_session_timeout: 60,
        udp: true,
    }
}

pub fn hysteria2(name: &str, server: &str, port: u16, password: &str) -> Hysteria2Node {
    Hysteria2Node {
        name: name.into(),
        server: server.into(),
        port,
        password: password.into(),
        tls: TlsConfig::default(),
        obfs: None,
        obfs_password: None,
        up: None,
        down: None,
        ports: None,
        hop_interval: None,
        udp: true,
    }
}

pub fn mieru(name: &str, server: &str, port: u16, username: &str, password: &str) -> MieruNode {
    MieruNode {
        name: name.into(),
        server: server.into(),
        port,
        username: username.into(),
        password: password.into(),
        transport: "tcp".into(),
        udp: true,
    }
}

/// Port from a value that may be a range (`443`, `"443"`, `"20000-30000"`);
/// a range keeps its first port, and `hopping` reports it.
pub fn first_port(s: &str, hopping: &mut bool) -> Option<u16> {
    let s = s.trim();
    if let Ok(p) = s.parse() {
        return Some(p);
    }
    *hopping = true;
    s.split([',', '-', ':']).next()?.trim().parse().ok()
}

/// A port list in any of the usual spellings (`20000-30000`, `20000:30000`,
/// `443;8443`, `["443", "2000:3000"]` joined) in ours: `443,20000-30000`.
pub fn norm_ports(s: &str) -> Option<String> {
    let s = s.replace(';', ",");
    let r = runnet_config::parse_ports(&s).ok()?;
    Some(r.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(","))
}

/// Whether a port spec is more than one port.
pub fn is_multi(s: &str) -> bool {
    s.parse::<u16>().is_err()
}

/// SS ciphers we implement.
pub const SS_METHODS: [&str; 6] = [
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("3m"), Some(180));
        assert_eq!(parse_duration_secs("1h30m"), Some(5400));
        assert_eq!(parse_duration_secs("300"), Some(300));
        assert_eq!(parse_duration_secs("500ms"), Some(1));
        assert_eq!(parse_duration_ms("1.5s"), Some(1500));
        assert_eq!(parse_duration_secs("x"), None);
        assert_eq!(parse_duration_secs("10"), Some(10));
        assert_eq!(fmt_duration(90), "1m30s");
        assert_eq!(fmt_duration(0), "0s");
        assert_eq!(fmt_duration(3600), "1h");
    }

    #[test]
    fn bandwidth() {
        assert_eq!(parse_mbps("100"), Some(100));
        assert_eq!(parse_mbps("30 Mbps"), Some(30));
        assert_eq!(parse_mbps("1 Gbps"), Some(1000));
        assert_eq!(parse_mbps("1.5gbps"), Some(1500));
        assert_eq!(parse_mbps("fast"), None);
    }

    #[test]
    fn percent_and_base64() {
        assert_eq!(pct_decode("a%20b%E4%BD%A0"), "a b你");
        assert_eq!(pct_decode("100%"), "100%");
        assert_eq!(pct_encode("香港 01"), "%E9%A6%99%E6%B8%AF%2001");
        assert_eq!(b64_decode("YWJj").unwrap(), b"abc");
        assert_eq!(b64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(b64_decode("-_8").unwrap(), vec![0xfb, 0xff]);
    }

    #[test]
    fn rule_set_names() {
        assert_eq!(name_from_url("https://x.com/a/ChinaMax.list"), "chinamax");
        assert_eq!(name_from_url("https://x.com/a/apple.yaml?raw=1"), "apple");
    }
}
