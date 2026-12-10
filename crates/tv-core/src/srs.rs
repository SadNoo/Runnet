//! sing-box binary rule sets (`.srs`), read-only.
//!
//! The format is not documented; this follows black-box observation of
//! `sing-box rule-set compile` output (no sing-box source was read):
//!
//! ```text
//! "SRS" | version u8 | zlib( uvarint rule_count | rule* )
//! rule    = 0x00 item* 0xff invert:u8                       (default rule)
//!         | 0x01 mode:u8 uvarint count rule* invert:u8      (logical; 0 = and, 1 = or)
//! item    = type:u8 data
//! strings = uvarint count (uvarint len, bytes)*
//! u16s    = uvarint count u16be*
//! ipset   = 0x01 count:u64be (uvarint len from, uvarint len to)*   (inclusive ranges)
//! domains = 0x00 leaves:words label_bitmap:words labels:bytes        (LOUDS trie)
//! words   = uvarint count u64be*
//! ```
//!
//! The domain trie holds reversed names: a plain key is an exact domain,
//! `name\n` a suffix (the domain and its subdomains, version 2+), and
//! `name.\r` subdomains only.
//!
//! Only what our rule sets can express is kept: default, non-inverted rules
//! whose items are all domain / IP items (OR-ed together by sing-box), or
//! all process items. Anything else (ports, networks, logical rules,
//! regexes...) is counted in `skipped`.

use std::io::Read;

use crate::ruleset::RuleSetData;

/// Inclusive IPv4 and IPv6 ranges.
type IpRanges = (Vec<(u32, u32)>, Vec<(u128, u128)>);

const MAGIC: &[u8; 3] = b"SRS";
/// Highest format version seen so far.
const MAX_VERSION: u8 = 4;
/// Decompressed size limit (large geosite lists are a few MB).
const MAX_BODY: u64 = 256 << 20;

pub fn is_srs(bytes: &[u8]) -> bool {
    bytes.len() > 4 && &bytes[..3] == MAGIC
}

pub fn decode(bytes: &[u8]) -> Result<RuleSetData, String> {
    if !is_srs(bytes) {
        return Err("not a .srs file".into());
    }
    let version = bytes[3];
    if version == 0 || version > MAX_VERSION {
        return Err(format!(".srs version {version} is not supported"));
    }
    let mut body = Vec::new();
    flate2::read::ZlibDecoder::new(&bytes[4..])
        .take(MAX_BODY)
        .read_to_end(&mut body)
        .map_err(|e| format!(".srs: bad compressed data: {e}"))?;
    let mut r = Reader { b: &body, pos: 0 };
    let mut set = RuleSetData::default();
    let count = r.uvarint()?;
    for _ in 0..count {
        let rule = r.rule(0)?;
        rule.apply(&mut set);
    }
    set.normalize_domains();
    Ok(set)
}

/// What one decoded rule contributes.
#[derive(Default)]
struct Rule {
    usable: bool,
    domains: Vec<Domain>,
    keywords: Vec<String>,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    process_names: Vec<String>,
    process_paths: Vec<String>,
    /// Items of the domain / IP group seen, and of the process group.
    has_dest: bool,
    has_process: bool,
    /// Items we cannot express (regex, ports, networks...).
    other: bool,
}

enum Domain {
    Exact(String),
    Suffix(String),
    Subdomains(String),
}

impl Rule {
    fn apply(self, set: &mut RuleSetData) {
        // Items of different groups are AND-ed by sing-box; we only keep
        // single-group rules.
        if !self.usable || self.other || (self.has_dest && self.has_process) {
            set.skipped += 1;
            return;
        }
        for d in self.domains {
            match d {
                Domain::Exact(d) => set.add_exact(d),
                Domain::Suffix(d) => set.add_suffix(d),
                Domain::Subdomains(d) => set.add_subdomains(d),
            }
        }
        for k in self.keywords {
            set.add_keyword(k.to_ascii_lowercase());
        }
        if !self.v4.is_empty() || !self.v6.is_empty() {
            set.add_ranges(self.v4, self.v6);
        }
        for n in self.process_names {
            set.add_process_name(&n);
        }
        for p in self.process_paths {
            set.add_process_path(&p);
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

fn eof() -> String {
    ".srs: unexpected end of data".into()
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.pos).ok_or_else(eof)?;
        self.pos += 1;
        Ok(v)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.b.len()).ok_or_else(eof)?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn uvarint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(".srs: varint too long".into())
    }

    /// A count, bounded by the bytes left (each element takes at least one).
    fn count(&mut self) -> Result<usize, String> {
        let n = self.uvarint()?;
        if n > (self.b.len() - self.pos) as u64 {
            return Err(eof());
        }
        Ok(n as usize)
    }

    fn u64be(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.bytes(8)?.try_into().unwrap()))
    }

    fn strings(&mut self) -> Result<Vec<String>, String> {
        let n = self.count()?;
        (0..n)
            .map(|_| {
                let len = self.count()?;
                Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
            })
            .collect()
    }

    fn skip_u16s(&mut self) -> Result<(), String> {
        let n = self.count()?;
        self.bytes(n * 2).map(|_| ())
    }

    fn words(&mut self) -> Result<Vec<u64>, String> {
        let n = self.count()?;
        (0..n).map(|_| self.u64be()).collect()
    }

    fn rule(&mut self, depth: usize) -> Result<Rule, String> {
        if depth > 32 {
            return Err(".srs: rules nested too deeply".into());
        }
        match self.u8()? {
            0 => {
                let mut rule = Rule { usable: true, ..Default::default() };
                loop {
                    let item = self.u8()?;
                    if item == 0xff {
                        break;
                    }
                    self.item(item, &mut rule)?;
                }
                if self.u8()? != 0 {
                    rule.usable = false; // inverted
                }
                Ok(rule)
            }
            1 => {
                let _mode = self.u8()?;
                let n = self.count()?;
                for _ in 0..n {
                    self.rule(depth + 1)?;
                }
                let _invert = self.u8()?;
                Ok(Rule::default())
            }
            t => Err(format!(".srs: unknown rule type {t}")),
        }
    }

    fn item(&mut self, item: u8, rule: &mut Rule) -> Result<(), String> {
        match item {
            2 => {
                rule.has_dest = true;
                rule.domains.extend(self.domains()?);
            }
            3 => {
                rule.has_dest = true;
                rule.keywords.extend(self.strings()?);
            }
            6 => {
                rule.has_dest = true;
                let (v4, v6) = self.ipset()?;
                rule.v4.extend(v4);
                rule.v6.extend(v6);
            }
            // Regex: same group as domains, but we cannot match it.
            4 => {
                rule.has_dest = true;
                rule.other = true;
                self.strings()?;
            }
            11 => {
                rule.has_process = true;
                rule.process_names.extend(self.strings()?);
            }
            12 => {
                rule.has_process = true;
                rule.process_paths.extend(self.strings()?);
            }
            // query_type, source_port, port
            0 | 7 | 9 => {
                rule.other = true;
                self.skip_u16s()?;
            }
            // network, port ranges, package_name, wifi ssid / bssid,
            // process_path_regex
            1 | 8 | 10 | 13 | 14 | 15 | 17 => {
                rule.other = true;
                self.strings()?;
            }
            5 => {
                rule.other = true;
                self.ipset()?;
            }
            // network_type
            18 => {
                rule.other = true;
                let n = self.count()?;
                self.bytes(n)?;
            }
            // network_is_expensive / network_is_constrained: no data
            19 | 20 => rule.other = true,
            t => return Err(format!(".srs: unsupported item type {t}")),
        }
        Ok(())
    }

    fn ipset(&mut self) -> Result<IpRanges, String> {
        if self.u8()? != 1 {
            return Err(".srs: unknown IP set version".into());
        }
        let n = self.u64be()?;
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for _ in 0..n {
            let fl = self.count()?;
            let from = self.bytes(fl)?;
            let tl = self.count()?;
            let to = self.bytes(tl)?;
            match (from.len(), to.len()) {
                (4, 4) => {
                    v4.push((u32::from_be_bytes(from.try_into().unwrap()), u32::from_be_bytes(to.try_into().unwrap())))
                }
                (16, 16) => v6
                    .push((u128::from_be_bytes(from.try_into().unwrap()), u128::from_be_bytes(to.try_into().unwrap()))),
                _ => return Err(".srs: bad IP range".into()),
            }
        }
        Ok((v4, v6))
    }

    /// The LOUDS trie: for each node in BFS order, a 0 bit per child and a
    /// closing 1 bit; `labels[i]` is the label of node `i + 1`; `leaves`
    /// marks the nodes where a key ends.
    fn domains(&mut self) -> Result<Vec<Domain>, String> {
        if self.u8()? != 0 {
            return Err(".srs: unknown domain set version".into());
        }
        let leaves = self.words()?;
        let bitmap = self.words()?;
        let n = self.count()?;
        let labels = self.bytes(n)?;
        let bit = |w: &[u64], i: usize| w.get(i / 64).is_some_and(|x| x >> (i % 64) & 1 == 1);

        // One 0 bit per label (edge) and one 1 bit per node (labels + 1).
        let total = labels.len() * 2 + 1;
        if total > bitmap.len() * 64 {
            return Err(".srs: domain trie bitmap truncated".into());
        }
        let mut parent: Vec<u32> = Vec::with_capacity(labels.len() + 1);
        parent.push(0);
        let mut node = 0u32;
        for i in 0..total {
            if bit(&bitmap, i) {
                node += 1;
            } else if parent.len() <= labels.len() {
                parent.push(node);
            } else {
                return Err(".srs: domain trie does not match its labels".into());
            }
        }
        if parent.len() != labels.len() + 1 {
            return Err(".srs: domain trie does not match its labels".into());
        }
        let mut out = Vec::new();
        let mut key = Vec::new();
        for id in 1..parent.len() {
            if !bit(&leaves, id) {
                continue;
            }
            key.clear();
            let mut cur = id;
            while cur != 0 {
                key.push(labels[cur - 1]);
                cur = parent[cur] as usize;
            }
            // `key` is now the stored (reversed) key, reversed: the domain.
            let s = String::from_utf8_lossy(&key).to_ascii_lowercase();
            out.push(if let Some(d) = s.strip_prefix('\n') {
                Domain::Suffix(d.to_string())
            } else if let Some(d) = s.strip_prefix("\r.") {
                Domain::Subdomains(d.to_string())
            } else if let Some(d) = s.strip_prefix('\r') {
                Domain::Subdomains(d.to_string())
            } else {
                Domain::Exact(s)
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srs(version: u8, body: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(body).unwrap();
        let mut out = b"SRS".to_vec();
        out.push(version);
        out.extend(z.finish().unwrap());
        out
    }

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    // Bodies as produced by `sing-box rule-set compile` for small inputs.

    #[test]
    fn exact_domains() {
        // {"domain": ["a.b", "c.d"]}
        let s = decode(&srs(
            1,
            &hex("01 00 02 00 01 00 00 00 00 00 00 00 60 01 00 00 00 00 00 00 1d 54 06 62 64 2e 2e 61 63 ff 00"),
        ))
        .unwrap();
        assert!(s.matches_domain("a.b") && s.matches_domain("c.d"));
        assert!(!s.matches_domain("x.a.b"));
        assert_eq!(s.skipped, 0);
    }

    #[test]
    fn suffix_v1_and_v2() {
        // v1 {"domain_suffix": ["a.b"]}: exact + subdomains-only entries.
        let s = decode(&srs(
            1,
            &hex("01 00 02 00 01 00 00 00 00 00 00 00 28 01 00 00 00 00 00 00 06 aa 05 62 2e 61 2e 0d ff 00"),
        ))
        .unwrap();
        assert!(s.matches_domain("a.b") && s.matches_domain("x.y.a.b") && !s.matches_domain("xa.b"));
        // v1 {"domain_suffix": [".a.b"]}: subdomains only.
        let s = decode(&srs(
            1,
            &hex("01 00 02 00 01 00 00 00 00 00 00 00 20 01 00 00 00 00 00 00 06 aa 05 62 2e 61 2e 0d ff 00"),
        ))
        .unwrap();
        assert!(!s.matches_domain("a.b") && s.matches_domain("x.a.b"));
        // v2 {"domain_suffix": ["c.d"]}
        let s = decode(&srs(
            2,
            &hex("01 00 02 00 01 00 00 00 00 00 00 00 10 01 00 00 00 00 00 00 01 aa 04 64 2e 63 0a ff 00"),
        ))
        .unwrap();
        assert!(s.matches_domain("c.d") && s.matches_domain("x.c.d") && !s.matches_domain("xc.d"));
        // v2 {"domain": ["a.b"], "domain_suffix": ["c.d"]}
        let s = decode(&srs(
            2,
            &hex("01 00 02 00 01 00 00 00 00 00 00 00 a0 01 00 00 00 00 00 00 6d 54 07 62 64 2e 2e 61 63 0a ff 00"),
        ))
        .unwrap();
        assert!(s.matches_domain("a.b") && !s.matches_domain("x.a.b"));
        assert!(s.matches_domain("c.d") && s.matches_domain("x.c.d"));
    }

    #[test]
    fn keywords_ips_processes() {
        // [{"domain_keyword": ["ab"]}, {"ip_cidr": ["1.0.0.0/8","2.0.0.0/8","::1/128"]}, {"process_name": ["Safari"]}]
        let body = hex("03 00 03 01 02 61 62 ff 00 \
             00 06 01 00 00 00 00 00 00 00 02 04 01 00 00 00 04 02 ff ff ff 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 ff 00 \
             00 0b 01 06 53 61 66 61 72 69 ff 00");
        let s = decode(&srs(1, &body)).unwrap();
        assert!(s.matches_domain("xaby.com"));
        assert!(s.matches_ip("1.2.3.4".parse().unwrap()) && s.matches_ip("2.255.0.1".parse().unwrap()));
        assert!(!s.matches_ip("3.0.0.0".parse().unwrap()));
        assert!(s.matches_ip("::1".parse().unwrap()));
        let safari =
            crate::process::ProcessInfo { pid: 1, path: "/Applications/Safari.app/Contents/MacOS/Safari".into() };
        assert!(s.has_process_rules() && s.matches_process(&safari));
    }

    #[test]
    fn unrepresentable_rules_are_skipped() {
        // [{"domain": ["a.b"], "invert": true}, {"port": [443]},
        //  {"type": "logical", "mode": "and", "rules": [{"domain": ["a.b"]}, {"port": [80]}]},
        //  {"domain_keyword": ["x"], "process_name": ["y"]}, {"domain_keyword": ["ok"]}]
        let body = hex("05 00 02 00 01 00 00 00 00 00 00 00 08 01 00 00 00 00 00 00 00 6a 03 62 2e 61 ff 01 \
             00 09 01 01 bb ff 00 \
             01 00 02 00 02 00 01 00 00 00 00 00 00 00 08 01 00 00 00 00 00 00 00 6a 03 62 2e 61 ff 00 00 09 01 00 50 ff 00 00 \
             00 03 01 01 78 0b 01 01 79 ff 00 \
             00 03 01 02 6f 6b ff 00");
        let s = decode(&srs(1, &body)).unwrap();
        assert_eq!(s.skipped, 4);
        assert!(!s.matches_domain("a.b") && !s.matches_domain("x.com"));
        assert!(s.matches_domain("ok.com"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"SRS\x01not zlib").is_err());
        assert!(decode(&srs(9, &[0])).is_err());
        assert!(decode(&srs(1, &hex("01 00 63 ff 00"))).is_err(), "unknown item");
        assert!(decode(&srs(1, &hex("05 00"))).is_err(), "truncated");
        assert!(decode(&srs(1, &hex("01 00 02 00 ff"))).is_err(), "huge count");
        assert!(!is_srs(b"DOMAIN,a.com"));
    }
}
