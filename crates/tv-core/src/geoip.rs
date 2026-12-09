//! GeoIP country lookup (MaxMind `.mmdb`) and the built-in `LAN` set.

use std::net::IpAddr;

use maxminddb::{PathElement, Reader};

pub struct GeoIp {
    reader: Reader<Vec<u8>>,
}

impl GeoIp {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<GeoIp, String> {
        Reader::from_source(bytes).map(|reader| GeoIp { reader }).map_err(|e| format!("invalid mmdb: {e}"))
    }

    /// ISO country code (uppercase), e.g. "CN".
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let r = self.reader.lookup(ip).ok()?;
        r.decode_path::<String>(&[PathElement::Key("country"), PathElement::Key("iso_code")])
            .ok()
            .flatten()
            .map(|c| c.to_ascii_uppercase())
    }
}

/// Private, loopback, link-local and other non-routable addresses
/// (`GEOIP,LAN`). Works without a database.
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
pub(crate) mod test_mmdb {
    //! Minimal MaxMind DB writer (IPv4 tree, 24-bit records) for tests.

    use ipnet::Ipv4Net;

    #[derive(Clone, Copy)]
    enum Rec {
        Empty,
        Node(usize),
        Data(usize),
    }

    fn str_(out: &mut Vec<u8>, s: &str) {
        assert!(s.len() < 29);
        out.push(0x40 | s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    }

    fn u16_(out: &mut Vec<u8>, v: u16) {
        let b = v.to_be_bytes();
        let b: &[u8] = if v == 0 {
            &[]
        } else if v < 256 {
            &b[1..]
        } else {
            &b
        };
        out.push(0xA0 | b.len() as u8);
        out.extend_from_slice(b);
    }

    /// `entries`: (network, ISO country code).
    pub fn build(entries: &[(&str, &str)]) -> Vec<u8> {
        // Data section: one record per entry: {"country": {"iso_code": CODE}}.
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for (_, code) in entries {
            offsets.push(data.len());
            data.push(0xE1);
            str_(&mut data, "country");
            data.push(0xE1);
            str_(&mut data, "iso_code");
            str_(&mut data, code);
        }
        // Binary trie over 32 bits.
        let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
        for ((net, _), off) in entries.iter().zip(&offsets) {
            let net: Ipv4Net = net.parse().unwrap();
            let bits = u32::from(net.network());
            let mut node = 0;
            for depth in 0..net.prefix_len() {
                let bit = (bits >> (31 - depth) & 1) as usize;
                if depth + 1 == net.prefix_len() {
                    nodes[node][bit] = Rec::Data(*off);
                } else {
                    node = match nodes[node][bit] {
                        Rec::Node(n) => n,
                        _ => {
                            nodes.push([Rec::Empty, Rec::Empty]);
                            let n = nodes.len() - 1;
                            nodes[node][bit] = Rec::Node(n);
                            n
                        }
                    };
                }
            }
        }
        let n = nodes.len();
        let mut out = Vec::new();
        for node in &nodes {
            for r in node {
                let v = match *r {
                    Rec::Empty => n,
                    Rec::Node(i) => i,
                    Rec::Data(off) => n + 16 + off,
                } as u32;
                out.extend_from_slice(&v.to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        out.push(0xE9); // map, 9 entries
        str_(&mut out, "binary_format_major_version");
        u16_(&mut out, 2);
        str_(&mut out, "binary_format_minor_version");
        u16_(&mut out, 0);
        str_(&mut out, "build_epoch");
        out.extend_from_slice(&[0x01, 0x02, 0x01]); // uint64 = 1
        str_(&mut out, "database_type");
        str_(&mut out, "Test-Country");
        str_(&mut out, "description");
        out.push(0xE0);
        str_(&mut out, "ip_version");
        u16_(&mut out, 4);
        str_(&mut out, "languages");
        out.extend_from_slice(&[0x00, 0x04]); // empty array
        str_(&mut out, "node_count");
        out.push(0xC4);
        out.extend_from_slice(&(n as u32).to_be_bytes());
        str_(&mut out, "record_size");
        u16_(&mut out, 24);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup() {
        let db = test_mmdb::build(&[("1.0.0.0/8", "CN"), ("8.8.8.0/24", "US")]);
        let g = GeoIp::from_bytes(db).unwrap();
        assert_eq!(g.country("1.2.3.4".parse().unwrap()).as_deref(), Some("CN"));
        assert_eq!(g.country("8.8.8.8".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(g.country("8.8.9.1".parse().unwrap()), None);
        assert_eq!(g.country("::ffff:1.1.1.1".parse().unwrap()).as_deref(), Some("CN"));
        assert!(GeoIp::from_bytes(b"not a database".to_vec()).is_err());
    }

    #[test]
    fn lan() {
        for ip in ["10.1.1.1", "192.168.1.1", "172.20.0.1", "127.0.0.1", "169.254.1.1", "fd00::1", "fe80::1", "::1"] {
            assert!(is_lan(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "100.64.0.1", "2001:db8::1", "172.32.0.1"] {
            assert!(!is_lan(ip.parse().unwrap()), "{ip}");
        }
    }
}
