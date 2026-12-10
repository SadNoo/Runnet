//! AnyTLS padding scheme (per the protocol description in anytls-go
//! docs/protocol.md): how the first packets of a session are split and padded.

use std::collections::HashMap;

use md5::{Digest, Md5};

pub const DEFAULT_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send a packet of this many bytes (TLS plaintext), random in the range.
    Size(usize, usize),
    /// Stop here if no user data is left.
    Check,
}

#[derive(Debug, Clone)]
pub struct PaddingScheme {
    pub raw: String,
    pub md5: String,
    pub stop: u32,
    pub packets: HashMap<u32, Vec<Step>>,
}

impl PaddingScheme {
    pub fn parse(raw: &str) -> Option<PaddingScheme> {
        let mut stop = None;
        let mut packets = HashMap::new();
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (k, v) = line.split_once('=')?;
            if k == "stop" {
                stop = Some(v.trim().parse().ok()?);
                continue;
            }
            let idx: u32 = k.trim().parse().ok()?;
            let mut steps = Vec::new();
            for part in v.split(',').map(str::trim) {
                if part == "c" {
                    steps.push(Step::Check);
                } else {
                    let (lo, hi) = part.split_once('-')?;
                    let (lo, hi): (usize, usize) = (lo.parse().ok()?, hi.parse().ok()?);
                    if lo > hi {
                        return None;
                    }
                    steps.push(Step::Size(lo, hi));
                }
            }
            packets.insert(idx, steps);
        }
        let md5 = Md5::digest(raw.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        Some(PaddingScheme { raw: raw.to_string(), md5, stop: stop?, packets })
    }

    pub fn default_scheme() -> PaddingScheme {
        PaddingScheme::parse(DEFAULT_SCHEME).expect("valid default scheme")
    }

    /// Length of padding0 (sent with the authentication).
    pub fn padding0(&self) -> usize {
        match self.packets.get(&0).and_then(|s| s.first()) {
            Some(Step::Size(lo, hi)) => rand::random_range(*lo..=*hi),
            _ => 0,
        }
    }

    /// Splits one logical write (`data`, already framed) into the packets to
    /// send for packet number `pkt`. Missing payload is filled with waste
    /// frames built by `waste(len)`.
    pub fn packetize(&self, pkt: u32, data: Vec<u8>, waste: impl Fn(usize) -> Vec<u8>) -> Vec<Vec<u8>> {
        let steps = match self.packets.get(&pkt) {
            Some(s) if pkt < self.stop => s,
            _ => return vec![data],
        };
        let mut out = Vec::new();
        let mut rest = data;
        for step in steps {
            match *step {
                Step::Check => {
                    if rest.is_empty() {
                        return out;
                    }
                }
                Step::Size(lo, hi) => {
                    let size = rand::random_range(lo..=hi);
                    if rest.len() > size {
                        let tail = rest.split_off(size);
                        out.push(std::mem::replace(&mut rest, tail));
                    } else if !rest.is_empty() {
                        let mut p = std::mem::take(&mut rest);
                        // A waste frame has a 7-byte header.
                        if size > p.len() + 7 {
                            p.extend(waste(size - p.len() - 7));
                        }
                        out.push(p);
                    } else if size >= 7 {
                        out.push(waste(size - 7));
                    }
                }
            }
        }
        if !rest.is_empty() {
            out.push(rest);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waste(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; 7];
        v[5..7].copy_from_slice(&(n as u16).to_be_bytes());
        v.extend(std::iter::repeat_n(0, n));
        v
    }

    #[test]
    fn parse_default() {
        let s = PaddingScheme::default_scheme();
        assert_eq!(s.stop, 8);
        assert_eq!(s.packets[&0], vec![Step::Size(30, 30)]);
        assert_eq!(s.packets[&2].len(), 9);
        assert_eq!(s.padding0(), 30);
        assert_eq!(s.md5.len(), 32);
        assert!(PaddingScheme::parse("stop=x").is_none());
        assert!(PaddingScheme::parse("0=5-1\nstop=1").is_none());
    }

    #[test]
    fn packetize_rules() {
        let s = PaddingScheme::parse("stop=4\n1=100-100\n2=10-10,c,50-50\n3=20-20").unwrap();
        // Short data is padded up to the packet size.
        let p = s.packetize(1, vec![1; 30], waste);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].len(), 100);
        // Data longer than all steps: split, the rest sent as is.
        let p = s.packetize(2, vec![1; 100], waste);
        assert_eq!(p.iter().map(Vec::len).collect::<Vec<_>>(), vec![10, 50, 40]);
        // `c` stops when data ran out.
        let p = s.packetize(2, vec![1; 10], waste);
        assert_eq!(p.iter().map(Vec::len).collect::<Vec<_>>(), vec![10]);
        // Past `stop`: unchanged.
        let p = s.packetize(9, vec![1; 5], waste);
        assert_eq!(p, vec![vec![1; 5]]);
        // Payload bytes are preserved in order.
        let data: Vec<u8> = (0..100).collect();
        let joined: Vec<u8> = s.packetize(2, data.clone(), waste).concat();
        assert_eq!(&joined[..100], &data[..]);
    }
}
