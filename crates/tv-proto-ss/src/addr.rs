//! SOCKS5-style address encoding used inside Shadowsocks headers.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tv_core::Address;

pub fn encode(a: &Address, out: &mut Vec<u8>) {
    match a {
        Address::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::Ip(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::Domain(h, p) => {
            let h = &h.as_bytes()[..h.len().min(255)];
            out.push(0x03);
            out.push(h.len() as u8);
            out.extend_from_slice(h);
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
}

pub fn encoded_len(a: &Address) -> usize {
    match a {
        Address::Ip(SocketAddr::V4(_)) => 7,
        Address::Ip(SocketAddr::V6(_)) => 19,
        Address::Domain(h, _) => 4 + h.len().min(255),
    }
}

/// Parses an address at the start of `b`; returns it and the bytes used.
pub fn decode(b: &[u8]) -> Option<(Address, usize)> {
    match *b.first()? {
        0x01 if b.len() >= 7 => {
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            Some((Address::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[5], b[6]]))), 7))
        }
        0x04 if b.len() >= 19 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?);
            Some((Address::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[17], b[18]]))), 19))
        }
        0x03 if b.len() >= 2 => {
            let n = b[1] as usize;
            if b.len() < 2 + n + 2 {
                return None;
            }
            let host = std::str::from_utf8(&b[2..2 + n]).ok()?;
            Some((Address::domain(host, u16::from_be_bytes([b[2 + n], b[3 + n]])), 4 + n))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for a in [
            Address::Ip("1.2.3.4:80".parse().unwrap()),
            Address::Ip("[2001:db8::1]:443".parse().unwrap()),
            Address::Domain("example.com".into(), 8443),
        ] {
            let mut v = Vec::new();
            encode(&a, &mut v);
            assert_eq!(v.len(), encoded_len(&a));
            v.extend_from_slice(b"rest");
            assert_eq!(decode(&v), Some((a, v.len() - 4)));
        }
        assert_eq!(decode(&[0x03, 5, b'a']), None);
        assert_eq!(decode(&[0x09]), None);
    }
}
