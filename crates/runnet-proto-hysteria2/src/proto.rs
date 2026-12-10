//! Hysteria 2 messages (TCP request / response, UDP message + fragments).

use std::collections::HashMap;
use std::io;

use runnet_core::Address;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TCP_REQUEST: u64 = 0x401;
const MAX_VARINT: u64 = (1 << 62) - 1;

pub fn put_varint(v: u64, out: &mut Vec<u8>) {
    debug_assert!(v <= MAX_VARINT);
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

pub fn varint_len(v: u64) -> usize {
    match v {
        0..64 => 1,
        64..16384 => 2,
        16384..1073741824 => 4,
        _ => 8,
    }
}

/// Decodes a varint from the front of `b`: (value, bytes used).
pub fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = (first & 0x3F) as u64;
    for x in &b[1..len] {
        v = (v << 8) | *x as u64;
    }
    Some((v, len))
}

pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let first = r.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut v = (first & 0x3F) as u64;
    for _ in 1..len {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

/// `host:port`, with brackets around IPv6.
pub fn addr_string(a: &Address) -> String {
    a.to_string()
}

fn padding(lo: usize, hi: usize) -> Vec<u8> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let n = rand::random_range(lo..hi);
    (0..n).map(|_| CHARS[rand::random_range(0..CHARS.len())]).collect()
}

pub fn padding_string(lo: usize, hi: usize) -> String {
    String::from_utf8(padding(lo, hi)).expect("ascii")
}

pub fn tcp_request(target: &Address) -> Vec<u8> {
    let addr = addr_string(target);
    let pad = padding(64, 512);
    let mut out = Vec::with_capacity(16 + addr.len() + pad.len());
    put_varint(TCP_REQUEST, &mut out);
    put_varint(addr.len() as u64, &mut out);
    out.extend_from_slice(addr.as_bytes());
    put_varint(pad.len() as u64, &mut out);
    out.extend_from_slice(&pad);
    out
}

/// Reads the TCP response; Err if the server refused.
pub async fn read_tcp_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<()> {
    let status = r.read_u8().await?;
    let mlen = read_varint(r).await?;
    if mlen > 4096 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "hysteria2: response message too long"));
    }
    let mut msg = vec![0u8; mlen as usize];
    r.read_exact(&mut msg).await?;
    let plen = read_varint(r).await?;
    if plen > 65536 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "hysteria2: response padding too long"));
    }
    tokio::io::copy(&mut r.take(plen), &mut tokio::io::sink()).await?;
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("hysteria2: server could not connect: {}", String::from_utf8_lossy(&msg)),
        ));
    }
    Ok(())
}

/// Encodes one UDP packet as one or more datagrams of at most `max` bytes.
/// Returns an empty list if it cannot fit in 255 fragments.
pub fn udp_messages(sid: u32, pkt_id: u16, target: &str, data: &[u8], max: usize) -> Vec<Vec<u8>> {
    let header = 8 + varint_len(target.len() as u64) + target.len();
    let msg = |frag: u8, count: u8, chunk: &[u8]| {
        let mut m = Vec::with_capacity(header + chunk.len());
        m.extend_from_slice(&sid.to_be_bytes());
        m.extend_from_slice(&pkt_id.to_be_bytes());
        m.push(frag);
        m.push(count);
        put_varint(target.len() as u64, &mut m);
        m.extend_from_slice(target.as_bytes());
        m.extend_from_slice(chunk);
        m
    };
    if header + data.len() <= max {
        return vec![msg(0, 1, data)];
    }
    if max <= header {
        return Vec::new();
    }
    let per = max - header;
    let count = data.len().div_ceil(per);
    if count > 255 {
        return Vec::new();
    }
    data.chunks(per).enumerate().map(|(i, c)| msg(i as u8, count as u8, c)).collect()
}

pub struct UdpMessage<'a> {
    pub sid: u32,
    pub pkt_id: u16,
    pub frag: u8,
    pub count: u8,
    pub addr: &'a str,
    pub data: &'a [u8],
}

pub fn parse_udp(b: &[u8]) -> Option<UdpMessage<'_>> {
    if b.len() < 9 {
        return None;
    }
    let (alen, used) = get_varint(&b[8..])?;
    let start = 8 + used;
    let end = start.checked_add(usize::try_from(alen).ok()?)?;
    if end > b.len() {
        return None;
    }
    Some(UdpMessage {
        sid: u32::from_be_bytes(b[0..4].try_into().ok()?),
        pkt_id: u16::from_be_bytes([b[4], b[5]]),
        frag: b[6],
        count: b[7],
        addr: std::str::from_utf8(&b[start..end]).ok()?,
        data: &b[end..],
    })
}

/// Reassembles fragmented packets, one packet in progress per session (a
/// new packet id drops the unfinished one, like a lost fragment would).
#[derive(Default)]
pub struct Defrag {
    pending: HashMap<u32, Pending>,
}

struct Pending {
    pkt_id: u16,
    frags: Vec<Option<Vec<u8>>>,
    got: usize,
}

impl Defrag {
    /// Returns the complete payload once all fragments arrived.
    pub fn push(&mut self, m: &UdpMessage<'_>) -> Option<Vec<u8>> {
        if m.count <= 1 {
            return Some(m.data.to_vec());
        }
        if m.frag >= m.count {
            return None;
        }
        let p = self.pending.entry(m.sid).or_insert_with(|| Pending { pkt_id: m.pkt_id, frags: Vec::new(), got: 0 });
        if p.pkt_id != m.pkt_id || p.frags.len() != m.count as usize {
            *p = Pending { pkt_id: m.pkt_id, frags: vec![None; m.count as usize], got: 0 };
        }
        let slot = &mut p.frags[m.frag as usize];
        if slot.is_none() {
            *slot = Some(m.data.to_vec());
            p.got += 1;
        }
        if p.got < p.frags.len() {
            return None;
        }
        let p = self.pending.remove(&m.sid)?;
        Some(p.frags.into_iter().flatten().flatten().collect())
    }

    pub fn forget(&mut self, sid: u32) {
        self.pending.remove(&sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for v in [0u64, 63, 64, 16383, 16384, 1 << 30, MAX_VARINT] {
            let mut b = Vec::new();
            put_varint(v, &mut b);
            assert_eq!(b.len(), varint_len(v));
            assert_eq!(get_varint(&b), Some((v, b.len())));
        }
        let mut b = Vec::new();
        put_varint(TCP_REQUEST, &mut b);
        assert_eq!(b, [0x44, 0x01]);
    }

    #[test]
    fn fragments_roundtrip() {
        let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let msgs = udp_messages(7, 3, "example.com:53", &data, 1200);
        assert_eq!(msgs.len(), 5);
        assert!(msgs.iter().all(|m| m.len() <= 1200));
        let mut d = Defrag::default();
        // Out of order, with a duplicate.
        let order = [4, 0, 2, 2, 1];
        for i in order {
            assert!(d.push(&parse_udp(&msgs[i]).unwrap()).is_none());
        }
        let last = parse_udp(&msgs[3]).unwrap();
        assert_eq!(last.addr, "example.com:53");
        assert_eq!(d.push(&last).unwrap(), data);
        // Small packets are not fragmented.
        let one = udp_messages(7, 4, "1.2.3.4:5", b"hi", 1200);
        assert_eq!(one.len(), 1);
        let m = parse_udp(&one[0]).unwrap();
        assert_eq!((m.sid, m.count, m.data), (7, 1, &b"hi"[..]));
    }

    #[test]
    fn ipv6_address_string() {
        let a = Address::Ip("[::1]:443".parse().unwrap());
        assert_eq!(addr_string(&a), "[::1]:443");
    }
}
