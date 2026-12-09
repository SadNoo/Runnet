//! Protocol sniffing: recover the domain of a connection that targets an IP,
//! from the TLS ClientHello SNI or the HTTP Host header, so domain rules
//! still apply to apps that bypass DNS.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Max bytes buffered while sniffing (a TLS record is at most 16 KiB + header).
const MAX_SNIFF: usize = 16 * 1024 + 5;

#[derive(Debug, PartialEq, Eq)]
pub enum Sniff {
    /// Found a host name.
    Host(String),
    /// Looks like the protocol but the data is incomplete; read more.
    NeedMore,
    /// Not TLS / HTTP, or no host present.
    No,
}

pub fn sniff(buf: &[u8]) -> Sniff {
    match tls_sni(buf) {
        Sniff::No => http_host(buf),
        other => other,
    }
}

/// Reads from `s` until a host is found, the data is clearly not TLS/HTTP,
/// or `timeout` passes. Returns everything read (to be forwarded first) and
/// the host, if any.
pub async fn sniff_stream<S: AsyncRead + Unpin>(s: &mut S, timeout: Duration) -> (Vec<u8>, Option<String>) {
    let mut buf = Vec::with_capacity(2048);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = [0u8; 4096];
    loop {
        let read = tokio::time::timeout_at(deadline, s.read(&mut chunk)).await;
        match read {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            // EOF, error or timeout: give up sniffing, keep what we have.
            _ => return (buf, None),
        }
        match sniff(&buf) {
            Sniff::Host(h) => return (buf, Some(h)),
            Sniff::No => return (buf, None),
            Sniff::NeedMore if buf.len() >= MAX_SNIFF => return (buf, None),
            Sniff::NeedMore => continue,
        }
    }
}

fn valid_host(h: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(h).ok()?.trim_end_matches('.').to_ascii_lowercase();
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && s.parse::<std::net::IpAddr>().is_err();
    ok.then_some(s)
}

/// Minimal reader over a byte slice that reports "need more" instead of panicking.
struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.i..self.i + n)?;
        self.i += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| b[0] as usize)
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    }
}

/// SNI from a TLS ClientHello. Handles a ClientHello spanning several TLS
/// records (large post-quantum key shares) by concatenating record payloads.
fn tls_sni(buf: &[u8]) -> Sniff {
    // Record header: type 22 (handshake), version 3.x.
    if buf.is_empty() || buf[0] != 0x16 {
        return Sniff::No;
    }
    if buf.len() >= 2 && buf[1] != 3 {
        return Sniff::No;
    }
    if buf.len() < 5 {
        return Sniff::NeedMore;
    }
    // Collect handshake bytes across consecutive handshake records.
    let mut hs = Vec::new();
    let mut i = 0;
    while i + 5 <= buf.len() && buf[i] == 0x16 {
        let len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
        let end = (i + 5 + len).min(buf.len());
        hs.extend_from_slice(&buf[i + 5..end]);
        if i + 5 + len > buf.len() {
            break;
        }
        i += 5 + len;
    }
    if hs.len() < 4 {
        return Sniff::NeedMore;
    }
    if hs[0] != 1 {
        return Sniff::No; // not a ClientHello
    }
    let body_len = (hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize;
    if hs.len() < 4 + body_len {
        return Sniff::NeedMore;
    }
    parse_client_hello(&hs[4..4 + body_len]).map_or(Sniff::No, Sniff::Host)
}

fn parse_client_hello(b: &[u8]) -> Option<String> {
    let mut c = Cur { b, i: 0 };
    c.take(2)?; // legacy version
    c.take(32)?; // random
    let sid = c.u8()?;
    c.take(sid)?;
    let suites = c.u16()?;
    c.take(suites)?;
    let comp = c.u8()?;
    c.take(comp)?;
    let ext_total = c.u16()?;
    let ext = c.take(ext_total)?;
    let mut e = Cur { b: ext, i: 0 };
    while e.i < ext.len() {
        let ty = e.u16()?;
        let len = e.u16()?;
        let data = e.take(len)?;
        if ty == 0 {
            // server_name: list_len(2) [type(1) len(2) name]...
            let mut s = Cur { b: data, i: 0 };
            let list = s.u16()?;
            let list = s.take(list)?;
            let mut l = Cur { b: list, i: 0 };
            while l.i < list.len() {
                let name_type = l.u8()?;
                let n = l.u16()?;
                let name = l.take(n)?;
                if name_type == 0 {
                    return valid_host(name);
                }
            }
        }
    }
    None
}

const METHODS: [&[u8]; 9] =
    [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];

/// Host header of an HTTP/1.x request.
fn http_host(buf: &[u8]) -> Sniff {
    let starts = METHODS.iter().any(|m| {
        let n = m.len().min(buf.len());
        buf[..n] == m[..n]
    });
    if !starts {
        return Sniff::No;
    }
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return Sniff::NeedMore;
    }
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let head = &buf[..head_end.unwrap_or(buf.len())];
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let v = std::str::from_utf8(&line[5..]).ok().map(str::trim).unwrap_or("");
            // Strip the port (IPv6 literals in brackets are not hosts anyway).
            let host = match v.rsplit_once(':') {
                Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.contains(']') => h,
                _ => v,
            };
            return valid_host(host.as_bytes()).map_or(Sniff::No, Sniff::Host);
        }
    }
    if head_end.is_some() || buf.len() >= MAX_SNIFF { Sniff::No } else { Sniff::NeedMore }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real-shaped ClientHello with SNI and extra extensions around it.
    fn client_hello(host: &str, padding: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        // supported_versions-ish dummy extension first.
        ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        // Big padding / key_share extension to force multi-segment hellos.
        ext.extend_from_slice(&[0x00, 0x15]);
        ext.extend_from_slice(&(padding as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0u8, padding));

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(32);
        body.extend_from_slice(&[9u8; 32]);
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls() {
        let ch = client_hello("WWW.Example.COM", 10);
        assert_eq!(sniff(&ch), Sniff::Host("www.example.com".into()));
        // Every truncation is NeedMore, never a wrong answer or panic.
        for n in 1..ch.len() {
            assert_eq!(sniff(&ch[..n]), Sniff::NeedMore, "prefix {n}");
        }
        let big = client_hello("pq.example.org", 1600);
        assert!(big.len() > 1500);
        assert_eq!(sniff(&big), Sniff::Host("pq.example.org".into()));
        // IP literal in SNI is not a host.
        assert_eq!(sniff(&client_hello("1.2.3.4", 0)), Sniff::No);
    }

    #[test]
    fn tls_split_into_two_records() {
        let ch = client_hello("split.example.net", 50);
        let hs = &ch[5..];
        let (a, b) = hs.split_at(40);
        let mut two = Vec::new();
        for part in [a, b] {
            two.extend_from_slice(&[0x16, 0x03, 0x01]);
            two.extend_from_slice(&(part.len() as u16).to_be_bytes());
            two.extend_from_slice(part);
        }
        assert_eq!(sniff(&two), Sniff::Host("split.example.net".into()));
    }

    #[test]
    fn http() {
        assert_eq!(
            sniff(b"GET / HTTP/1.1\r\nHost: Example.com:8080\r\nUA: x\r\n\r\n"),
            Sniff::Host("example.com".into())
        );
        assert_eq!(sniff(b"POST /x HTTP/1.1\r\nhost: api.example.com\r\n"), Sniff::Host("api.example.com".into()));
        assert_eq!(sniff(b"GE"), Sniff::NeedMore);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\nUser-Agent: x"), Sniff::NeedMore);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\n\r\n"), Sniff::No);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"), Sniff::No);
        assert_eq!(sniff(b"SSH-2.0-OpenSSH\r\n"), Sniff::No);
        assert_eq!(sniff(&[0x16, 0x01]), Sniff::No, "bad TLS version byte");
    }

    #[tokio::test]
    async fn stream_reassembles_segments() {
        let ch = client_hello("seg.example.com", 1800);
        let (mut a, mut b) = tokio::io::duplex(65536);
        let data = ch.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for part in data.chunks(1400) {
                b.write_all(part).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (buf, host) = sniff_stream(&mut a, Duration::from_secs(2)).await;
        assert_eq!(host.as_deref(), Some("seg.example.com"));
        assert_eq!(buf, ch, "everything read must be returned for forwarding");
    }

    #[tokio::test]
    async fn stream_times_out_on_silence() {
        let (mut a, _b) = tokio::io::duplex(1024);
        let start = std::time::Instant::now();
        let (buf, host) = sniff_stream(&mut a, Duration::from_millis(100)).await;
        assert!(buf.is_empty() && host.is_none());
        assert!(start.elapsed() < Duration::from_millis(500));
    }
}
