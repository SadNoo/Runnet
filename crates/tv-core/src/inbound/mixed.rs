//! HTTP proxy + SOCKS5 on a single port. The first byte decides:
//! `0x05` is SOCKS5, anything else is parsed as HTTP.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::address::Address;
use crate::engine::Engine;

const TAG: &str = "mixed";
const MAX_HTTP_HEAD: usize = 16 * 1024;

pub async fn serve(listener: TcpListener, engine: Arc<Engine>) -> io::Result<()> {
    tracing::info!("mixed inbound listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = listener.accept().await?;
        let engine = engine.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, peer, &engine).await {
                tracing::debug!(%peer, "mixed inbound: {e}");
            }
        });
    }
}

async fn handle(stream: TcpStream, peer: SocketAddr, engine: &Engine) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await? == 0 {
        return Ok(());
    }
    if first[0] == 0x05 { socks5(stream, peer, engine).await } else { http(stream, peer, engine).await }
}

// ---------------------------------------------------------------- SOCKS5

const REP_OK: u8 = 0x00;
const REP_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_REFUSED: u8 = 0x05;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

async fn socks5(mut s: TcpStream, peer: SocketAddr, engine: &Engine) -> io::Result<()> {
    // Greeting: VER NMETHODS METHODS...
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        s.write_all(&[0x05, 0xff]).await?;
        return Err(invalid("socks5: client offers no supported auth method"));
    }
    s.write_all(&[0x05, 0x00]).await?;

    // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(invalid("socks5: bad request version"));
    }
    let target = match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Address::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[4], b[5]])))
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap());
            Address::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[16], b[17]])))
        }
        0x03 => {
            let len = s.read_u8().await? as usize;
            let mut b = vec![0u8; len + 2];
            s.read_exact(&mut b).await?;
            let host = std::str::from_utf8(&b[..len]).map_err(|_| invalid("socks5: non-utf8 domain"))?;
            Address::domain(host, u16::from_be_bytes([b[len], b[len + 1]]))
        }
        _ => {
            reply(&mut s, REP_ATYP_UNSUPPORTED).await?;
            return Err(invalid("socks5: unsupported address type"));
        }
    };
    if req[1] != 0x01 {
        // UDP ASSOCIATE arrives together with UDP relay support.
        reply(&mut s, REP_CMD_UNSUPPORTED).await?;
        return Err(invalid("socks5: only CONNECT is supported"));
    }

    match engine.connect(peer, TAG, &target).await {
        Ok(conn) => {
            reply(&mut s, REP_OK).await?;
            conn.relay(&mut s).await;
            Ok(())
        }
        Err(e) => {
            reply(&mut s, socks_error_code(&e)).await?;
            Ok(())
        }
    }
}

async fn reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    // BND.ADDR is unused by virtually every client; report 0.0.0.0:0.
    s.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await
}

fn socks_error_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => REP_REFUSED,
        io::ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
        io::ErrorKind::TimedOut | io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            REP_HOST_UNREACHABLE
        }
        _ => REP_FAILURE,
    }
}

// ---------------------------------------------------------------- HTTP

async fn http(mut s: TcpStream, peer: SocketAddr, engine: &Engine) -> io::Result<()> {
    let (head_len, buf) = read_http_head(&mut s).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !req.parse(&buf[..head_len]).map_err(|e| invalid(format!("http: {e}")))?.is_complete() {
        return Err(invalid("http: incomplete head"));
    }
    let method = req.method.unwrap_or_default();
    let path = req.path.unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = Address::parse_authority(path) else {
            s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
            return Err(invalid(format!("http: bad CONNECT authority `{path}`")));
        };
        let leftover = buf[head_len..].to_vec();
        match engine.connect(peer, TAG, &target).await {
            Ok(mut conn) => {
                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                if !leftover.is_empty() {
                    conn.stream.write_all(&leftover).await?;
                }
                conn.relay(&mut s).await;
            }
            Err(e) => s.write_all(http_error(&e)).await?,
        }
        return Ok(());
    }

    // Plain proxy request: absolute-form URI `http://host[:port]/path`.
    let Some((target, origin_path)) = split_absolute_uri(path) else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
        return Err(invalid(format!("http: not a proxy request `{path}`")));
    };

    // Rewrite to origin-form and drop hop-by-hop proxy headers.
    let mut out = Vec::with_capacity(buf.len());
    out.extend_from_slice(format!("{method} {origin_path} HTTP/1.{}\r\n", req.version.unwrap_or(1)).as_bytes());
    for h in req.headers.iter() {
        let name = h.name;
        if name.eq_ignore_ascii_case("proxy-connection") || name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&buf[head_len..]);

    match engine.connect(peer, TAG, &target).await {
        Ok(mut conn) => {
            conn.stream.write_all(&out).await?;
            // Known P0 limitation: later requests on the same keep-alive
            // connection are relayed as-is to this origin.
            conn.relay(&mut s).await;
        }
        Err(e) => s.write_all(http_error(&e)).await?,
    }
    Ok(())
}

/// Reads until the end of the header block. Returns (head length, all bytes read).
async fn read_http_head(s: &mut TcpStream) -> io::Result<(usize, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "http: closed before end of head"));
        }
        let scan_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((scan_from + pos + 4, buf));
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err(invalid("http: head too large"));
        }
    }
}

fn split_absolute_uri(uri: &str) -> Option<(Address, String)> {
    let rest = uri.strip_prefix("http://").or_else(|| uri.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    // Strip userinfo if present.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let target = Address::parse_authority(authority)
        .or_else(|| if authority.is_empty() { None } else { Some(Address::domain(authority, 80)) })?;
    Some((target, path))
}

fn http_error(e: &io::Error) -> &'static [u8] {
    match e.kind() {
        io::ErrorKind::ConnectionRefused | io::ErrorKind::PermissionDenied => {
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
        io::ErrorKind::TimedOut => b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        _ => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_uri() {
        let (t, p) = split_absolute_uri("http://Example.com:8080/a?b=1").unwrap();
        assert_eq!(t, Address::Domain("example.com".into(), 8080));
        assert_eq!(p, "/a?b=1");
        let (t, p) = split_absolute_uri("http://example.com").unwrap();
        assert_eq!(t, Address::Domain("example.com".into(), 80));
        assert_eq!(p, "/");
        let (t, _) = split_absolute_uri("http://[::1]:81/").unwrap();
        assert_eq!(t, Address::Ip("[::1]:81".parse().unwrap()));
        assert!(split_absolute_uri("/relative").is_none());
    }
}
