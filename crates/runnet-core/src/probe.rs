//! Delay test: time to the first response byte of an HTTP(S) request sent
//! through an outbound (TCP connect + TLS + request), like Clash's delay test.

use std::io;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::Address;
use crate::outbound::Outbound;

pub async fn url_test(outbound: &dyn Outbound, url: &str, timeout: Duration) -> io::Result<Duration> {
    let (tls, host, port, path) = parse_http_url(url)?;
    let start = Instant::now();
    let fut = async {
        let stream = outbound.connect_tcp(&Address::domain(&host, port)).await?;
        let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: runnet\r\nConnection: close\r\n\r\n");
        if tls {
            let name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let mut s = tokio_rustls::TlsConnector::from(crate::dns::upstream::default_tls_config())
                .connect(name, stream)
                .await?;
            first_byte(&mut s, &req).await
        } else {
            let mut s = stream;
            first_byte(&mut s, &req).await
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(())) => Ok(start.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "delay test timed out")),
    }
}

async fn first_byte<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: &str) -> io::Result<()> {
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut b = [0u8; 1];
    if s.read(&mut b).await? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed without a response"));
    }
    Ok(())
}

/// `http(s)://host[:port][/path]` → (tls, host, port, path).
pub fn parse_http_url(url: &str) -> io::Result<(bool, String, u16, String)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("unsupported url `{url}`"));
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse().map_err(|_| bad())?),
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return Err(bad());
    }
    Ok((tls, host.to_string(), port, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            parse_http_url("http://www.gstatic.com/generate_204").unwrap(),
            (false, "www.gstatic.com".into(), 80, "/generate_204".into())
        );
        assert_eq!(
            parse_http_url("https://cp.cloudflare.com").unwrap(),
            (true, "cp.cloudflare.com".into(), 443, "/".into())
        );
        assert_eq!(parse_http_url("http://127.0.0.1:8080/x").unwrap(), (false, "127.0.0.1".into(), 8080, "/x".into()));
        assert!(parse_http_url("ftp://x").is_err());
    }
}
