//! Small HTTP(S) GET client that goes through an outbound (DIRECT, a node,
//! a group). Used to download rule sets and GeoIP databases.

use std::io;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::address::Address;
use crate::outbound::Outbound;
use crate::probe::parse_http_url;

const MAX_REDIRECTS: usize = 5;

/// Downloads `url` through `outbound`, following redirects. The body is
/// limited to `max_bytes`; the whole operation to `timeout`.
pub async fn http_get(outbound: &dyn Outbound, url: &str, timeout: Duration, max_bytes: usize) -> io::Result<Vec<u8>> {
    tokio::time::timeout(timeout, get_following(outbound, url, max_bytes))
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, format!("download of {url} timed out"))))
}

async fn get_following(outbound: &dyn Outbound, url: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (tls, host, port, path) = parse_http_url(&url)?;
        let stream = outbound.connect_tcp(&Address::domain(&host, port)).await?;
        let authority = if port == if tls { 443 } else { 80 } { host.clone() } else { format!("{host}:{port}") };
        let resp = if tls {
            let name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let s = tokio_rustls::TlsConnector::from(crate::dns::upstream::default_tls_config())
                .connect(name, stream)
                .await?;
            request(s, &authority, &path).await?
        } else {
            request(stream, &authority, &path).await?
        };

        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| io::Error::other(format!("{url}: redirect without Location")))?;
            url = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.to_string()
            } else if loc.starts_with('/') {
                format!("{}://{authority}{loc}", if tls { "https" } else { "http" })
            } else {
                return Err(io::Error::other(format!("{url}: unsupported redirect `{loc}`")));
            };
            continue;
        }
        if !status.is_success() {
            return Err(io::Error::other(format!("{url}: HTTP {status}")));
        }
        let body = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| io::Error::other(format!("{url}: {e}")))?;
        return Ok(body.to_bytes().to_vec());
    }
    Err(io::Error::other(format!("{url}: too many redirects")))
}

async fn request<S>(io: S, authority: &str, path: &str) -> io::Result<http::Response<Incoming>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get(path)
        .header(http::header::HOST, authority)
        .header(http::header::USER_AGENT, concat!("runnet/", env!("CARGO_PKG_VERSION")))
        .header(http::header::ACCEPT, "*/*")
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    sender.send_request(req).await.map_err(io::Error::other)
}
