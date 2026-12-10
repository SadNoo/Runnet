//! DNS upstream clients. All sockets go through [`crate::net`], so they are
//! bound to the physical interface and never loop through the TUN.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::net;

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_RESPONSE: usize = 4096;

/// Sends one raw DNS query (wire format) and returns the raw response.
#[async_trait]
pub trait Upstream: Send + Sync {
    async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>>;
    fn describe(&self) -> String;
}

/// Where to connect: fixed IP, or a hostname resolved through a bootstrap upstream.
#[derive(Clone)]
pub enum Target {
    Fixed(SocketAddr),
    Resolve { host: String, port: u16, bootstrap: Arc<dyn Fn(String) -> BoxIpFuture + Send + Sync> },
}

pub type BoxIpFuture = std::pin::Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

impl Target {
    async fn connect_tcp(&self) -> io::Result<TcpStream> {
        match self {
            Target::Fixed(a) => net::tcp_connect(*a).await,
            Target::Resolve { host, port, bootstrap } => {
                let ips = bootstrap(host.clone()).await?;
                net::tcp_connect_any(&ips, *port).await
            }
        }
    }
    fn label(&self) -> String {
        match self {
            Target::Fixed(a) => a.to_string(),
            Target::Resolve { host, port, .. } => format!("{host}:{port}"),
        }
    }
}

async fn timed<T>(fut: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(QUERY_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "dns query timed out")))
}

fn query_id(msg: &[u8]) -> io::Result<u16> {
    if msg.len() < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "dns message too short"));
    }
    Ok(u16::from_be_bytes([msg[0], msg[1]]))
}

fn is_truncated(msg: &[u8]) -> bool {
    msg.len() >= 3 && msg[2] & 0x02 != 0
}

// ------------------------------------------------------------------ UDP

pub struct UdpUpstream {
    addr: SocketAddr,
    tcp_fallback: TcpUpstream,
}

impl UdpUpstream {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr, tcp_fallback: TcpUpstream::new(Target::Fixed(addr)) }
    }
}

#[async_trait]
impl Upstream for UdpUpstream {
    async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let id = query_id(query)?;
        let resp = timed(async {
            // A fresh socket per query: random source port, no ID collisions.
            let sock = net::udp_socket(self.addr.is_ipv6())?;
            sock.connect(self.addr).await?;
            sock.send(query).await?;
            let mut buf = vec![0u8; MAX_UDP_RESPONSE];
            loop {
                let n = sock.recv(&mut buf).await?;
                if n >= 12 && query_id(&buf[..n])? == id {
                    buf.truncate(n);
                    return Ok(buf);
                }
            }
        })
        .await?;
        if is_truncated(&resp) { self.tcp_fallback.exchange(query).await } else { Ok(resp) }
    }

    fn describe(&self) -> String {
        format!("udp://{}", self.addr)
    }
}

// ------------------------------------------------------------------ TCP / DoT

async fn exchange_framed<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, query: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len()).map_err(|_| io::Error::other("query too large"))?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    s.write_all(&framed).await?;
    s.flush().await?;
    let id = query_id(query)?;
    loop {
        let n = s.read_u16().await? as usize;
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).await?;
        if query_id(&buf)? == id {
            return Ok(buf);
        }
    }
}

pub struct TcpUpstream {
    target: Target,
}

impl TcpUpstream {
    pub fn new(target: Target) -> Self {
        Self { target }
    }
}

#[async_trait]
impl Upstream for TcpUpstream {
    async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        timed(async {
            let mut s = self.target.connect_tcp().await?;
            exchange_framed(&mut s, query).await
        })
        .await
    }

    fn describe(&self) -> String {
        format!("tcp://{}", self.target.label())
    }
}

static TLS_CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| tls_config(Vec::new()));

/// Shared client TLS config with the webpki roots and no ALPN.
pub fn default_tls_config() -> Arc<rustls::ClientConfig> {
    TLS_CONFIG.clone()
}

fn tls_config(alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    tls_config_with_roots(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }, alpn)
}

/// Client TLS config with custom roots (tests use a self-signed CA).
pub fn tls_config_with_roots(roots: rustls::RootCertStore, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

async fn tls_connect(target: &Target, sni: &str, cfg: Arc<rustls::ClientConfig>) -> io::Result<TlsStream<TcpStream>> {
    let tcp = target.connect_tcp().await?;
    let name = ServerName::try_from(sni.to_string()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    TlsConnector::from(cfg).connect(name, tcp).await
}

/// DNS over TLS. Keeps one connection open and reuses it.
pub struct TlsUpstream {
    target: Target,
    sni: String,
    tls: Arc<rustls::ClientConfig>,
    conn: Mutex<Option<TlsStream<TcpStream>>>,
}

impl TlsUpstream {
    pub fn new(target: Target, sni: String) -> Self {
        Self::with_tls(target, sni, TLS_CONFIG.clone())
    }

    pub fn with_tls(target: Target, sni: String, tls: Arc<rustls::ClientConfig>) -> Self {
        Self { target, sni, tls, conn: Mutex::new(None) }
    }
}

#[async_trait]
impl Upstream for TlsUpstream {
    async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        timed(async {
            let mut guard = self.conn.lock().await;
            // Try the cached connection once; on any error reconnect and retry.
            if let Some(conn) = guard.as_mut() {
                match exchange_framed(conn, query).await {
                    Ok(r) => return Ok(r),
                    Err(_) => *guard = None,
                }
            }
            let mut conn = tls_connect(&self.target, &self.sni, self.tls.clone()).await?;
            let r = exchange_framed(&mut conn, query).await?;
            *guard = Some(conn);
            Ok(r)
        })
        .await
    }

    fn describe(&self) -> String {
        format!("tls://{} (sni {})", self.target.label(), self.sni)
    }
}

// ------------------------------------------------------------------ DoH

static H2_CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| tls_config(vec![b"h2".to_vec()]));

/// DNS over HTTPS (RFC 8484, POST), HTTP/2 with one shared connection.
pub struct HttpsUpstream {
    target: Target,
    sni: String,
    authority: String,
    path: String,
    tls: Arc<rustls::ClientConfig>,
    conn: Mutex<Option<SendRequest<Full<Bytes>>>>,
}

impl HttpsUpstream {
    pub fn new(target: Target, sni: String, authority: String, path: String) -> Self {
        Self::with_tls(target, sni, authority, path, H2_CONFIG.clone())
    }

    pub fn with_tls(
        target: Target,
        sni: String,
        authority: String,
        path: String,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self { target, sni, authority, path, tls, conn: Mutex::new(None) }
    }

    async fn sender(&self) -> io::Result<SendRequest<Full<Bytes>>> {
        let mut guard = self.conn.lock().await;
        if let Some(s) = guard.as_ref()
            && !s.is_closed()
        {
            return Ok(s.clone());
        }
        let tls = tls_connect(&self.target, &self.sni, self.tls.clone()).await?;
        let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!("doh connection closed: {e}");
            }
        });
        *guard = Some(sender.clone());
        Ok(sender)
    }

    async fn post(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let mut sender = self.sender().await?;
        let req = http::Request::post(format!("https://{}{}", self.authority, self.path))
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(query)))
            .map_err(io::Error::other)?;
        let resp = sender.send_request(req).await.map_err(io::Error::other)?;
        if !resp.status().is_success() {
            return Err(io::Error::other(format!("doh status {}", resp.status())));
        }
        let body = resp.into_body().collect().await.map_err(io::Error::other)?.to_bytes();
        Ok(body.to_vec())
    }
}

#[async_trait]
impl Upstream for HttpsUpstream {
    async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        // RFC 8484 recommends ID 0 for caching; we keep the caller's ID and
        // restore it on the response anyway.
        let id = query_id(query)?;
        timed(async {
            let mut resp = match self.post(query).await {
                Ok(r) => r,
                Err(_) => {
                    *self.conn.lock().await = None;
                    self.post(query).await?
                }
            };
            if resp.len() >= 2 {
                resp[..2].copy_from_slice(&id.to_be_bytes());
            }
            Ok(resp)
        })
        .await
    }

    fn describe(&self) -> String {
        format!("https://{}{} via {}", self.authority, self.path, self.target.label())
    }
}
