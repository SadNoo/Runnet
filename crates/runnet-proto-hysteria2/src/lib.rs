//! Hysteria 2 outbound: one QUIC connection per node, authenticated with an
//! HTTP/3 request, carrying one bidirectional stream per TCP connection and
//! UDP in QUIC datagrams. Implemented from the protocol document
//! (apernet/hysteria PROTOCOL.md, MIT).

pub mod cc;
pub mod proto;
pub mod salamander;
pub mod socket;

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Endpoint, EndpointConfig, RecvStream, SendStream, VarInt};
use runnet_config::Hysteria2Node;
use runnet_core::{Address, BoxStream, BoxUdp, Dns, Outbound, UdpSession};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::proto::{Defrag, addr_string, parse_udp, udp_messages};
use crate::socket::{HopSocket, Ports};

const UDP_QUEUE: usize = 256;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("hysteria2: {e}"))
}

type Packet = (Vec<u8>, Address);

/// An authenticated QUIC connection.
struct Conn {
    quic: quinn::Connection,
    _endpoint: Endpoint,
    /// The HTTP/3 connection closes when its last request sender is dropped.
    _h3: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    udp_ok: bool,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Packet>>>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.quic.close(VarInt::from_u32(0), b"");
    }
}

pub struct Hysteria2Outbound {
    name: String,
    server: String,
    port: u16,
    sni: String,
    password: String,
    tls: Arc<rustls::ClientConfig>,
    obfs: Option<Vec<u8>>,
    up_bps: u64,
    down_bps: u64,
    /// Port hopping ranges (empty: off) and interval.
    ports: Ports,
    hop_interval: Duration,
    udp: bool,
    dns: Arc<Dns>,
    conn: tokio::sync::Mutex<Option<Arc<Conn>>>,
    next_sid: AtomicU32,
}

impl Hysteria2Outbound {
    pub fn new(node: &Hysteria2Node, dns: Arc<Dns>) -> io::Result<Self> {
        let obfs = match node.obfs.as_deref() {
            None | Some("") => None,
            Some(o) if o.eq_ignore_ascii_case("salamander") => {
                Some(node.obfs_password.clone().unwrap_or_default().into_bytes())
            }
            Some(o) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown obfs {o}"))),
        };
        let mbps = |v: Option<u64>| v.unwrap_or(0) * 1_000_000 / 8;
        let ports: Ports = match &node.ports {
            Some(p) => {
                runnet_config::parse_ports(p).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?.into()
            }
            None => Arc::from([]),
        };
        Ok(Self {
            name: node.name.clone(),
            server: node.server.clone(),
            port: node.port,
            sni: node.tls.sni.clone().unwrap_or_else(|| node.server.clone()),
            password: node.password.clone(),
            tls: runnet_core::tls::client_config(&node.tls, &["h3"])?,
            obfs,
            up_bps: mbps(node.up),
            down_bps: mbps(node.down),
            ports,
            hop_interval: Duration::from_secs(node.hop_interval.unwrap_or(30).max(5)),
            udp: node.udp,
            dns,
            conn: tokio::sync::Mutex::new(None),
            next_sid: AtomicU32::new(1),
        })
    }

    async fn conn(&self) -> io::Result<Arc<Conn>> {
        let mut g = self.conn.lock().await;
        if let Some(c) = &*g
            && c.quic.close_reason().is_none()
        {
            return Ok(c.clone());
        }
        *g = None;
        let c = self.dial().await?;
        *g = Some(c.clone());
        Ok(c)
    }

    async fn dial(&self) -> io::Result<Arc<Conn>> {
        let ip = *self.dns.lookup(&self.server).await?.first().ok_or_else(|| other("server has no address"))?;
        let rate = cc::Rate::default();
        let mut tc = quinn::TransportConfig::default();
        tc.congestion_controller_factory(Arc::new(cc::Factory(rate.clone())))
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
            .stream_receive_window(VarInt::from_u32(8 << 20))
            .receive_window(VarInt::from_u32(20 << 20))
            .send_window(20 << 20);
        let crypto = QuicClientConfig::try_from(self.tls.clone()).map_err(other)?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(Arc::new(tc));

        let (sock, remote) = HopSocket::new(ip, self.port, self.ports.clone(), self.hop_interval, self.obfs.clone())?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            sock.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let quic = endpoint.connect_with(cfg, remote, &self.sni).map_err(other)?.await.map_err(other)?;

        // Authenticate with HTTP/3 POST /auth.
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(quic.clone())).await.map_err(other)?;
        tokio::spawn(async move {
            let e = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!("hysteria2: http/3 closed: {e}");
        });
        let req = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", &self.password)
            .header("hysteria-cc-rx", self.down_bps.to_string())
            .header("hysteria-padding", proto::padding_string(256, 2048))
            .body(())
            .map_err(other)?;
        let resp = async {
            let mut s = send.send_request(req).await?;
            // The server may answer and stop reading (STOP_SENDING) before
            // our FIN goes out; that is not an error, the response decides.
            if let Err(e) = s.finish().await {
                tracing::trace!("hysteria2: finishing auth request: {e}");
            }
            s.recv_response().await
        }
        .await
        .map_err(other)?;
        if resp.status().as_u16() != 233 {
            quic.close(VarInt::from_u32(0), b"");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("hysteria2: authentication failed (HTTP {})", resp.status()),
            ));
        }
        let header = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
        let udp_ok = header("hysteria-udp").eq_ignore_ascii_case("true");
        // Send rate: ours, lowered to what the server can receive. "auto"
        // or no configured rate means BBR.
        let server_rx = header("hysteria-cc-rx");
        let tx = if server_rx.eq_ignore_ascii_case("auto") {
            0
        } else {
            match server_rx.parse::<u64>().unwrap_or(0) {
                rx if rx > 0 && self.up_bps > 0 && rx < self.up_bps => rx,
                _ => self.up_bps,
            }
        };
        rate.set(tx);
        tracing::debug!(
            "hysteria2 {}: connected, udp={udp_ok}, cc={}",
            self.name,
            if tx == 0 { "bbr".to_string() } else { format!("brutal {} B/s", tx) }
        );

        let conn = Arc::new(Conn {
            quic: quic.clone(),
            _endpoint: endpoint,
            _h3: Mutex::new(send),
            udp_ok,
            sessions: Mutex::new(HashMap::new()),
        });
        tokio::spawn(read_datagrams(quic, Arc::downgrade(&conn)));
        Ok(conn)
    }
}

async fn read_datagrams(quic: quinn::Connection, conn: std::sync::Weak<Conn>) {
    let mut defrag = Defrag::default();
    while let Ok(d) = quic.read_datagram().await {
        let Some(c) = conn.upgrade() else { break };
        let Some(m) = parse_udp(&d) else { continue };
        let Some(tx) = c.sessions.lock().unwrap().get(&m.sid).cloned() else {
            defrag.forget(m.sid);
            continue;
        };
        if let Some(payload) = defrag.push(&m) {
            let Some(from) = Address::parse_authority(m.addr) else { continue };
            // Like UDP itself: drop when the reader falls behind.
            let _ = tx.try_send((payload, from));
        }
    }
    // Wake every UDP session so they see the connection is gone.
    if let Some(c) = conn.upgrade() {
        c.sessions.lock().unwrap().clear();
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Hysteria2"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let conn = self.conn().await?;
        let (mut send, mut recv) = conn.quic.open_bi().await.map_err(other)?;
        send.write_all(&proto::tcp_request(target)).await?;
        proto::read_tcp_response(&mut recv).await?;
        Ok(Box::new(Hy2Stream { send, recv, _conn: conn }))
    }

    async fn connect_udp(&self, _target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(runnet_core::udp::unsupported(&self.name));
        }
        let conn = self.conn().await?;
        if !conn.udp_ok {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "hysteria2: server has UDP disabled"));
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        conn.sessions.lock().unwrap().insert(sid, tx);
        Ok(Arc::new(Hy2Udp { conn, sid, pkt_id: AtomicU16::new(0), rx: tokio::sync::Mutex::new(rx) }))
    }
}

/// A TCP connection: one QUIC bidirectional stream.
struct Hy2Stream {
    send: SendStream,
    recv: RecvStream,
    _conn: Arc<Conn>,
}

impl AsyncRead for Hy2Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf).map_err(io::Error::from)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

struct Hy2Udp {
    conn: Arc<Conn>,
    sid: u32,
    pkt_id: AtomicU16,
    rx: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
}

impl Drop for Hy2Udp {
    fn drop(&mut self) {
        self.conn.sessions.lock().unwrap().remove(&self.sid);
    }
}

#[async_trait]
impl UdpSession for Hy2Udp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        let max =
            self.conn.quic.max_datagram_size().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "hysteria2: server has datagrams disabled")
            })?;
        let id = self.pkt_id.fetch_add(1, Ordering::Relaxed);
        let msgs = udp_messages(self.sid, id, &addr_string(target), data, max);
        if msgs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "hysteria2: datagram too large"));
        }
        for m in msgs {
            self.conn.quic.send_datagram(Bytes::from(m)).map_err(other)?;
        }

        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (data, from) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "hysteria2: connection closed"))?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }
}
