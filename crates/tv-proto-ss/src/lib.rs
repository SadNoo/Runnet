//! Shadowsocks outbound (AEAD and AEAD-2022), built on the `shadowsocks`
//! crate from shadowsocks-rust (MIT).

use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context as SsContext, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::UdpSocket as SsUdpSocket;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::{ProxySocket, UdpSocketType};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tv_config::SsNode;
use tv_core::{Address, BoxStream, BoxUdp, Dns, Outbound, UdpSession};

/// How long we wait for the client to send something before flushing the
/// request header on its own (needed for server-speaks-first protocols such
/// as SSH or SMTP). Normal clients write immediately and never hit this.
const HEADER_FLUSH_DELAY: Duration = Duration::from_millis(100);

/// `ProxyClientStream` packs header + first payload into a single AEAD chunk
/// and truncates anything beyond the chunk limit (0x3FFF for AEAD, 0xFFFF for
/// AEAD-2022) while still reporting the full length as written, which loses
/// data in release builds. Capping the first write keeps header (address
/// <= 259 B, 2022 padding <= 900 B) + payload well under both limits.
const FIRST_WRITE_CAP: usize = 8 * 1024;

pub struct SsOutbound {
    name: String,
    context: SharedContext,
    server: ServerConfig,
    /// The server endpoint, dialed through our DNS + bound sockets.
    server_addr: Address,
    dns: Arc<Dns>,
    udp: bool,
}

impl SsOutbound {
    pub fn new(node: &SsNode, dns: Arc<Dns>) -> io::Result<Self> {
        let method = CipherKind::from_str(&node.method)
            .map_err(|_| invalid(format!("node `{}`: unknown method `{}`", node.name, node.method)))?;
        if !(method.is_aead() || method.is_aead_2022()) {
            return Err(invalid(format!("node `{}`: only AEAD / AEAD-2022 methods are allowed", node.name)));
        }
        let addr = match node.server.parse() {
            Ok(ip) => ServerAddr::SocketAddr(std::net::SocketAddr::new(ip, node.port)),
            Err(_) => ServerAddr::DomainName(node.server.clone(), node.port),
        };
        let server = ServerConfig::new(addr, node.password.clone(), method)
            .map_err(|e| invalid(format!("node `{}`: {e}", node.name)))?;
        Ok(Self {
            name: node.name.clone(),
            context: SsContext::new_shared(ServerType::Local),
            server,
            server_addr: Address::domain(&node.server, node.port),
            dns,
            udp: node.udp,
        })
    }
}

#[async_trait]
impl Outbound for SsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Shadowsocks"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let tcp = tv_core::outbound::dial(&self.dns, &self.server_addr).await?;
        let target = to_ss_addr(target);
        let stream = ProxyClientStream::from_stream(self.context.clone(), tcp, &self.server, target);
        Ok(Box::new(SsStream { inner: stream, state: FirstPacket::Pending, flush_timer: None }))
    }

    async fn connect_udp(&self, _target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(tv_core::udp::unsupported(&self.name));
        }
        let server = match &self.server_addr {
            Address::Ip(a) => *a,
            Address::Domain(h, p) => {
                let ip = *self.dns.lookup(h).await?.first().ok_or_else(|| io::Error::other("no address"))?;
                std::net::SocketAddr::new(ip, *p)
            }
        };
        let sock = tv_core::net::udp_socket(server.is_ipv6())?;
        sock.connect(server).await?;
        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            self.context.clone(),
            &self.server,
            SsUdpSocket::from(sock),
        );
        Ok(Arc::new(SsUdp { socket, session_id: new_session_id(), packet_id: AtomicU64::new(1) }))
    }
}

fn to_ss_addr(a: &Address) -> SsAddress {
    match a {
        Address::Ip(a) => SsAddress::SocketAddress(*a),
        Address::Domain(h, p) => SsAddress::DomainNameAddress(h.clone(), *p),
    }
}

fn from_ss_addr(a: SsAddress) -> Address {
    match a {
        SsAddress::SocketAddress(a) => Address::Ip(a),
        SsAddress::DomainNameAddress(h, p) => Address::domain(&h, p),
    }
}

/// Random, non-zero client session ID (SIP022). `RandomState` is seeded from
/// the OS RNG; hashing a process-wide counter gives a fresh value per session.
fn new_session_id() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = RandomState::new().hash_one(COUNTER.fetch_add(1, Ordering::Relaxed));
        if id != 0 {
            return id;
        }
    }
}

struct SsUdp {
    socket: ProxySocket<SsUdpSocket>,
    /// SS-2022: one client session per UDP session, with a strictly increasing
    /// packet ID. Servers with a replay filter (sing-box) drop repeated IDs.
    /// Ignored by the legacy AEAD ciphers.
    session_id: u64,
    packet_id: AtomicU64,
}

#[async_trait]
impl UdpSession for SsUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = self.session_id;
        ctrl.packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        self.socket.send_with_ctrl(&to_ss_addr(target), &ctrl, data).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (n, addr, _) = self.socket.recv(buf).await?;
        Ok((n, from_ss_addr(addr)))
    }
}

/// Wraps the client stream to fix two behaviours of `ProxyClientStream`:
///
/// * the request header only goes out with the first write, so
///   server-speaks-first protocols would stall: after a short delay with no
///   client data we push the header alone (an empty write);
/// * see [`FIRST_WRITE_CAP`].
///
/// `ProxyClientStream` answers the call that *completes* its first packet with
/// that call's `buf.len()`, so the buffer passed while the first packet is in
/// flight must never change. The state machine below guarantees that.
struct SsStream<S> {
    inner: S,
    state: FirstPacket,
    flush_timer: Option<Pin<Box<Sleep>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstPacket {
    /// Nothing sent yet.
    Pending,
    /// The timer fired; an empty write (header only) is in flight.
    HeaderOnly,
    /// The header-only write completed; flushing it.
    HeaderFlush,
    /// A client write carrying the header is in flight.
    WithPayload,
    /// Header is on the wire; plain pass-through from here on.
    Done,
}

impl<S: AsyncWrite + Unpin> SsStream<S> {
    /// Drives a header-only write to completion.
    fn poll_header_only(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state == FirstPacket::HeaderOnly {
            ready!(Pin::new(&mut self.inner).poll_write(cx, &[]))?;
            // The header is written: never issue the empty write again, even
            // if the flush below is Pending. A second empty write would go
            // out as an extra (empty) encrypted chunk.
            self.state = FirstPacket::HeaderFlush;
        }
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.state = FirstPacket::Done;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.state == FirstPacket::Pending {
            let timer = this.flush_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(HEADER_FLUSH_DELAY)));
            if timer.as_mut().poll(cx).is_ready() {
                this.flush_timer = None;
                this.state = FirstPacket::HeaderOnly;
            }
        }
        if matches!(this.state, FirstPacket::HeaderOnly | FirstPacket::HeaderFlush) {
            ready!(this.poll_header_only(cx))?;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.state {
            FirstPacket::Done => return Pin::new(&mut this.inner).poll_write(cx, buf),
            FirstPacket::HeaderOnly | FirstPacket::HeaderFlush => {
                ready!(this.poll_header_only(cx))?;
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            FirstPacket::Pending | FirstPacket::WithPayload => {}
        }
        this.state = FirstPacket::WithPayload;
        this.flush_timer = None;
        // Callers retry a Pending write with the same buffer, so the capped
        // slice is identical on every retry.
        let capped = &buf[..buf.len().min(FIRST_WRITE_CAP)];
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, capped))?;
        this.state = FirstPacket::Done;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
