//! AnyTLS outbound (TCP, and UDP via sing-box udp-over-tcp v2).

pub mod padding;
pub mod session;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use runnet_config::AnytlsNode;
use runnet_core::address::socks;
use runnet_core::tls::TlsClient;
use runnet_core::{Address, BoxStream, BoxUdp, Dns, Outbound, UdpSession};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::padding::PaddingScheme;
use crate::session::{AnytlsStream, Session};

/// Magic destination for sing-box udp-over-tcp v2.
const UOT_V2: &str = "sp.v2.udp-over-tcp.arpa";

/// State shared by all sessions of one configured node.
pub struct Shared {
    /// Padding scheme for new sessions (updated by the server).
    pub scheme: RwLock<Arc<PaddingScheme>>,
    idle: Mutex<Vec<(Session, Instant)>>,
    idle_timeout: Duration,
}

impl Shared {
    pub fn put_idle(&self, s: Session) {
        let mut idle = self.idle.lock().unwrap();
        idle.push((s, Instant::now()));
        let timeout = self.idle_timeout;
        idle.retain(|(_, since)| since.elapsed() < timeout);
    }

    /// Newest idle session that has not timed out.
    fn take_idle(&self) -> Option<Session> {
        let mut idle = self.idle.lock().unwrap();
        let timeout = self.idle_timeout;
        idle.retain(|(_, since)| since.elapsed() < timeout);
        let i = idle.iter().enumerate().max_by_key(|(_, (s, _))| s.seq)?.0;
        Some(idle.swap_remove(i).0)
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().unwrap().len()
    }
}

pub struct AnytlsOutbound {
    name: String,
    server: Address,
    password_hash: [u8; 32],
    tls: TlsClient,
    udp: bool,
    dns: Arc<Dns>,
    shared: Arc<Shared>,
    next_seq: AtomicU64,
}

impl AnytlsOutbound {
    pub fn new(node: &AnytlsNode, dns: Arc<Dns>) -> io::Result<Self> {
        Ok(Self {
            name: node.name.clone(),
            server: Address::domain(&node.server, node.port),
            password_hash: Sha256::digest(node.password.as_bytes()).into(),
            tls: TlsClient::new(&node.tls, &node.server, &[])?,
            udp: node.udp,
            dns,
            shared: Arc::new(Shared {
                scheme: RwLock::new(Arc::new(PaddingScheme::default_scheme())),
                idle: Mutex::new(Vec::new()),
                idle_timeout: Duration::from_secs(node.idle_session_timeout.max(1)),
            }),
            next_seq: AtomicU64::new(1),
        })
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    async fn new_session(&self) -> io::Result<Session> {
        let tcp = runnet_core::outbound::dial(&self.dns, &self.server).await?;
        let tls = self.tls.connect(tcp).await?;
        let scheme = self.shared.scheme.read().unwrap().clone();
        Ok(Session::new(tls, self.next_seq.fetch_add(1, Ordering::Relaxed), scheme, &self.password_hash))
    }

    /// Opens a stream, reusing the newest idle session if there is one.
    async fn open(&self, target: &Address) -> io::Result<AnytlsStream> {
        while let Some(mut s) = self.shared.take_idle() {
            let sid = s.open_stream(&self.shared, target);
            let mut st = AnytlsStream::new(s, sid, self.shared.clone());
            match st.flush_queue().await {
                Ok(()) => return Ok(st),
                // The server dropped this idle session; try the next one.
                Err(e) => tracing::debug!("anytls: idle session unusable: {e}"),
            }
        }
        let mut s = self.new_session().await?;
        let sid = s.open_stream(&self.shared, target);
        let mut st = AnytlsStream::new(s, sid, self.shared.clone());
        st.flush_queue().await?;
        Ok(st)
    }
}

#[async_trait]
impl Outbound for AnytlsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "AnyTLS"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(self.open(target).await?))
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(runnet_core::udp::unsupported(&self.name));
        }
        let mut st = self.open(&Address::Domain(UOT_V2.into(), 0)).await?;
        // udp-over-tcp v2 request, connect format: isConnect=1 | SOCKS address.
        let mut req = vec![1];
        socks::encode(target, &mut req);
        st.write_all(&req).await?;
        st.flush().await?;
        let (r, w) = tokio::io::split(st);
        Ok(Arc::new(UotUdp {
            target: target.clone(),
            reader: tokio::sync::Mutex::new(r),
            writer: tokio::sync::Mutex::new(w),
        }))
    }
}

/// udp-over-tcp v2 (connect format): `length(2) | data` per datagram.
struct UotUdp {
    target: Address,
    reader: tokio::sync::Mutex<ReadHalf<AnytlsStream>>,
    writer: tokio::sync::Mutex<WriteHalf<AnytlsStream>>,
}

#[async_trait]
impl UdpSession for UotUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        if target != &self.target {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "anytls udp: one target per session"));
        }
        let len =
            u16::try_from(data.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let mut frame = Vec::with_capacity(data.len() + 2);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.reader.lock().await;
        let len = r.read_u16().await? as usize;
        let mut data = vec![0u8; len];
        r.read_exact(&mut data).await?;
        let n = len.min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, self.target.clone()))
    }
}
