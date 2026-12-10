//! UDP abstraction. A session is one flow (client, target) routed once by its
//! first packet, the same way TCP connections are routed.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;

use crate::address::Address;
use crate::dns::Dns;
use crate::net;

/// Sessions without traffic in either direction for this long are dropped.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest datagram we relay.
pub const MAX_DATAGRAM: usize = 65535;

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()>;
    /// Returns the length and the remote address the packet came from.
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)>;
}

pub type BoxUdp = Arc<dyn UdpSession>;

pub fn unsupported(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("`{name}` does not relay UDP"))
}

/// Plain UDP from this machine, bound to the outbound interface.
pub struct DirectUdp {
    sock: UdpSocket,
    dns: Arc<Dns>,
    resolved: Mutex<HashMap<String, SocketAddr>>,
}

impl DirectUdp {
    pub async fn new(dns: Arc<Dns>, first_target: &Address) -> io::Result<Self> {
        let addr = resolve_udp(&dns, first_target, None).await?;
        let sock = net::udp_socket(addr.is_ipv6())?;
        let s = Self { sock, dns, resolved: Mutex::new(HashMap::new()) };
        if let Address::Domain(h, _) = first_target {
            s.resolved.lock().unwrap().insert(h.clone(), addr);
        }
        Ok(s)
    }
}

async fn resolve_udp(dns: &Dns, target: &Address, want_v6: Option<bool>) -> io::Result<SocketAddr> {
    match target {
        Address::Ip(a) => Ok(*a),
        Address::Domain(h, p) => {
            let ips = dns.lookup(h).await?;
            let ip = match want_v6 {
                Some(v6) => ips.into_iter().find(|ip| ip.is_ipv6() == v6),
                None => ips.into_iter().next(),
            }
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{h}: no usable address")))?;
            Ok(SocketAddr::new(ip, *p))
        }
    }
}

#[async_trait]
impl UdpSession for DirectUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        let v6 = self.sock.local_addr()?.is_ipv6();
        let addr = match target {
            Address::Ip(a) => *a,
            Address::Domain(h, p) => {
                let cached = self.resolved.lock().unwrap().get(h).copied();
                match cached {
                    Some(a) if a.port() == *p => a,
                    _ => {
                        let a = resolve_udp(&self.dns, target, Some(v6)).await?;
                        self.resolved.lock().unwrap().insert(h.clone(), a);
                        a
                    }
                }
            }
        };
        if addr.is_ipv6() != v6 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "address family differs from this UDP session"));
        }
        self.sock.send_to(data, addr).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (n, from) = self.sock.recv_from(buf).await?;
        Ok((n, Address::Ip(from)))
    }
}

// ---------------------------------------------------------------- NAT

use std::time::Instant;

use tokio::sync::{OnceCell, mpsc};

use crate::engine::Engine;

/// DNS flows are short-lived; drop them sooner.
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// A reply for the inbound to deliver: (client, the flow's target as the
/// client knows it, payload).
pub type Reply = (SocketAddr, Address, Vec<u8>);

struct Flow {
    session: OnceCell<Option<(BoxUdp, Arc<crate::stats::ConnInfo>)>>,
    last_active: Mutex<Instant>,
}

/// Maps (client, target) flows to routed UDP sessions. Replies are sent to
/// the channel returned by [`UdpNat::new`], always tagged with the flow's
/// original target (so a TUN can answer from the exact address the app used,
/// fake IPs included).
pub struct UdpNat {
    engine: Arc<Engine>,
    inbound: &'static str,
    flows: Mutex<HashMap<(SocketAddr, Address), Arc<Flow>>>,
    replies: mpsc::Sender<Reply>,
}

impl UdpNat {
    pub fn new(engine: Arc<Engine>, inbound: &'static str) -> (Arc<UdpNat>, mpsc::Receiver<Reply>) {
        let (tx, rx) = mpsc::channel(1024);
        (Arc::new(UdpNat { engine, inbound, flows: Mutex::new(HashMap::new()), replies: tx }), rx)
    }

    pub fn active_flows(&self) -> usize {
        self.flows.lock().unwrap().len()
    }

    /// Forward one datagram from `client` to `target`, opening the flow if needed.
    pub async fn send(self: &Arc<Self>, client: SocketAddr, target: Address, data: &[u8]) {
        let key = (client, target.clone());
        let flow = self
            .flows
            .lock()
            .unwrap()
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Flow { session: OnceCell::new(), last_active: Mutex::new(Instant::now()) }))
            .clone();
        *flow.last_active.lock().unwrap() = Instant::now();

        let session = flow
            .session
            .get_or_init(|| async {
                match self.engine.connect_udp(client, self.inbound, &target).await {
                    Ok(f) => {
                        tokio::spawn(self.clone().pump(key.clone(), flow.clone(), f.session.clone(), f.info.clone()));
                        Some((f.session, f.info))
                    }
                    Err(_) => {
                        // Keep the failed entry briefly so a burst of packets
                        // does not re-route each one; then forget it.
                        let nat = self.clone();
                        let (key, flow) = (key.clone(), flow.clone());
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            nat.remove(&key, &flow);
                        });
                        None
                    }
                }
            })
            .await;
        if let Some((session, _)) = session
            && let Err(e) = session.send_to(data, &target).await
        {
            tracing::debug!(%client, %target, "udp send: {e}");
        }
    }

    /// Reads replies for one flow until it goes idle.
    async fn pump(
        self: Arc<Self>,
        key: (SocketAddr, Address),
        flow: Arc<Flow>,
        session: BoxUdp,
        info: Arc<crate::stats::ConnInfo>,
    ) {
        let idle = if key.1.port() == 53 { DNS_IDLE_TIMEOUT } else { UDP_IDLE_TIMEOUT };
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let recv = tokio::select! {
                r = tokio::time::timeout(idle, session.recv_from(&mut buf)) => r,
                _ = info.closed() => break,
            };
            match recv {
                Ok(Ok((n, _from))) => {
                    *flow.last_active.lock().unwrap() = Instant::now();
                    if self.replies.send((key.0, key.1.clone(), buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    tracing::debug!(client = %key.0, target = %key.1, "udp recv: {e}");
                    break;
                }
                Err(_) => {
                    if flow.last_active.lock().unwrap().elapsed() >= idle {
                        break;
                    }
                }
            }
        }
        self.remove(&key, &flow);
    }

    /// Remove `key` only if it still maps to `flow` (not a newer flow).
    fn remove(&self, key: &(SocketAddr, Address), flow: &Arc<Flow>) {
        let mut flows = self.flows.lock().unwrap();
        if flows.get(key).is_some_and(|f| Arc::ptr_eq(f, flow)) {
            flows.remove(key);
        }
    }
}
