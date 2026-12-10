//! The UDP socket under quinn: optional Salamander obfuscation and optional
//! port hopping, always bound to the outbound interface.
//!
//! Port hopping: the server listens on a range of ports (usually one port
//! plus a DNAT rule). Every `interval` we open a new local socket and send
//! to a new random port of the range. The previous socket keeps receiving
//! until the next hop, so packets in flight are not lost. quinn always
//! sees one fixed peer address (replies are rewritten to it), so the hop
//! never looks like a path change to QUIC.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::salamander;

/// Inclusive port ranges.
pub type Ports = Arc<[(u16, u16)]>;

fn pick(ports: &[(u16, u16)]) -> u16 {
    let total: u32 = ports.iter().map(|(a, b)| (*b - *a) as u32 + 1).sum();
    let mut i = rand::random_range(0..total);
    for (a, b) in ports {
        let n = (*b - *a) as u32 + 1;
        if i < n {
            return a + i as u16;
        }
        i -= n;
    }
    ports[0].0
}

/// A random port other than `current` (if the ranges have another one).
fn pick_other(ports: &[(u16, u16)], current: u16) -> u16 {
    for _ in 0..16 {
        let p = pick(ports);
        if p != current {
            return p;
        }
    }
    pick(ports)
}

fn contains(ports: &[(u16, u16)], p: u16) -> bool {
    ports.iter().any(|(a, b)| (*a..=*b).contains(&p))
}

struct Sockets {
    current: Arc<UdpSocket>,
    /// The socket before the last hop, still read until the next one.
    previous: Option<Arc<UdpSocket>>,
    port: u16,
    hops: u64,
}

pub struct HopSocket {
    key: Option<Vec<u8>>,
    server: IpAddr,
    ports: Ports,
    /// What quinn believes the server's address is.
    virtual_peer: SocketAddr,
    socks: Mutex<Sockets>,
    /// Last task waiting in `poll_recv`: a new socket has no waker yet.
    recv_waker: Mutex<Option<Waker>>,
}

impl fmt::Debug for HopSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.socks.lock().unwrap();
        f.debug_struct("HopSocket").field("port", &s.port).field("hops", &s.hops).finish()
    }
}

impl HopSocket {
    /// `ports` empty: no hopping, always `port`. Returns the socket and the
    /// peer address to give quinn.
    pub fn new(
        server: IpAddr,
        port: u16,
        ports: Ports,
        interval: Duration,
        key: Option<Vec<u8>>,
    ) -> io::Result<(Arc<Self>, SocketAddr)> {
        let hopping = !ports.is_empty();
        let ports: Ports = if hopping { ports } else { Arc::from([(port, port)]) };
        let first = if hopping { pick(&ports) } else { port };
        let sock = Arc::new(runnet_core::net::udp_socket(server.is_ipv6())?);
        let virtual_peer = SocketAddr::new(server, port);
        let s = Arc::new(Self {
            key,
            server,
            ports,
            virtual_peer,
            socks: Mutex::new(Sockets { current: sock, previous: None, port: first, hops: 0 }),
            recv_waker: Mutex::new(None),
        });
        if hopping {
            tokio::spawn(hop_loop(Arc::downgrade(&s), interval));
        }
        Ok((s, virtual_peer))
    }

    /// Number of hops so far (for tests and logs).
    pub fn hops(&self) -> u64 {
        self.socks.lock().unwrap().hops
    }

    fn hop(&self) -> io::Result<()> {
        let new = Arc::new(runnet_core::net::udp_socket(self.server.is_ipv6())?);
        let port = {
            let mut s = self.socks.lock().unwrap();
            let port = pick_other(&self.ports, s.port);
            let old = std::mem::replace(&mut s.current, new);
            s.previous = Some(old);
            s.port = port;
            s.hops += 1;
            port
        };
        tracing::debug!("hysteria2: hopped to port {port}");
        if let Some(w) = self.recv_waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(())
    }

    fn current(&self) -> (Arc<UdpSocket>, u16) {
        let s = self.socks.lock().unwrap();
        (s.current.clone(), s.port)
    }
}

async fn hop_loop(sock: Weak<HopSocket>, interval: Duration) {
    let mut t = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    loop {
        t.tick().await;
        let Some(s) = sock.upgrade() else { return };
        if let Err(e) = s.hop() {
            tracing::warn!("hysteria2: port hop failed: {e}");
        }
    }
}

#[derive(Debug)]
struct Poller(Arc<HopSocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.current().0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let (sock, port) = self.current();
        let dest = if t.destination == self.virtual_peer { SocketAddr::new(self.server, port) } else { t.destination };
        let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
        let mut buf = Vec::new();
        for chunk in t.contents.chunks(seg) {
            match &self.key {
                Some(k) => {
                    salamander::obfuscate(k, chunk, &mut buf);
                    sock.try_send_to(&buf, dest)?;
                }
                None => {
                    sock.try_send_to(chunk, dest)?;
                }
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        *self.recv_waker.lock().unwrap() = Some(cx.waker().clone());
        let (cur, prev) = {
            let s = self.socks.lock().unwrap();
            (s.current.clone(), s.previous.clone())
        };
        for sock in std::iter::once(cur).chain(prev) {
            loop {
                let mut rb = ReadBuf::new(&mut bufs[0]);
                let from = match sock.poll_recv_from(cx, &mut rb) {
                    Poll::Ready(Ok(a)) => a,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => break,
                };
                let n = rb.filled().len();
                let len = match &self.key {
                    Some(k) => match salamander::deobfuscate(k, &mut bufs[0][..n]) {
                        Some(l) => l,
                        None => continue, // too short: drop
                    },
                    None => n,
                };
                // Replies from any port of the server count as the server.
                let addr = if from.ip() == self.server && contains(&self.ports, from.port()) {
                    self.virtual_peer
                } else {
                    from
                };
                meta[0] = RecvMeta { addr, len, stride: len, ..Default::default() };
                return Poll::Ready(Ok(1));
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current().0.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_inside_ranges() {
        let ports = [(100, 102), (200, 200)];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            let p = pick(&ports);
            assert!(contains(&ports, p), "{p}");
            seen.insert(p);
        }
        assert_eq!(seen.len(), 4);
        for _ in 0..100 {
            assert_ne!(pick_other(&ports, 101), 101);
        }
        assert_eq!(pick_other(&[(7, 7)], 7), 7);
    }
}
