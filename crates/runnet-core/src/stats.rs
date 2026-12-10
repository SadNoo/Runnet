//! Live connection tracking for the control API: every TCP connection and UDP
//! flow is registered with its route and byte counters, and can be closed
//! from outside. Entries remove themselves when the stream is dropped.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use crate::address::Address;
use crate::udp::{BoxUdp, UdpSession};

#[derive(Default)]
pub struct Totals {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

pub struct ConnInfo {
    pub id: u64,
    pub network: &'static str,
    pub inbound: String,
    pub source: SocketAddr,
    pub target: Address,
    pub rule: String,
    pub chain: Vec<String>,
    /// Executable of the owning process, when a process rule looked it up.
    pub process: Option<String>,
    pub start: SystemTime,
    pub up: AtomicU64,
    pub down: AtomicU64,
    closed: AtomicBool,
    close: Notify,
    totals: Arc<Totals>,
}

impl ConnInfo {
    fn add_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
        self.totals.up.fetch_add(n as u64, Ordering::Relaxed);
    }

    fn add_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
        self.totals.down.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Ask whoever relays this connection to stop.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close.notify_waiters();
    }

    /// Resolves once [`close`](Self::close) has been called.
    pub async fn closed(&self) {
        let notified = self.close.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

#[derive(Default)]
pub struct Tracker {
    conns: Mutex<HashMap<u64, Arc<ConnInfo>>>,
    pub totals: Arc<Totals>,
}

pub struct NewConn {
    pub id: u64,
    pub network: &'static str,
    pub inbound: String,
    pub source: SocketAddr,
    pub target: Address,
    pub rule: String,
    pub chain: Vec<String>,
    pub process: Option<String>,
}

impl Tracker {
    pub fn register(self: &Arc<Self>, c: NewConn) -> Guard {
        let info = Arc::new(ConnInfo {
            id: c.id,
            network: c.network,
            inbound: c.inbound,
            source: c.source,
            target: c.target,
            rule: c.rule,
            chain: c.chain,
            process: c.process,
            start: SystemTime::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close: Notify::new(),
            totals: self.totals.clone(),
        });
        self.conns.lock().unwrap().insert(c.id, info.clone());
        Guard { info, tracker: self.clone() }
    }

    pub fn snapshot(&self) -> Vec<Arc<ConnInfo>> {
        let mut v: Vec<_> = self.conns.lock().unwrap().values().cloned().collect();
        v.sort_by_key(|c| c.id);
        v
    }

    pub fn close(&self, id: u64) -> bool {
        match self.conns.lock().unwrap().get(&id) {
            Some(c) => {
                c.close();
                true
            }
            None => false,
        }
    }

    pub fn close_all(&self) {
        for c in self.conns.lock().unwrap().values() {
            c.close();
        }
    }
}

/// Unregisters the connection on drop.
pub struct Guard {
    pub info: Arc<ConnInfo>,
    tracker: Arc<Tracker>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.tracker.conns.lock().unwrap().remove(&self.info.id);
    }
}

/// Counts bytes of an outbound stream: reads are download, writes upload.
pub struct CountingStream<S> {
    inner: S,
    guard: Guard,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, guard: Guard) -> Self {
        Self { inner, guard }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.guard.info.add_down(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.guard.info.add_up(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Counts bytes of a UDP session; unregisters when the last handle is dropped.
pub struct CountingUdp {
    inner: BoxUdp,
    guard: Guard,
}

impl CountingUdp {
    pub fn new(inner: BoxUdp, guard: Guard) -> Self {
        Self { inner, guard }
    }
}

#[async_trait]
impl UdpSession for CountingUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        self.inner.send_to(data, target).await?;
        self.guard.info.add_up(data.len());
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (n, from) = self.inner.recv_from(buf).await?;
        self.guard.info.add_down(n);
        Ok((n, from))
    }
}
