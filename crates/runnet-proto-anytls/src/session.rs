//! AnyTLS session (one TLS connection) and stream.
//!
//! Implemented from anytls-go docs/protocol.md (the reference code has no
//! license and was not read). A session carries one stream at a time; when a
//! stream ends the session returns to the client's idle pool and the next
//! stream reuses it (newest first).
//!
//! I/O rules as in our other protocols: reads return Pending only from the
//! socket; writes queue packets and report exact lengths; control replies
//! (heartbeat) are queued and only pushed from the read side when no write
//! is in flight.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use runnet_core::Address;
use runnet_core::address::socks;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::Shared;
use crate::padding::PaddingScheme;

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

const HEADER: usize = 7;
const MAX_FRAME: usize = 0xFFFF;
const READ_CHUNK: usize = 32 * 1024;
const WQ_HIGH: usize = 256 * 1024;

pub fn frame(cmd: u8, sid: u32, data: &[u8], out: &mut Vec<u8>) {
    debug_assert!(data.len() <= MAX_FRAME);
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn waste(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER + n);
    frame(CMD_WASTE, 0, &vec![0u8; n.min(MAX_FRAME)], &mut v);
    v
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("anytls: {}", msg.into()))
}

/// One TLS connection to the server.
pub struct Session {
    pub io: TlsStream<TcpStream>,
    pub seq: u64,
    scheme: Arc<PaddingScheme>,
    /// Packets (TLS writes) sent so far, for the padding scheme.
    pkt: u32,
    next_sid: u32,
    /// Packets waiting for the socket; each goes out in its own write.
    wq: VecDeque<Vec<u8>>,
    wq_bytes: usize,
    wpos: usize,
    rbuf: Vec<u8>,
    rpos: usize,
    pub broken: bool,
}

impl Session {
    /// New session: queues the authentication (packet 0).
    pub fn new(io: TlsStream<TcpStream>, seq: u64, scheme: Arc<PaddingScheme>, password_hash: &[u8; 32]) -> Session {
        let mut s = Session {
            io,
            seq,
            scheme,
            pkt: 0,
            next_sid: 1,
            wq: VecDeque::new(),
            wq_bytes: 0,
            wpos: 0,
            rbuf: Vec::new(),
            rpos: 0,
            broken: false,
        };
        let pad = s.scheme.padding0();
        let mut auth = Vec::with_capacity(34 + pad);
        auth.extend_from_slice(password_hash);
        auth.extend_from_slice(&(pad as u16).to_be_bytes());
        auth.resize(34 + pad, 0);
        s.push_raw(auth);
        s.pkt = 1;
        s
    }

    fn push_raw(&mut self, p: Vec<u8>) {
        self.wq_bytes += p.len();
        self.wq.push_back(p);
    }

    /// Queues one logical write, split and padded per the scheme.
    fn write_logical(&mut self, data: Vec<u8>) {
        let pkt = self.pkt;
        self.pkt = self.pkt.saturating_add(1);
        for p in self.scheme.packetize(pkt, data, waste) {
            self.push_raw(p);
        }
    }

    /// Opens a stream to `target`; the first stream of a session also
    /// carries the client settings.
    pub fn open_stream(&mut self, shared: &Shared, target: &Address) -> u32 {
        let sid = self.next_sid;
        self.next_sid += 1;
        let mut b = Vec::new();
        if sid == 1 {
            let settings = format!(
                "v=2\nclient={}\npadding-md5={}",
                concat!("runnet/", env!("CARGO_PKG_VERSION")),
                self.scheme.md5
            );
            frame(CMD_SETTINGS, 0, settings.as_bytes(), &mut b);
        }
        frame(CMD_SYN, sid, &[], &mut b);
        let mut addr = Vec::new();
        socks::encode(target, &mut addr);
        frame(CMD_PSH, sid, &addr, &mut b);
        let _ = shared;
        self.write_logical(b);
        sid
    }

    pub fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.wq.front() {
            while self.wpos < front.len() {
                let n = ready!(Pin::new(&mut self.io).poll_write(cx, &front[self.wpos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.wpos += n;
            }
            self.wq_bytes -= front.len();
            self.wq.pop_front();
            self.wpos = 0;
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        while self.rbuf.len() - self.rpos < need {
            if self.rpos > 0 && (self.rpos == self.rbuf.len() || self.rpos > READ_CHUNK) {
                self.rbuf.drain(..self.rpos);
                self.rpos = 0;
            }
            let len = self.rbuf.len();
            let want = (need - (len - self.rpos)).max(READ_CHUNK);
            self.rbuf.resize(len + want, 0);
            let mut rb = ReadBuf::new(&mut self.rbuf[len..]);
            let res = Pin::new(&mut self.io).poll_read(cx, &mut rb);
            let got = rb.filled().len();
            self.rbuf.truncate(len + got);
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if got == 0 => {
                    return if self.rbuf.len() == self.rpos {
                        Poll::Ready(Ok(false))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        Poll::Ready(Ok(true))
    }
}

/// A proxied connection on a session. Returns the session to the pool when
/// dropped, unless the session broke.
pub struct AnytlsStream {
    session: Option<Session>,
    shared: Arc<Shared>,
    sid: u32,
    /// Plaintext of the current PSH frame: rbuf[pr_start..pr_end].
    pr_start: usize,
    pr_end: usize,
    eof: bool,
    fin_sent: bool,
}

impl AnytlsStream {
    pub fn new(session: Session, sid: u32, shared: Arc<Shared>) -> Self {
        Self { session: Some(session), shared, sid, pr_start: 0, pr_end: 0, eof: false, fin_sent: false }
    }

    fn s(&mut self) -> &mut Session {
        self.session.as_mut().expect("session present until drop")
    }

    /// Drives the queued writes (used by connect()).
    pub async fn flush_queue(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.s().poll_drain(cx)).await
    }

    fn handle_control(&mut self, cmd: u8, sid: u32, data: &[u8]) -> io::Result<()> {
        let mine = sid == self.sid;
        match cmd {
            CMD_WASTE | CMD_HEART_RESPONSE => {}
            CMD_FIN if mine => self.eof = true,
            CMD_SYNACK if mine && !data.is_empty() => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("anytls: server could not connect: {}", String::from_utf8_lossy(data)),
                ));
            }
            CMD_HEART_REQUEST => {
                let mut b = Vec::new();
                frame(CMD_HEART_RESPONSE, sid, &[], &mut b);
                self.s().write_logical(b);
            }
            CMD_ALERT => {
                self.s().broken = true;
                return Err(bad(format!("server alert: {}", String::from_utf8_lossy(data))));
            }
            CMD_UPDATE_PADDING => match PaddingScheme::parse(&String::from_utf8_lossy(data)) {
                Some(s) => {
                    tracing::debug!("anytls: server updated the padding scheme");
                    *self.shared.scheme.write().unwrap() = Arc::new(s);
                }
                None => tracing::warn!("anytls: ignoring an invalid padding scheme from the server"),
            },
            // Settings echo, SYNACK ok, frames of earlier streams: nothing to do.
            _ => {}
        }
        Ok(())
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.pr_start < self.pr_end {
                let n = (self.pr_end - self.pr_start).min(out.remaining());
                let start = self.pr_start;
                out.put_slice(&self.s().rbuf[start..start + n]);
                self.pr_start += n;
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            // Push queued control replies only when no write is in flight.
            {
                let s = self.s();
                if !s.wq.is_empty() && s.wpos == 0 {
                    let _ = s.poll_drain(cx);
                }
            }
            let s = self.s();
            let r = s.poll_fill(cx, HEADER);
            let more = match r {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    s.broken = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(m)) => m,
            };
            if !more {
                s.broken = true;
                return Poll::Ready(Ok(()));
            }
            let h = &s.rbuf[s.rpos..s.rpos + HEADER];
            let cmd = h[0];
            let sid = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
            let len = u16::from_be_bytes([h[5], h[6]]) as usize;
            match s.poll_fill(cx, HEADER + len) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    s.broken = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(false)) => {
                    s.broken = true;
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                Poll::Ready(Ok(true)) => {}
            }
            let start = s.rpos + HEADER;
            s.rpos += HEADER + len;
            if cmd == CMD_PSH && sid == self.sid {
                self.pr_start = start;
                self.pr_end = start + len;
                continue;
            }
            let data = self.s().rbuf[start..start + len].to_vec();
            self.handle_control(cmd, sid, &data)?;
        }
    }
}

impl AsyncRead for AnytlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for AnytlsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let sid = self.sid;
        if self.fin_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let s = self.s();
        if s.wq_bytes >= WQ_HIGH
            && let Err(e) = ready!(s.poll_drain(cx))
        {
            s.broken = true;
            return Poll::Ready(Err(e));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(16 * 1024);
        let mut b = Vec::with_capacity(HEADER + n);
        frame(CMD_PSH, sid, &buf[..n], &mut b);
        s.write_logical(b);
        if let Poll::Ready(Err(e)) = s.poll_drain(cx) {
            s.broken = true;
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.s();
        let r = ready!(s.poll_drain(cx));
        if r.is_err() {
            s.broken = true;
        }
        Poll::Ready(r)
    }

    /// Ends this stream (FIN) but keeps the session for reuse.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let sid = self.sid;
            let mut b = Vec::new();
            frame(CMD_FIN, sid, &[], &mut b);
            self.s().write_logical(b);
        }
        self.poll_flush(cx)
    }
}

impl Drop for AnytlsStream {
    fn drop(&mut self) {
        let Some(mut s) = self.session.take() else { return };
        if s.broken {
            return;
        }
        if !self.fin_sent {
            let mut b = Vec::new();
            frame(CMD_FIN, self.sid, &[], &mut b);
            s.write_logical(b);
        }
        self.shared.put_idle(s);
    }
}
