//! A mieru session over its own TCP connection (client side).
//!
//! Observed protocol flow (official client and server, TCP underlay):
//!
//! ```text
//! C -> S  nonce | openSessionRequest(seq 0, payload = SOCKS5 request)   (no SOCKS5 greeting)
//! S -> C  nonce | openSessionResponse(seq 0) | data(seq 1, payload = SOCKS5 reply) | data...
//! C -> S  data(seq 1..)
//! either  closeSessionRequest  ->  other side closeSessionResponse
//! ```
//!
//! Over TCP there are no ACK segments; `unack` is 0 and the window constant.
//! Same I/O rules as the Shadowsocks stream: reads only return Pending from
//! the socket, writes buffer sealed segments and report exact lengths, and
//! the directions never do I/O for each other (the open request is flushed
//! by `connect()` before the stream is handed out).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::proto::*;

const READ_CHUNK: usize = 32 * 1024;
const WBUF_HIGH: usize = 256 * 1024;
const MAX_SUFFIX: usize = 200;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("mieru: {}", msg.into()))
}

#[derive(Debug)]
enum RState {
    Nonce,
    Meta,
    Body(Meta),
    Eof,
}

pub struct MieruStream<S> {
    inner: S,
    hashed: [u8; 32],
    session_id: u32,
    // writer
    enc: Cipher,
    seq: u32,
    wbuf: Vec<u8>,
    wpos: usize,
    close_sent: bool,
    // reader
    rstate: RState,
    peer_nonce: [u8; NONCE_LEN],
    dec: Option<Cipher>,
    rbuf: Vec<u8>,
    rpos: usize,
    /// Plaintext served straight from `rbuf[pr_start..pr_end]`.
    pr_start: usize,
    pr_end: usize,
    /// Bytes of the server's SOCKS5 reply collected so far (until complete).
    reply: Option<Vec<u8>>,
    /// Plaintext left over after the reply, in the same segment.
    leftover: Vec<u8>,
    lpos: usize,
    peer_closed: bool,
}

impl<S> MieruStream<S> {
    /// `socks_request`: the SOCKS5 request (CONNECT or UDP ASSOCIATE).
    pub fn client(inner: S, username: &str, password: &str, socks_request: &[u8]) -> Self {
        assert!(socks_request.len() <= MAX_SESSION_PAYLOAD);
        let hashed = hashed_password(username, password);
        let nonce = new_nonce(username);
        let mut session_id = 0;
        while session_id == 0 {
            session_id = rand::random();
        }
        let mut s = Self {
            inner,
            hashed,
            session_id,
            enc: Cipher::new(&current_key(&hashed), nonce),
            seq: 0,
            wbuf: Vec::with_capacity(512),
            wpos: 0,
            close_sent: false,
            rstate: RState::Nonce,
            peer_nonce: [0; NONCE_LEN],
            dec: None,
            rbuf: Vec::new(),
            rpos: 0,
            pr_start: 0,
            pr_end: 0,
            reply: Some(Vec::new()),
            leftover: Vec::new(),
            lpos: 0,
            peer_closed: false,
        };
        s.wbuf.extend_from_slice(&nonce);
        s.push_session(OPEN_SESSION_REQUEST, socks_request);
        s
    }

    fn suffix() -> usize {
        rand::random_range(0..=MAX_SUFFIX)
    }

    fn push_session(&mut self, ty: u8, payload: &[u8]) {
        let suffix = Self::suffix();
        let meta = Meta::session(ty, self.session_id, self.seq, payload.len() as u16, suffix as u8);
        self.seq = self.seq.wrapping_add(1);
        self.enc.seal_into(&meta.encode(), &mut self.wbuf);
        if !payload.is_empty() {
            self.enc.seal_into(payload, &mut self.wbuf);
        }
        random_padding(&mut self.wbuf, suffix);
    }

    fn push_data(&mut self, payload: &[u8]) {
        let prefix = rand::random_range(0..=1usize);
        let suffix = Self::suffix();
        let meta = Meta::data(
            DATA_CLIENT_TO_SERVER,
            self.session_id,
            self.seq,
            prefix as u8,
            payload.len() as u16,
            suffix as u8,
        );
        self.seq = self.seq.wrapping_add(1);
        self.enc.seal_into(&meta.encode(), &mut self.wbuf);
        random_padding(&mut self.wbuf, prefix);
        self.enc.seal_into(payload, &mut self.wbuf);
        random_padding(&mut self.wbuf, suffix);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MieruStream<S> {
    /// Sends the open-session request and returns the stream. The SOCKS5
    /// reply is checked on the first read.
    pub async fn connect(mut self) -> io::Result<Self> {
        self.flush().await?;
        Ok(self)
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        while self.rbuf.len() - self.rpos < need {
            if self.rpos > 0 && (self.rpos == self.rbuf.len() || self.rpos > READ_CHUNK) {
                debug_assert!(self.pr_start >= self.pr_end);
                self.rbuf.drain(..self.rpos);
                self.rpos = 0;
            }
            let len = self.rbuf.len();
            let want = (need - (len - self.rpos)).max(READ_CHUNK);
            self.rbuf.reserve(want);
            let mut rb = ReadBuf::uninit(&mut self.rbuf.spare_capacity_mut()[..want]);
            let res = Pin::new(&mut self.inner).poll_read(cx, &mut rb);
            let got = rb.filled().len();
            // SAFETY: ReadBuf guarantees the first `got` bytes were initialized.
            unsafe { self.rbuf.set_len(len + got) };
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

    /// First metadata: find the key (the server's clock may round to a
    /// neighbouring 2-minute slot).
    fn open_first_meta(&mut self) -> io::Result<Meta> {
        let frame = &self.rbuf[self.rpos..self.rpos + META_FRAME];
        for key in candidate_keys(&self.hashed) {
            let mut c = Cipher::new(&key, self.peer_nonce);
            let mut copy = frame.to_vec();
            if let Ok(n) = c.open_in_place(&mut copy) {
                self.rpos += META_FRAME;
                self.dec = Some(c);
                return Meta::decode(&copy[..n]).ok_or_else(|| bad("unknown segment type"));
            }
        }
        Err(bad("cannot decrypt the server response (wrong user/password or clock off by more than 4 minutes)"))
    }

    fn open_meta(&mut self) -> io::Result<Meta> {
        let frame = &mut self.rbuf[self.rpos..self.rpos + META_FRAME];
        let n = self.dec.as_mut().unwrap().open_in_place(frame).map_err(|_| bad("decryption failed"))?;
        let m = Meta::decode(&frame[..n]).ok_or_else(|| bad("unknown segment type"));
        self.rpos += META_FRAME;
        m
    }

    /// Feeds server plaintext through the SOCKS5 reply parser first.
    fn deliver(&mut self, start: usize, end: usize) -> io::Result<()> {
        let Some(reply) = self.reply.as_mut() else {
            self.pr_start = start;
            self.pr_end = end;
            return Ok(());
        };
        reply.extend_from_slice(&self.rbuf[start..end]);
        if reply.len() < 5 {
            return Ok(());
        }
        if reply[0] != 5 {
            return Err(bad("bad SOCKS5 reply from server"));
        }
        let need = match reply[3] {
            1 => 10,
            4 => 22,
            3 => 7 + reply[4] as usize,
            _ => return Err(bad("bad SOCKS5 reply address type")),
        };
        if reply.len() < need {
            return Ok(());
        }
        if reply[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("mieru: server refused the request (SOCKS5 reply {})", reply[1]),
            ));
        }
        self.leftover = reply.split_off(need);
        self.lpos = 0;
        self.reply = None;
        Ok(())
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.lpos < self.leftover.len() {
                let n = (self.leftover.len() - self.lpos).min(out.remaining());
                out.put_slice(&self.leftover[self.lpos..self.lpos + n]);
                self.lpos += n;
                return Poll::Ready(Ok(()));
            }
            if self.pr_start < self.pr_end {
                let n = (self.pr_end - self.pr_start).min(out.remaining());
                out.put_slice(&self.rbuf[self.pr_start..self.pr_start + n]);
                self.pr_start += n;
                return Poll::Ready(Ok(()));
            }
            match std::mem::replace(&mut self.rstate, RState::Eof) {
                RState::Eof => return Poll::Ready(Ok(())),
                RState::Nonce => {
                    match self.poll_fill(cx, NONCE_LEN) {
                        Poll::Pending => {
                            self.rstate = RState::Nonce;
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Err(bad("server closed before answering"))),
                        Poll::Ready(Ok(true)) => {}
                    }
                    self.peer_nonce.copy_from_slice(&self.rbuf[self.rpos..self.rpos + NONCE_LEN]);
                    self.rpos += NONCE_LEN;
                    self.rstate = RState::Meta;
                }
                RState::Meta => {
                    match self.poll_fill(cx, META_FRAME) {
                        Poll::Pending => {
                            self.rstate = RState::Meta;
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        // Clean EOF between segments.
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let meta = if self.dec.is_none() { self.open_first_meta()? } else { self.open_meta()? };
                    if meta.session_id != self.session_id {
                        return Poll::Ready(Err(bad("segment for another session")));
                    }
                    self.rstate = RState::Body(meta);
                }
                RState::Body(meta) => {
                    let body = if meta.payload_len > 0 { meta.payload_len as usize + TAG_LEN } else { 0 };
                    let total = meta.prefix_len as usize + body + meta.suffix_len as usize;
                    match self.poll_fill(cx, total) {
                        Poll::Pending => {
                            self.rstate = RState::Body(meta);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let start = self.rpos + meta.prefix_len as usize;
                    let mut plain = (start, start);
                    if body > 0 {
                        let frame = &mut self.rbuf[start..start + body];
                        let n =
                            self.dec.as_mut().unwrap().open_in_place(frame).map_err(|_| bad("decryption failed"))?;
                        plain = (start, start + n);
                    }
                    self.rpos += total;
                    self.rstate = RState::Meta;
                    match meta.ty {
                        OPEN_SESSION_RESPONSE if meta.status != 0 => {
                            return Poll::Ready(Err(bad(format!(
                                "server refused the session (status {})",
                                meta.status
                            ))));
                        }
                        OPEN_SESSION_RESPONSE | ACK_SERVER_TO_CLIENT => {}
                        DATA_SERVER_TO_CLIENT => self.deliver(plain.0, plain.1)?,
                        CLOSE_SESSION_REQUEST => {
                            self.peer_closed = true;
                            self.rstate = RState::Eof;
                        }
                        CLOSE_SESSION_RESPONSE => self.rstate = RState::Eof,
                        t => return Poll::Ready(Err(bad(format!("unexpected segment type {t} from server")))),
                    }
                    if matches!(self.rstate, RState::Eof) && self.reply.is_some() {
                        return Poll::Ready(Err(bad("session closed before the SOCKS5 reply")));
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MieruStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_read_inner(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MieruStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.wbuf.len() - this.wpos >= WBUF_HIGH {
            ready!(this.poll_drain(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_DATA);
        this.push_data(&buf[..n]);
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_sent {
            this.close_sent = true;
            let ty = if this.peer_closed { CLOSE_SESSION_RESPONSE } else { CLOSE_SESSION_REQUEST };
            this.push_session(ty, &[]);
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
