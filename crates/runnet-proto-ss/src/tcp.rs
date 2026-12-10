//! Shadowsocks stream (TCP) for AEAD and AEAD-2022, client and server roles.
//!
//! Design rules (the reasons this replaces the shadowsocks crate's stream):
//!
//! * Reading: ciphertext is accumulated in `rbuf`. Whenever a frame is
//!   incomplete we read from the socket, so `Pending` is only ever returned
//!   by the socket itself, with its waker registered.
//! * Writing: plaintext is sealed into `wbuf` and the accepted length is
//!   reported exactly. Pending ciphertext is pushed out by the next write or
//!   by `poll_flush` (standard buffered-writer semantics).
//! * The two directions never do I/O for each other, with one exception: a
//!   client whose app sends nothing (server-speaks-first protocols) flushes
//!   the request header from the read side after [`HEADER_FLUSH_DELAY`]. At
//!   that point no write is in flight, so no writer waker can be lost.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use runnet_core::Address;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use crate::addr;
use crate::crypto::{Aead, Keys, TAG_LEN, random_bytes, tcp_identity_headers};

pub const HEADER_FLUSH_DELAY: Duration = Duration::from_millis(100);
/// SIP022: reject headers whose timestamp is further than this from now.
const MAX_TIME_DIFF: u64 = 30;
const READ_CHUNK: usize = 32 * 1024;
/// Stop sealing new data while this much ciphertext waits for the socket.
const WBUF_HIGH: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug)]
enum RState {
    Salt,
    /// 2022 client: response fixed header (type, time, request salt, length).
    RespHeader,
    /// 2022 server: request fixed header (type, time, var-header length).
    ReqHeader,
    /// 2022 server: variable header of `len` bytes (address, padding, data).
    VarHeader(usize),
    Length,
    Data(usize),
    Eof,
}

#[derive(Debug, PartialEq, Eq)]
enum WState {
    /// Nothing sent yet (header goes with the first data).
    Fresh,
    /// Client: the read side is flushing a header-only first packet.
    HeaderOnly,
    Established,
}

pub struct SsStream<S> {
    inner: S,
    keys: Arc<Keys>,
    role: Role,
    // ---- writer
    wstate: WState,
    enc: Option<Aead>,
    my_salt: Vec<u8>,
    /// Client: request target. Consumed by the first packet.
    target: Option<Address>,
    wbuf: Vec<u8>,
    wpos: usize,
    flush_timer: Option<Pin<Box<Sleep>>>,
    // ---- reader
    rstate: RState,
    dec: Option<Aead>,
    peer_salt: Vec<u8>,
    rbuf: Vec<u8>,
    rpos: usize,
    /// Plaintext not yet handed out: the 2022 request's initial payload ...
    plain: Vec<u8>,
    ppos: usize,
    /// ... or a decrypted data chunk, served straight from `rbuf`
    /// (`rbuf[pr_start..pr_end]`, no copy). `rbuf` is only compacted when
    /// this range is empty.
    pr_start: usize,
    pr_end: usize,
    /// Server: target parsed from the request.
    request_target: Option<Address>,
    /// Legacy server: the first data chunk starts with the address.
    legacy_addr_pending: bool,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn check_time(ts: u64) -> io::Result<()> {
    if now().abs_diff(ts) > MAX_TIME_DIFF {
        return Err(bad("ss: header timestamp out of range (check the clock)"));
    }
    Ok(())
}

impl<S> SsStream<S> {
    pub fn client(inner: S, keys: Arc<Keys>, target: Address) -> Self {
        Self::new(inner, keys, Role::Client, Some(target))
    }

    pub fn server(inner: S, keys: Arc<Keys>) -> Self {
        Self::new(inner, keys, Role::Server, None)
    }

    fn new(inner: S, keys: Arc<Keys>, role: Role, target: Option<Address>) -> Self {
        let legacy_server = role == Role::Server && !keys.method.is_2022();
        Self {
            inner,
            keys,
            role,
            wstate: WState::Fresh,
            enc: None,
            my_salt: Vec::new(),
            target,
            wbuf: Vec::new(),
            wpos: 0,
            flush_timer: None,
            rstate: RState::Salt,
            dec: None,
            peer_salt: Vec::new(),
            rbuf: Vec::new(),
            rpos: 0,
            plain: Vec::new(),
            ppos: 0,
            pr_start: 0,
            pr_end: 0,
            request_target: None,
            legacy_addr_pending: legacy_server,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Server: the requested target, once the request header was read.
    pub fn request_target(&self) -> Option<&Address> {
        self.request_target.as_ref()
    }

    fn method_2022(&self) -> bool {
        self.keys.method.is_2022()
    }

    fn salt_len(&self) -> usize {
        self.keys.method.salt_len()
    }

    // ------------------------------------------------------------- writing

    /// Seals one data chunk (length chunk + payload chunk).
    fn seal_chunk(&mut self, data: &[u8]) {
        let enc = self.enc.as_mut().expect("salt chosen");
        enc.seal_into(&(data.len() as u16).to_be_bytes(), &mut self.wbuf);
        enc.seal_into(data, &mut self.wbuf);
    }

    fn start_writer(&mut self) {
        let mut salt = vec![0u8; self.salt_len()];
        random_bytes(&mut salt);
        self.enc = Some(Aead::new(self.keys.method, &self.keys.session_subkey(&salt)));
        self.wbuf.extend_from_slice(&salt);
        self.my_salt = salt;
    }

    /// First packet; returns how many bytes of `data` it carries.
    fn seal_first(&mut self, data: &[u8]) -> usize {
        self.start_writer();
        let m = self.keys.method;
        match self.role {
            Role::Client => {
                let target = self.target.take().expect("client has a target");
                let alen = addr::encoded_len(&target);
                if m.is_2022() {
                    if !self.keys.identity_keys.is_empty() {
                        let eih = tcp_identity_headers(&self.keys, &self.my_salt);
                        self.wbuf.extend_from_slice(&eih);
                    }
                    // Padding only when there is no payload (SIP022 requires
                    // padding or payload in the first packet).
                    let n = data.len().min(m.max_payload() - alen - 2);
                    let pad = if n == 0 { rand::random_range(1..=900usize) } else { 0 };
                    let mut var = Vec::with_capacity(alen + 2 + pad + n);
                    addr::encode(&target, &mut var);
                    var.extend_from_slice(&(pad as u16).to_be_bytes());
                    var.resize(var.len() + pad, 0);
                    var.extend_from_slice(&data[..n]);
                    let mut fixed = Vec::with_capacity(11);
                    fixed.push(0); // client stream
                    fixed.extend_from_slice(&now().to_be_bytes());
                    fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());
                    let enc = self.enc.as_mut().unwrap();
                    enc.seal_into(&fixed, &mut self.wbuf);
                    enc.seal_into(&var, &mut self.wbuf);
                    n
                } else {
                    let n = data.len().min(m.max_payload() - alen);
                    let mut first = Vec::with_capacity(alen + n);
                    addr::encode(&target, &mut first);
                    first.extend_from_slice(&data[..n]);
                    self.seal_chunk(&first);
                    n
                }
            }
            Role::Server => {
                let n = data.len().min(m.max_payload());
                if m.is_2022() {
                    let mut fixed = Vec::with_capacity(11 + self.peer_salt.len());
                    fixed.push(1); // server stream
                    fixed.extend_from_slice(&now().to_be_bytes());
                    fixed.extend_from_slice(&self.peer_salt);
                    fixed.extend_from_slice(&(n as u16).to_be_bytes());
                    let enc = self.enc.as_mut().unwrap();
                    enc.seal_into(&fixed, &mut self.wbuf);
                    enc.seal_into(&data[..n], &mut self.wbuf);
                } else {
                    self.seal_chunk(&data[..n]);
                }
                n
            }
        }
    }

    fn compact_rbuf(&mut self) {
        debug_assert!(self.pr_start >= self.pr_end, "plaintext still referenced in rbuf");
        if self.rpos > 0 && (self.rpos == self.rbuf.len() || self.rpos > READ_CHUNK) {
            self.rbuf.drain(..self.rpos);
            self.rpos = 0;
        }
    }
}

impl<S: AsyncWrite + Unpin> SsStream<S> {
    /// Writes pending ciphertext to the socket.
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
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wstate == WState::HeaderOnly {
            ready!(this.poll_drain(cx))?;
            this.wstate = WState::Established;
        }
        // Bound memory: push out what we have before sealing more.
        if this.wbuf.len() - this.wpos >= WBUF_HIGH {
            ready!(this.poll_drain(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.role == Role::Server && this.method_2022() && this.peer_salt.is_empty() {
            return Poll::Ready(Err(bad("ss server: cannot respond before reading the request")));
        }
        let n = if this.wstate == WState::Fresh {
            this.flush_timer = None;
            this.wstate = WState::Established;
            this.seal_first(buf)
        } else {
            let n = buf.len().min(this.keys.method.max_payload());
            this.seal_chunk(&buf[..n]);
            n
        };
        // Opportunistic send; if the socket is full the data stays buffered
        // and goes out on the next write or flush.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if this.wstate == WState::HeaderOnly {
            this.wstate = WState::Established;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsStream<S> {
    /// Ensures `need` unread bytes are in `rbuf`. `Ok(false)`: clean EOF
    /// before any byte of this frame.
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        while self.rbuf.len() - self.rpos < need {
            self.compact_rbuf();
            let len = self.rbuf.len();
            let want = (need - (len - self.rpos)).max(READ_CHUNK);
            self.rbuf.reserve(want);
            // Read straight into spare capacity (no zero-filling).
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

    /// Decrypts the next `len` bytes (ciphertext + tag) of `rbuf` in place.
    fn open_frame(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let n = self.open_frame_in_place(len)?;
        Ok(self.rbuf[self.rpos - len..self.rpos - len + n].to_vec())
    }

    /// Decrypts in place and returns the plaintext length; the plaintext is
    /// at `rbuf[rpos - len ..]` afterwards.
    fn open_frame_in_place(&mut self, len: usize) -> io::Result<usize> {
        let frame = &mut self.rbuf[self.rpos..self.rpos + len];
        let n = self
            .dec
            .as_mut()
            .expect("salt read")
            .open_in_place(frame)
            .map_err(|_| bad("ss: decryption failed (wrong password or method?)"))?;
        self.rpos += len;
        Ok(n)
    }

    /// Client: push the request header alone when the app stays silent.
    fn poll_header_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wstate == WState::Fresh {
            let timer = self.flush_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(HEADER_FLUSH_DELAY)));
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Ready(Ok(()));
            }
            self.flush_timer = None;
            self.seal_first(&[]);
            self.wstate = WState::HeaderOnly;
        }
        if self.wstate == WState::HeaderOnly {
            ready!(self.poll_drain(cx))?;
            self.wstate = WState::Established;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.role == Role::Client {
            ready!(self.poll_header_flush(cx))?;
        }
        loop {
            if self.ppos < self.plain.len() {
                let n = (self.plain.len() - self.ppos).min(out.remaining());
                out.put_slice(&self.plain[self.ppos..self.ppos + n]);
                self.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if self.pr_start < self.pr_end {
                let n = (self.pr_end - self.pr_start).min(out.remaining());
                out.put_slice(&self.rbuf[self.pr_start..self.pr_start + n]);
                self.pr_start += n;
                return Poll::Ready(Ok(()));
            }
            let tag = TAG_LEN;
            let salt_len = self.salt_len();
            match self.rstate {
                RState::Eof => return Poll::Ready(Ok(())),
                RState::Salt => {
                    if !ready!(self.poll_fill(cx, salt_len))? {
                        self.rstate = RState::Eof;
                        continue;
                    }
                    self.peer_salt = self.rbuf[self.rpos..self.rpos + salt_len].to_vec();
                    self.rpos += salt_len;
                    self.dec = Some(Aead::new(self.keys.method, &self.keys.session_subkey(&self.peer_salt)));
                    self.rstate = match (self.method_2022(), self.role) {
                        (false, _) => RState::Length,
                        (true, Role::Client) => RState::RespHeader,
                        (true, Role::Server) => RState::ReqHeader,
                    };
                }
                RState::RespHeader => {
                    let need = 1 + 8 + salt_len + 2 + tag;
                    if !ready!(self.poll_fill(cx, need))? {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let h = self.open_frame(need)?;
                    if h[0] != 1 {
                        return Poll::Ready(Err(bad("ss: bad response header type")));
                    }
                    check_time(u64::from_be_bytes(h[1..9].try_into().unwrap()))?;
                    if h[9..9 + salt_len] != self.my_salt[..] {
                        return Poll::Ready(Err(bad("ss: response does not match our request salt")));
                    }
                    let len = u16::from_be_bytes([h[9 + salt_len], h[10 + salt_len]]) as usize;
                    self.rstate = RState::Data(len);
                }
                RState::ReqHeader => {
                    let need = 1 + 8 + 2 + tag;
                    if !ready!(self.poll_fill(cx, need))? {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let h = self.open_frame(need)?;
                    if h[0] != 0 {
                        return Poll::Ready(Err(bad("ss: bad request header type")));
                    }
                    check_time(u64::from_be_bytes(h[1..9].try_into().unwrap()))?;
                    self.rstate = RState::VarHeader(u16::from_be_bytes([h[9], h[10]]) as usize);
                }
                RState::VarHeader(len) => {
                    if !ready!(self.poll_fill(cx, len + tag))? {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let v = self.open_frame(len + tag)?;
                    let (target, used) = addr::decode(&v).ok_or_else(|| bad("ss: bad address in request"))?;
                    let pad_at = used;
                    if v.len() < pad_at + 2 {
                        return Poll::Ready(Err(bad("ss: truncated request header")));
                    }
                    let pad = u16::from_be_bytes([v[pad_at], v[pad_at + 1]]) as usize;
                    let data_at = pad_at + 2 + pad;
                    if v.len() < data_at {
                        return Poll::Ready(Err(bad("ss: bad padding length")));
                    }
                    self.request_target = Some(target);
                    self.plain = v[data_at..].to_vec();
                    self.ppos = 0;
                    self.rstate = RState::Length;
                    if out.remaining() == 0 {
                        // handshake() probes with an empty buffer: stop here.
                        return Poll::Ready(Ok(()));
                    }
                }
                RState::Length => {
                    if !ready!(self.poll_fill(cx, 2 + tag))? {
                        self.rstate = RState::Eof;
                        continue;
                    }
                    let l = self.open_frame(2 + tag)?;
                    let mut len = u16::from_be_bytes([l[0], l[1]]) as usize;
                    if !self.method_2022() {
                        len &= 0x3FFF;
                    }
                    self.rstate = RState::Data(len);
                }
                RState::Data(len) => {
                    if !ready!(self.poll_fill(cx, len + tag))? {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let n = self.open_frame_in_place(len + tag)?;
                    let start = self.rpos - (len + tag);
                    let mut skip = 0;
                    if self.legacy_addr_pending {
                        let (target, used) = addr::decode(&self.rbuf[start..start + n])
                            .ok_or_else(|| bad("ss: bad address in request"))?;
                        self.request_target = Some(target);
                        skip = used;
                        self.legacy_addr_pending = false;
                    }
                    self.pr_start = start + skip;
                    self.pr_end = start + n;
                    self.rstate = RState::Length;
                    if out.remaining() == 0 && self.request_target.is_some() {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_read_inner(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsStream<S> {
    /// Server role: reads until the request header (target address) is in.
    pub async fn handshake(&mut self) -> io::Result<Address> {
        std::future::poll_fn(|cx| {
            while self.request_target.is_none() {
                let mut empty = [0u8; 0];
                let mut rb = ReadBuf::new(&mut empty);
                // A zero-capacity read still drives the state machine.
                ready!(self.poll_read_handshake(cx, &mut rb))?;
                if self.request_target.is_none() && matches!(self.rstate, RState::Eof) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
            Poll::Ready(Ok(self.request_target.clone().unwrap()))
        })
        .await
    }

    fn poll_read_handshake(&mut self, cx: &mut Context<'_>, rb: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_read_inner(cx, rb)
    }
}
