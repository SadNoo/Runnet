//! XTLS Vision (`flow: xtls-rprx-vision`) over TLS 1.3 or REALITY.
//!
//! While the proxied connection is still in its own TLS handshake, every
//! write is wrapped in padding blocks to hide the handshake's record sizes:
//!
//! ```text
//! [uuid(16), first block only] command(1) content_len(2) padding_len(2) content padding
//! ```
//!
//! command 0 = more blocks follow, 1 = padding ends, 2 = padding ends and
//! the connection goes "direct". Both sides watch the inner traffic; once
//! the inner TLS 1.3 handshake is done and application data flows, the
//! sender ends padding with command 2 and from then on writes the inner TLS
//! records straight to TCP, without the outer TLS layer (the inner
//! data is already encrypted). The receiver switches its reads the same
//! way after seeing command 2.
//!
//! Behaviour follows Xray-core's `proxy/proxy.go` (MPL-2.0); code is ours.
//! UDP goes through XUDP (Mux.Cool frames) inside a Vision stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use runnet_core::{Address, UdpSession};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::reality::tls13::TlsStream;

pub const FLOW_VISION: &str = "xtls-rprx-vision";

const CMD_CONTINUE: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;

/// Xray's buffer size; blocks keep content + header within it.
const BUF_SIZE: usize = 8192;
const MAX_BLOCK_CONTENT: usize = BUF_SIZE - 21;
/// Default "testseed": long padding when content < 900 bytes: 900 + rand(500)
/// minus content; otherwise rand(256).
const SEED: [usize; 4] = [900, 500, 900, 256];

/// Protobuf addons carrying the flow name (field 1, string).
pub fn addons() -> Vec<u8> {
    let mut a = vec![0x0a, FLOW_VISION.len() as u8];
    a.extend_from_slice(FLOW_VISION.as_bytes());
    a
}

/// Watches the first packets of the inner traffic (both directions) to
/// learn whether it is TLS, and whether it is TLS 1.3 (direct mode).
struct Filter {
    packets_left: i32,
    is_tls: bool,
    tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl Filter {
    fn new() -> Self {
        Self {
            packets_left: 8,
            is_tls: false,
            tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    fn feed(&mut self, b: &[u8]) {
        if self.packets_left <= 0 {
            return;
        }
        self.packets_left -= 1;
        if b.len() >= 6 {
            if b[..3] == [0x16, 3, 3] && b[5] == 2 {
                // ServerHello
                self.remaining_server_hello = (((b[3] as i32) << 8) | b[4] as i32) + 5;
                self.tls12_or_above = true;
                self.is_tls = true;
                if b.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid = b[43] as usize;
                    if let Some(c) = b.get(43 + sid + 1..43 + sid + 3) {
                        self.cipher = u16::from_be_bytes([c[0], c[1]]);
                    }
                }
            } else if b[..2] == [0x16, 3] && b[5] == 1 {
                self.is_tls = true; // ClientHello
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(b.len());
            self.remaining_server_hello -= b.len() as i32;
            const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
            if b[..end].windows(6).any(|w| w == TLS13_SUPPORTED_VERSIONS) {
                // TLS 1.3; TLS_AES_128_CCM_8_SHA256 (0x1305) is excluded.
                self.enable_xtls = matches!(self.cipher, 0x1301..=0x1304);
                self.packets_left = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_left = 0; // TLS 1.2
            }
        }
    }
}

/// True if `b` is exactly a sequence of whole TLS application data records.
fn is_complete_app_data(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if b.len() - i < 5 || b[i..i + 3] != [0x17, 3, 3] {
            return false;
        }
        let len = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        if len == 0 || b.len() - i - 5 < len {
            return false;
        }
        i += 5 + len;
    }
    true
}

fn pad_block(content: &[u8], command: u8, uuid: &mut Option<[u8; 16]>, long: bool, out: &mut Vec<u8>) {
    let clen = content.len();
    let mut plen = if clen < SEED[0] && long {
        rand::random_range(0..SEED[1]) + SEED[2] - clen
    } else {
        rand::random_range(0..SEED[3])
    };
    plen = plen.min(BUF_SIZE - 21 - clen);
    if let Some(u) = uuid.take() {
        out.extend_from_slice(&u);
    }
    out.push(command);
    out.extend_from_slice(&(clen as u16).to_be_bytes());
    out.extend_from_slice(&(plen as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + plen, 0);
}

enum ReadMode {
    /// VLESS response header: version, addons length, addons.
    Header,
    /// Waiting for the first padding block (starts with our uuid).
    ExpectUuid,
    /// Inside padding blocks.
    Blocks,
    /// Padding over: bytes are data (through REALITY, or raw after direct).
    Plain,
}

pub struct VisionStream {
    inner: TlsStream,
    uuid: [u8; 16],
    filter: Filter,
    // write side
    header: Option<Vec<u8>>,
    uuid_once: Option<[u8; 16]>,
    padding: bool,
    wbuf: Vec<u8>,
    wpos: usize,
    direct_after_wbuf: bool,
    /// The read side queued the header and must push it out.
    read_flush: bool,
    // read side
    mode: ReadMode,
    inbuf: Vec<u8>,
    ipos: usize,
    out: Vec<u8>,
    opos: usize,
    command: u8,
    rem_head: usize,
    head: [u8; 5],
    rem_content: usize,
    rem_padding: usize,
    eof: bool,
}

impl VisionStream {
    /// `header` is the VLESS request header; it goes out with the first
    /// padded write (or an empty padded block if the server speaks first).
    pub fn new(inner: TlsStream, uuid: [u8; 16], header: Vec<u8>) -> Self {
        Self {
            inner,
            uuid,
            filter: Filter::new(),
            header: Some(header),
            uuid_once: Some(uuid),
            padding: true,
            wbuf: Vec::new(),
            wpos: 0,
            direct_after_wbuf: false,
            read_flush: false,
            mode: ReadMode::Header,
            inbuf: Vec::new(),
            ipos: 0,
            out: Vec::new(),
            opos: 0,
            command: 0,
            rem_head: 0,
            head: [0; 5],
            rem_content: 0,
            rem_padding: 0,
            eof: false,
        }
    }

    /// Hands queued bytes to the TLS layer.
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
        if self.direct_after_wbuf {
            self.direct_after_wbuf = false;
            self.inner.set_raw_write();
        }
        Poll::Ready(Ok(()))
    }

    /// Encodes one write while padding (Xray's VisionWriter).
    fn encode(&mut self, data: &[u8]) {
        let mut out = self.header.take().unwrap_or_default();
        let chunks: Vec<&[u8]> = data.chunks(MAX_BLOCK_CONTENT).collect();
        for c in &chunks {
            self.filter.feed(c);
        }
        let complete = is_complete_app_data(data);
        let mut long = self.filter.is_tls;
        let last = chunks.len() - 1;
        let mut raw_rest = false;
        for (i, c) in chunks.iter().enumerate() {
            if raw_rest {
                out.extend_from_slice(c);
                continue;
            }
            let cmd = if self.filter.is_tls && c.len() >= 6 && c[..3] == [0x17, 3, 3] && complete {
                // Inner TLS reached application data: end padding.
                let cmd = if i < last {
                    CMD_CONTINUE
                } else if self.filter.enable_xtls {
                    CMD_DIRECT
                } else {
                    CMD_END
                };
                pad_block(c, cmd, &mut self.uuid_once, true, &mut out);
                self.padding = false;
                long = false;
                cmd
            } else if !self.filter.tls12_or_above && self.filter.packets_left <= 1 {
                // Not TLS (or old TLS): stop padding, rest goes as-is.
                self.padding = false;
                pad_block(c, CMD_END, &mut self.uuid_once, long, &mut out);
                raw_rest = true;
                CMD_END
            } else {
                let cmd = if i == last && !self.padding {
                    if self.filter.enable_xtls { CMD_DIRECT } else { CMD_END }
                } else {
                    CMD_CONTINUE
                };
                pad_block(c, cmd, &mut self.uuid_once, long, &mut out);
                cmd
            };
            if cmd == CMD_DIRECT {
                self.direct_after_wbuf = true;
            }
        }
        self.wbuf.extend_from_slice(&out);
    }

    /// Header plus an empty long-padded block, when the server speaks first.
    fn send_header_alone(&mut self) {
        if let Some(mut h) = self.header.take() {
            pad_block(&[], CMD_CONTINUE, &mut self.uuid_once, true, &mut h);
            self.wbuf.extend_from_slice(&h);
        }
    }

    /// Runs the unpadding state machine over `inbuf`, appending content to
    /// `out`; stops when more input is needed.
    fn decode(&mut self) -> io::Result<()> {
        loop {
            let avail = self.inbuf.len() - self.ipos;
            if avail == 0 {
                return Ok(());
            }
            match self.mode {
                ReadMode::Header => {
                    if avail < 2 {
                        return Ok(());
                    }
                    let alen = self.inbuf[self.ipos + 1] as usize;
                    if avail < 2 + alen {
                        return Ok(());
                    }
                    if self.inbuf[self.ipos] != 0 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "vless: bad response version"));
                    }
                    self.ipos += 2 + alen;
                    self.mode = ReadMode::ExpectUuid;
                }
                ReadMode::ExpectUuid => {
                    let have = &self.inbuf[self.ipos..];
                    let n = have.len().min(16);
                    if have[..n] != self.uuid[..n] {
                        // The server is not padding: plain data from here.
                        self.mode = ReadMode::Plain;
                        continue;
                    }
                    if n < 16 {
                        return Ok(());
                    }
                    self.ipos += 16;
                    self.rem_head = 5;
                    self.mode = ReadMode::Blocks;
                }
                ReadMode::Blocks => {
                    let b = &self.inbuf[self.ipos..];
                    if self.rem_head > 0 {
                        let take = self.rem_head.min(b.len());
                        let start = 5 - self.rem_head;
                        self.head[start..start + take].copy_from_slice(&b[..take]);
                        self.ipos += take;
                        self.rem_head -= take;
                        if self.rem_head == 0 {
                            self.command = self.head[0];
                            self.rem_content = u16::from_be_bytes([self.head[1], self.head[2]]) as usize;
                            self.rem_padding = u16::from_be_bytes([self.head[3], self.head[4]]) as usize;
                        } else {
                            continue;
                        }
                    } else if self.rem_content > 0 {
                        let take = self.rem_content.min(b.len());
                        self.out.extend_from_slice(&b[..take]);
                        self.ipos += take;
                        self.rem_content -= take;
                    } else if self.rem_padding > 0 {
                        let take = self.rem_padding.min(b.len());
                        self.ipos += take;
                        self.rem_padding -= take;
                    }
                    if self.rem_head == 0 && self.rem_content == 0 && self.rem_padding == 0 {
                        match self.command {
                            CMD_CONTINUE => self.rem_head = 5,
                            CMD_END => self.mode = ReadMode::Plain,
                            CMD_DIRECT => {
                                // The rest of this decrypted record is still
                                // data; after it, the wire carries raw bytes.
                                self.inner.set_raw_read();
                                self.mode = ReadMode::Plain;
                            }
                            c => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("vision: unknown command {c}"),
                                ));
                            }
                        }
                    }
                }
                ReadMode::Plain => {
                    self.out.extend_from_slice(&self.inbuf[self.ipos..]);
                    self.ipos = self.inbuf.len();
                }
            }
        }
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Server-first protocols: the request must go out before we wait.
        if this.header.is_some() {
            this.send_header_alone();
            this.read_flush = true;
        }
        if this.read_flush {
            match this.poll_drain(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if let Poll::Ready(r) = Pin::new(&mut this.inner).poll_flush(cx) {
                        r?;
                        this.read_flush = false;
                    }
                }
                Poll::Pending => {}
            }
        }
        loop {
            if this.opos < this.out.len() {
                let n = (this.out.len() - this.opos).min(buf.remaining());
                buf.put_slice(&this.out[this.opos..this.opos + n]);
                this.opos += n;
                if this.opos == this.out.len() {
                    this.out.clear();
                    this.opos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.ipos == this.inbuf.len() {
                this.inbuf.clear();
                this.ipos = 0;
            }
            let start = this.inbuf.len();
            this.inbuf.resize(start + 16 * 1024, 0);
            let mut rb = ReadBuf::new(&mut this.inbuf[start..]);
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut rb);
            let got = rb.filled().len();
            this.inbuf.truncate(start + got);
            ready!(res)?;
            if got == 0 {
                if !matches!(this.mode, ReadMode::Plain) && this.ipos < this.inbuf.len() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.eof = true;
                continue;
            }
            let before = this.out.len();
            this.decode()?;
            if this.out.len() > before {
                let new = this.out[before..].to_vec();
                this.filter.feed(&new);
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.wbuf.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.padding && this.header.is_none() {
            this.filter.feed(buf);
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let n = buf.len().min(64 * 1024);
        this.encode(&buf[..n]);
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.header.is_some() {
            this.send_header_alone();
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---- XUDP over Vision ----

const MUX_NEW: u8 = 1;
const MUX_KEEP: u8 = 2;
const MUX_END: u8 = 3;
const MUX_KEEPALIVE: u8 = 4;
const OPT_DATA: u8 = 1;
const NET_UDP: u8 = 2;

/// UDP through a Vision stream using XUDP (Mux.Cool frames, session 0,
/// with the destination in every frame).
pub struct XudpSession {
    target: Address,
    first: std::sync::Mutex<Option<Address>>,
    reader: Mutex<ReadHalf<VisionStream>>,
    writer: Mutex<WriteHalf<VisionStream>>,
}

impl XudpSession {
    pub fn new(stream: VisionStream, first_target: &Address) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            target: first_target.clone(),
            first: std::sync::Mutex::new(Some(first_target.clone())),
            reader: Mutex::new(r),
            writer: Mutex::new(w),
        }
    }
}

pub fn xudp_frame(new: Option<&Address>, target: &Address, data: &[u8]) -> Vec<u8> {
    let mut meta = vec![0, 0]; // session id 0
    match new {
        Some(dest) => {
            meta.extend_from_slice(&[MUX_NEW, OPT_DATA, NET_UDP]);
            crate::put_addr_port(dest, &mut meta);
            meta.extend_from_slice(&[0u8; 8]); // global id: none
        }
        None => {
            meta.extend_from_slice(&[MUX_KEEP, OPT_DATA, NET_UDP]);
            crate::put_addr_port(target, &mut meta);
        }
    }
    let mut f = Vec::with_capacity(4 + meta.len() + data.len());
    f.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    f.extend_from_slice(&meta);
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    f.extend_from_slice(data);
    f
}

#[async_trait]
impl UdpSession for XudpSession {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        if data.len() > u16::MAX as usize - 600 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "xudp: datagram too large"));
        }
        let new = self.first.lock().unwrap().take();
        let frame = xudp_frame(new.as_ref(), target, data);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.reader.lock().await;
        loop {
            let ml = r.read_u16().await? as usize;
            if ml < 4 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut meta = vec![0u8; ml];
            r.read_exact(&mut meta).await?;
            let status = meta[2];
            let has_data = meta[3] & OPT_DATA != 0;
            let from = if status == MUX_KEEP && ml > 4 && meta[4] == NET_UDP {
                crate::parse_addr_port(&meta[5..]).map(|(a, _)| a)
            } else {
                None
            };
            match status {
                MUX_KEEP | MUX_NEW | MUX_KEEPALIVE => {}
                MUX_END => return Err(io::ErrorKind::UnexpectedEof.into()),
                s => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("xudp: status {s}"))),
            }
            if !has_data {
                continue;
            }
            let len = r.read_u16().await? as usize;
            let mut data = vec![0u8; len];
            r.read_exact(&mut data).await?;
            if status == MUX_KEEPALIVE {
                continue;
            }
            let n = len.min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            return Ok((n, from.unwrap_or_else(|| self.target.clone())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addons_bytes() {
        let a = addons();
        assert_eq!(a[0], 0x0a);
        assert_eq!(a[1] as usize, a.len() - 2);
        assert_eq!(&a[2..], b"xtls-rprx-vision");
    }

    #[test]
    fn complete_records() {
        assert!(is_complete_app_data(&[0x17, 3, 3, 0, 2, 9, 9, 0x17, 3, 3, 0, 1, 7]));
        assert!(!is_complete_app_data(&[0x17, 3, 3, 0, 2, 9]));
        assert!(!is_complete_app_data(&[0x16, 3, 3, 0, 1, 9]));
    }

    #[test]
    fn filter_detects_tls13_server_hello() {
        // Minimal ServerHello record: header, type 2, ..., session id 32,
        // cipher 0x1301, then supported_versions(0x0304).
        let mut sh = vec![0x16, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        sh.extend_from_slice(&[0u8; 32]); // random
        sh.push(32);
        sh.extend_from_slice(&[0u8; 32]); // session id
        sh.extend_from_slice(&[0x13, 0x01, 0]);
        sh.extend_from_slice(&[0, 6, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let len = sh.len() - 5;
        sh[3] = (len >> 8) as u8;
        sh[4] = len as u8;
        let mut f = Filter::new();
        f.feed(&[0x16, 3, 1, 0, 10, 1, 0, 0, 0, 0]);
        assert!(f.is_tls);
        f.feed(&sh);
        assert!(f.tls12_or_above && f.enable_xtls);
        assert_eq!(f.cipher, 0x1301);
        assert_eq!(f.packets_left, 0);
    }

    #[test]
    fn padding_block_layout() {
        let mut uuid = Some([7u8; 16]);
        let mut out = Vec::new();
        pad_block(b"abc", CMD_END, &mut uuid, true, &mut out);
        assert!(uuid.is_none());
        assert_eq!(&out[..16], &[7u8; 16]);
        assert_eq!(out[16], CMD_END);
        assert_eq!(u16::from_be_bytes([out[17], out[18]]), 3);
        let plen = u16::from_be_bytes([out[19], out[20]]) as usize;
        assert!((897..1397).contains(&plen), "{plen}");
        assert_eq!(&out[21..24], b"abc");
        assert_eq!(out.len(), 24 + plen);
    }
}
