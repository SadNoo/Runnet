//! Minimal TLS 1.3 client (RFC 8446) for REALITY: our own ClientHello,
//! key schedule, record layer, and a stream that handles post-handshake
//! messages (tickets, KeyUpdate, alerts).
//!
//! Certificate checking is left to the caller (REALITY verifies an HMAC
//! over the server's temporary ed25519 key); the handshake itself still
//! checks CertificateVerify and Finished.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ring::{aead, digest, hmac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub const CT_CCS: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APP: u8 = 23;

pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_REQUEST: u8 = 13;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;

const MAX_PLAINTEXT: usize = 16384;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

pub fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tls: {}", msg.into()))
}

#[derive(Clone, Copy)]
pub struct Suite {
    pub id: u16,
    aead: &'static aead::Algorithm,
    pub hash: &'static digest::Algorithm,
    hmac: hmac::Algorithm,
}

impl Suite {
    pub fn from_id(id: u16) -> Option<Suite> {
        Some(match id {
            0x1301 => Suite { id, aead: &aead::AES_128_GCM, hash: &digest::SHA256, hmac: hmac::HMAC_SHA256 },
            0x1302 => Suite { id, aead: &aead::AES_256_GCM, hash: &digest::SHA384, hmac: hmac::HMAC_SHA384 },
            0x1303 => Suite { id, aead: &aead::CHACHA20_POLY1305, hash: &digest::SHA256, hmac: hmac::HMAC_SHA256 },
            _ => return None,
        })
    }

    pub fn hash_len(&self) -> usize {
        self.hash.output_len()
    }

    pub fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac, key), data).as_ref().to_vec()
    }

    pub fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.hmac(salt, ikm)
    }

    /// HKDF-Expand-Label.
    pub fn expand_label(&self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        let key = hmac::Key::new(self.hmac, secret);
        let mut out = Vec::with_capacity(len);
        let mut prev: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < len {
            let mut ctx = hmac::Context::with_key(&key);
            ctx.update(&prev);
            ctx.update(&info);
            ctx.update(&[i]);
            prev = ctx.sign().as_ref().to_vec();
            out.extend_from_slice(&prev);
            i += 1;
        }
        out.truncate(len);
        out
    }

    pub fn derive_secret(&self, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.hash_len())
    }

    pub fn empty_hash(&self) -> Vec<u8> {
        digest::digest(self.hash, b"").as_ref().to_vec()
    }
}

/// One direction's traffic keys.
pub struct Keys {
    suite: Suite,
    secret: Vec<u8>,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Keys {
    pub fn new(suite: Suite, secret: Vec<u8>) -> Keys {
        let k = suite.expand_label(&secret, "key", &[], suite.aead.key_len());
        let iv = suite.expand_label(&secret, "iv", &[], 12);
        Keys {
            suite,
            key: aead::LessSafeKey::new(aead::UnboundKey::new(suite.aead, &k).expect("key length")),
            iv: iv.try_into().expect("iv length"),
            secret,
            seq: 0,
        }
    }

    fn nonce(&mut self) -> aead::Nonce {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        self.seq += 1;
        aead::Nonce::assume_unique_for_key(n)
    }

    /// Next generation keys after a KeyUpdate.
    pub fn update(&self) -> Keys {
        let next = self.suite.expand_label(&self.secret, "traffic upd", &[], self.suite.hash_len());
        Keys::new(self.suite, next)
    }

    /// Appends one encrypted record carrying `data` of type `ct`.
    pub fn seal(&mut self, ct: u8, data: &[u8], out: &mut Vec<u8>) {
        let len = data.len() + 1 + aead::MAX_TAG_LEN;
        let hdr = [CT_APP, 3, 3, (len >> 8) as u8, len as u8];
        out.extend_from_slice(&hdr);
        let start = out.len();
        out.extend_from_slice(data);
        out.push(ct);
        let nonce = self.nonce();
        let tag = self.key.seal_in_place_separate_tag(nonce, aead::Aad::from(hdr), &mut out[start..]).expect("seal");
        out.extend_from_slice(tag.as_ref());
    }

    /// Decrypts a record body in place; returns (content type, plaintext length).
    pub fn open(&mut self, hdr: &[u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        let nonce = self.nonce();
        let plain =
            self.key.open_in_place(nonce, aead::Aad::from(*hdr), body).map_err(|_| bad("record decryption failed"))?;
        let end = plain.iter().rposition(|&b| b != 0).ok_or_else(|| bad("record without content type"))?;
        Ok((plain[end], end))
    }
}

/// Reads one record: (type, header, body).
pub async fn read_record(io: &mut TcpStream) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return Err(bad("record too long"));
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    Ok((hdr[0], hdr, body))
}

pub fn plain_record(ct: u8, version: u16, data: &[u8], out: &mut Vec<u8>) {
    for chunk in data.chunks(MAX_PLAINTEXT) {
        out.push(ct);
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
}

/// Splits handshake messages out of a byte buffer: (type, full message).
pub fn next_message(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    let msg: Vec<u8> = buf.drain(..4 + len).collect();
    Some((msg[0], msg))
}

/// Reads handshake messages from encrypted records until one is complete.
pub async fn read_handshake(io: &mut TcpStream, keys: &mut Keys, buf: &mut Vec<u8>) -> io::Result<(u8, Vec<u8>)> {
    loop {
        if let Some(m) = next_message(buf) {
            return Ok(m);
        }
        if buf.len() > 1 << 20 {
            return Err(bad("handshake message too long"));
        }
        let (ct, hdr, mut body) = read_record(io).await?;
        match ct {
            CT_CCS => continue,
            CT_ALERT => return Err(bad(format!("server alert {:?}", body))),
            CT_APP => {}
            _ => return Err(bad(format!("unexpected record type {ct} during handshake"))),
        }
        let (inner, n) = keys.open(&hdr, &mut body)?;
        match inner {
            CT_HANDSHAKE => buf.extend_from_slice(&body[..n]),
            CT_ALERT => return Err(bad(format!("server alert {:?}", &body[..n]))),
            _ => return Err(bad(format!("unexpected content type {inner} during handshake"))),
        }
    }
}

/// An established TLS 1.3 connection.
pub struct TlsStream {
    io: TcpStream,
    read: Keys,
    write: Keys,
    /// Received ciphertext (whole records are taken from the front).
    rbuf: Vec<u8>,
    /// Decrypted application data waiting: rbuf-independent.
    plain: Vec<u8>,
    ppos: usize,
    /// Post-handshake handshake bytes.
    hs: Vec<u8>,
    /// Sealed records waiting for the socket.
    wbuf: Vec<u8>,
    wpos: usize,
    eof: bool,
    closed: bool,
    /// After an XTLS Vision "direct" switch: bypass the record layer.
    raw_read: bool,
    raw_write: bool,
}

impl TlsStream {
    /// From now on, reads return the bytes after the current record as
    /// they are on the wire (decrypted-but-unread data still comes first).
    pub fn set_raw_read(&mut self) {
        self.raw_read = true;
    }

    /// From now on, writes go to the socket unencrypted (after the records
    /// already queued), and shutdown sends no close_notify.
    pub fn set_raw_write(&mut self) {
        self.raw_write = true;
    }

    pub fn new(io: TcpStream, read: Keys, write: Keys, leftover: Vec<u8>) -> Self {
        Self {
            io,
            read,
            write,
            rbuf: leftover,
            plain: Vec::new(),
            ppos: 0,
            hs: Vec::new(),
            wbuf: Vec::new(),
            wpos: 0,
            eof: false,
            closed: false,
            raw_read: false,
            raw_write: false,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    /// Handles one decrypted non-application record.
    fn handle(&mut self, ct: u8, data: &[u8]) -> io::Result<()> {
        match ct {
            CT_ALERT => {
                if data.len() >= 2 && data[1] == 0 {
                    self.eof = true; // close_notify
                    Ok(())
                } else {
                    Err(bad(format!("server alert {data:?}")))
                }
            }
            CT_HANDSHAKE => {
                self.hs.extend_from_slice(data);
                while let Some((t, msg)) = next_message(&mut self.hs) {
                    match t {
                        HS_NEW_SESSION_TICKET => {}
                        HS_KEY_UPDATE => {
                            self.read = self.read.update();
                            if msg.get(4) == Some(&1) {
                                // update_requested: answer with our own
                                // KeyUpdate (not requested), then switch.
                                let mut wb = std::mem::take(&mut self.wbuf);
                                self.write.seal(CT_HANDSHAKE, &[HS_KEY_UPDATE, 0, 0, 1, 0], &mut wb);
                                self.wbuf = wb;
                                self.write = self.write.update();
                            }
                        }
                        _ => return Err(bad(format!("unexpected post-handshake message {t}"))),
                    }
                }
                Ok(())
            }
            _ => Err(bad(format!("unexpected content type {ct}"))),
        }
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.ppos < this.plain.len() {
                let n = (this.plain.len() - this.ppos).min(out.remaining());
                out.put_slice(&this.plain[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.raw_read {
                if !this.rbuf.is_empty() {
                    let n = this.rbuf.len().min(out.remaining());
                    out.put_slice(&this.rbuf[..n]);
                    this.rbuf.drain(..n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.io).poll_read(cx, out);
            }
            // A whole record buffered?
            if this.rbuf.len() >= 5 {
                let len = u16::from_be_bytes([this.rbuf[3], this.rbuf[4]]) as usize;
                if len > MAX_CIPHERTEXT {
                    return Poll::Ready(Err(bad("record too long")));
                }
                if this.rbuf.len() >= 5 + len {
                    let hdr: [u8; 5] = this.rbuf[..5].try_into().unwrap();
                    let mut body: Vec<u8> = this.rbuf[5..5 + len].to_vec();
                    this.rbuf.drain(..5 + len);
                    match hdr[0] {
                        CT_CCS => continue,
                        CT_APP => {}
                        t => return Poll::Ready(Err(bad(format!("unexpected record type {t}")))),
                    }
                    let (ct, n) = this.read.open(&hdr, &mut body)?;
                    if ct == CT_APP {
                        body.truncate(n);
                        this.plain = body;
                        this.ppos = 0;
                    } else {
                        this.handle(ct, &body[..n])?;
                        // Push a KeyUpdate answer if no write is in flight.
                        if this.wpos == 0 && !this.wbuf.is_empty() {
                            let _ = this.poll_drain(cx);
                        }
                    }
                    continue;
                }
            }
            // Need more bytes from the socket.
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                if this.rbuf.is_empty() {
                    // EOF without close_notify; treat as end of stream.
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.rbuf.extend_from_slice(rb.filled());
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Keep at most one batch of records in flight.
        if !this.wbuf.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.raw_write {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        let n = buf.len().min(4 * MAX_PLAINTEXT);
        for chunk in buf[..n].chunks(MAX_PLAINTEXT) {
            let mut wb = std::mem::take(&mut this.wbuf);
            this.write.seal(CT_APP, chunk, &mut wb);
            this.wbuf = wb;
        }
        // Start sending; errors surface on the next call.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.closed {
            this.closed = true;
            ready!(this.poll_drain(cx))?;
            if this.raw_write {
                return Pin::new(&mut this.io).poll_shutdown(cx);
            }
            let mut wb = std::mem::take(&mut this.wbuf);
            this.write.seal(CT_ALERT, &[1, 0], &mut wb); // close_notify
            this.wbuf = wb;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Writes all of `data` to the socket (handshake phase).
pub async fn send(io: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    io.write_all(data).await?;
    io.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8448 "Simple 1-RTT Handshake": early secret and handshake
    /// derivation for TLS_AES_128_GCM_SHA256.
    #[test]
    fn key_schedule_rfc8448() {
        let s = Suite::from_id(0x1301).unwrap();
        let zero = [0u8; 32];
        let early = s.extract(&[0u8; 32], &zero);
        assert_eq!(hex(&early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        let derived = s.derive_secret(&early, "derived", &s.empty_hash());
        assert_eq!(hex(&derived), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    }

    #[test]
    fn records_roundtrip_all_suites_and_key_update() {
        for id in [0x1301, 0x1302, 0x1303] {
            let s = Suite::from_id(id).unwrap();
            let secret = vec![9u8; s.hash_len()];
            let (mut tx, mut rx) = (Keys::new(s, secret.clone()), Keys::new(s, secret));
            for round in 0..3 {
                let mut rec = Vec::new();
                tx.seal(CT_APP, b"hello", &mut rec);
                let hdr: [u8; 5] = rec[..5].try_into().unwrap();
                let (ct, n) = rx.open(&hdr, &mut rec[5..]).unwrap();
                assert_eq!((ct, &rec[5..5 + n]), (CT_APP, &b"hello"[..]), "suite {id:#x} round {round}");
                if round == 1 {
                    tx = tx.update();
                    rx = rx.update();
                }
            }
            // A record from the wrong key generation must not open.
            let mut rec = Vec::new();
            tx.update().seal(CT_APP, b"x", &mut rec);
            let hdr: [u8; 5] = rec[..5].try_into().unwrap();
            assert!(rx.open(&hdr, &mut rec[5..]).is_err());
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
