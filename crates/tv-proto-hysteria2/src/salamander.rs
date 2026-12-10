//! "Salamander" obfuscation: every UDP packet is `salt(8) | payload ^
//! BLAKE2b-256(key | salt)` (repeating the 32-byte hash).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

const SALT: usize = 8;

fn mask(key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(key);
    h.update(salt);
    h.finalize().into()
}

/// Obfuscates `payload` into `out` (salt + masked payload).
pub fn obfuscate(key: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    let salt: [u8; SALT] = rand::random();
    let m = mask(key, &salt);
    out.clear();
    out.extend_from_slice(&salt);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 32]));
}

/// Deobfuscates a packet in place; returns the payload length (moved to
/// the start of `buf`), or None if the packet is too short.
pub fn deobfuscate(key: &[u8], buf: &mut [u8]) -> Option<usize> {
    if buf.len() <= SALT {
        return None;
    }
    let m = mask(key, &buf[..SALT]);
    let n = buf.len() - SALT;
    for i in 0..n {
        buf[i] = buf[i + SALT] ^ m[i % 32];
    }
    Some(n)
}

/// UDP socket for quinn that applies Salamander to every packet.
pub struct SalamanderSocket {
    io: UdpSocket,
    key: Vec<u8>,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket").field("local", &self.io.local_addr().ok()).finish()
    }
}

impl SalamanderSocket {
    pub fn new(io: UdpSocket, key: &[u8]) -> Self {
        Self { io, key: key.to_vec() }
    }
}

#[derive(Debug)]
struct Poller(Arc<SalamanderSocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
        let mut buf = Vec::with_capacity(seg + SALT);
        for chunk in t.contents.chunks(seg) {
            obfuscate(&self.key, chunk, &mut buf);
            self.io.try_send_to(&buf, t.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut rb = ReadBuf::new(&mut bufs[0]);
            let from = std::task::ready!(self.io.poll_recv_from(cx, &mut rb))?;
            let n = rb.filled().len();
            // Invalid (too short) packets are dropped.
            if let Some(len) = deobfuscate(&self.key, &mut bufs[0][..n]) {
                meta[0] = RecvMeta { addr: from, len, stride: len, ..Default::default() };
                return Poll::Ready(Ok(1));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = b"secret";
        let data: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
        let mut out = Vec::new();
        obfuscate(key, &data, &mut out);
        assert_eq!(out.len(), data.len() + 8);
        assert_ne!(&out[8..], &data[..]);
        let n = deobfuscate(key, &mut out).unwrap();
        assert_eq!(&out[..n], &data[..]);
        assert!(deobfuscate(key, &mut [0u8; 8]).is_none());
    }
}
