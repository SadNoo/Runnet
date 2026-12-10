//! VLESS outbound (TCP and UDP), over TLS or plain TCP.
//!
//! Request:  version(0) | uuid(16) | addons len(1) | addons | cmd(1) | port(2) | atyp(1) | addr
//! Response: version(0) | addons len(1) | addons, then data.
//! Address types: 1 IPv4, 2 domain, 3 IPv6. UDP (cmd 2): each packet is
//! prefixed with a 2-byte big-endian length, both directions.

pub mod reality;
pub mod vision;
mod vision_tls;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use runnet_config::VlessNode;
use runnet_core::tls::TlsClient;
use runnet_core::{Address, BoxStream, BoxUdp, Dns, Outbound, ProxyStream, UdpSession};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

/// Parses a UUID; other strings map to UUIDv5(nil namespace, string) as in Xray.
pub fn parse_uuid(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 && s.len() == 36 {
        let mut out = [0u8; 16];
        if (0..16).all(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map(|b| out[i] = b).is_ok()) {
            return out;
        }
    }
    let mut h = Sha1::new();
    h.update([0u8; 16]);
    h.update(s.as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

pub fn encode_request(uuid: &[u8; 16], cmd: u8, target: &Address) -> Vec<u8> {
    encode_request_with(uuid, &[], cmd, Some(target))
}

/// Request header with protobuf `addons` (may be empty); `target` is None
/// for the Mux command.
pub fn encode_request_with(uuid: &[u8; 16], addons: &[u8], cmd: u8, target: Option<&Address>) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + 4 + addons.len() + 260);
    b.push(0);
    b.extend_from_slice(uuid);
    b.push(addons.len() as u8);
    b.extend_from_slice(addons);
    b.push(cmd);
    if let Some(t) = target {
        put_addr_port(t, &mut b);
    }
    b
}

/// VLESS / Mux address: port, then type (1 IPv4, 2 domain, 3 IPv6) and address.
pub fn put_addr_port(target: &Address, b: &mut Vec<u8>) {
    b.extend_from_slice(&target.port().to_be_bytes());
    match target {
        Address::Ip(SocketAddr::V4(a)) => {
            b.push(1);
            b.extend_from_slice(&a.ip().octets());
        }
        Address::Domain(h, _) => {
            let h = &h.as_bytes()[..h.len().min(255)];
            b.push(2);
            b.push(h.len() as u8);
            b.extend_from_slice(h);
        }
        Address::Ip(SocketAddr::V6(a)) => {
            b.push(3);
            b.extend_from_slice(&a.ip().octets());
        }
    }
}

/// Parses a VLESS / Mux address (port first); returns it and the bytes used.
pub fn parse_addr_port(b: &[u8]) -> Option<(Address, usize)> {
    let port = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
    match *b.get(2)? {
        1 => {
            let ip: [u8; 4] = b.get(3..7)?.try_into().ok()?;
            Some((Address::Ip(SocketAddr::new(ip.into(), port)), 7))
        }
        2 => {
            let l = *b.get(3)? as usize;
            let h = std::str::from_utf8(b.get(4..4 + l)?).ok()?;
            Some((Address::domain(h, port), 4 + l))
        }
        3 => {
            let ip: [u8; 16] = b.get(3..19)?.try_into().ok()?;
            Some((Address::Ip(SocketAddr::new(ip.into(), port)), 19))
        }
        _ => None,
    }
}

/// Strips the response header (version, addons) before handing out data.
pub struct VlessStream<S> {
    inner: S,
    /// Bytes of the header still to skip; `None` until the length is known.
    header: Header,
}

enum Header {
    Version,
    AddonsLen,
    Skip(usize),
    Done,
}

impl<S> VlessStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, header: Header::Version }
    }
}

impl<S: AsyncRead + Unpin> VlessStream<S> {
    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut byte = [0u8; 1];
        loop {
            match self.header {
                Header::Done => return Poll::Ready(Ok(())),
                Header::Skip(0) => self.header = Header::Done,
                Header::Version | Header::AddonsLen | Header::Skip(_) => {
                    let mut rb = ReadBuf::new(&mut byte);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vless: connection closed before the response (wrong uuid?)",
                        )));
                    }
                    self.header = match self.header {
                        Header::Version if byte[0] != 0 => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vless: bad response version",
                            )));
                        }
                        Header::Version => Header::AddonsLen,
                        Header::AddonsLen => Header::Skip(byte[0] as usize),
                        Header::Skip(n) => Header::Skip(n - 1),
                        Header::Done => unreachable!(),
                    };
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_header(cx))?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

enum Security {
    None,
    Tls(TlsClient),
    Reality(reality::RealityClient),
    /// TLS for Vision: rustls handshake, own record layer.
    VisionTls(vision_tls::VisionTlsClient),
}

pub struct VlessOutbound {
    name: String,
    server: Address,
    uuid: [u8; 16],
    tls: Security,
    /// xtls-rprx-vision (TLS or REALITY); `udp443` allows UDP to port 443.
    vision: Option<VisionFlow>,
    udp: bool,
    dns: Arc<Dns>,
}

#[derive(Clone, Copy)]
struct VisionFlow {
    udp443: bool,
}

impl VlessOutbound {
    pub fn new(node: &VlessNode, dns: Arc<Dns>) -> io::Result<Self> {
        let vision_flow = matches!(node.flow.as_deref(), Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443"));
        let tls = match (&node.reality, &node.tls) {
            (Some(r), t) => {
                let sni = t.as_ref().and_then(|t| t.sni.clone()).unwrap_or_else(|| node.server.clone());
                Security::Reality(reality::RealityClient::new(r, &sni)?)
            }
            (None, Some(t)) if vision_flow => Security::VisionTls(vision_tls::VisionTlsClient::new(t, &node.server)?),
            (None, Some(t)) => Security::Tls(TlsClient::new(t, &node.server, &[])?),
            (None, None) => Security::None,
        };
        let vision = match node.flow.as_deref().unwrap_or_default() {
            "" => None,
            f @ ("xtls-rprx-vision" | "xtls-rprx-vision-udp443") => {
                if matches!(tls, Security::None) {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "vless: vision needs tls or reality"));
                }
                Some(VisionFlow { udp443: f.ends_with("udp443") })
            }
            f => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("vless: unknown flow `{f}`"))),
        };
        Ok(Self {
            name: node.name.clone(),
            server: Address::domain(&node.server, node.port),
            uuid: parse_uuid(&node.uuid),
            tls,
            vision,
            udp: node.udp,
            dns,
        })
    }

    /// Connects, sends the request header, returns the stream.
    async fn open(&self, cmd: u8, target: &Address) -> io::Result<VlessStream<BoxStream>> {
        let tcp = runnet_core::outbound::dial(&self.dns, &self.server).await?;
        let mut stream: BoxStream = match &self.tls {
            Security::Tls(t) => Box::new(t.connect(tcp).await?),
            Security::Reality(r) => Box::new(r.connect(tcp).await?),
            Security::VisionTls(t) => Box::new(t.connect(tcp).await?),
            Security::None => Box::new(tcp),
        };
        stream.write_all(&encode_request(&self.uuid, cmd, target)).await?;
        stream.flush().await?;
        Ok(VlessStream::new(stream))
    }

    /// Vision: TLS / REALITY connection whose request goes out padded.
    async fn open_vision(&self, cmd: u8, target: Option<&Address>) -> io::Result<vision::VisionStream> {
        let tcp = runnet_core::outbound::dial(&self.dns, &self.server).await?;
        let tls = match &self.tls {
            Security::Reality(r) => r.connect(tcp).await?,
            Security::VisionTls(t) => t.connect(tcp).await?,
            _ => unreachable!("checked in new"),
        };
        let header = encode_request_with(&self.uuid, &vision::addons(), cmd, target);
        Ok(vision::VisionStream::new(tls, self.uuid, header))
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Vless"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        if self.vision.is_some() {
            return Ok(Box::new(self.open_vision(CMD_TCP, Some(target)).await?));
        }
        Ok(Box::new(self.open(CMD_TCP, target).await?))
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(runnet_core::udp::unsupported(&self.name));
        }
        if let Some(v) = self.vision {
            if target.port() == 443 && !v.udp443 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "vless vision: UDP/443 is blocked (use flow xtls-rprx-vision-udp443)",
                ));
            }
            let s = self.open_vision(CMD_MUX, None).await?;
            return Ok(Arc::new(vision::XudpSession::new(s, target)));
        }
        let s = self.open(CMD_UDP, target).await?;
        let (r, w) = tokio::io::split(s);
        Ok(Arc::new(VlessUdp { target: target.clone(), reader: Mutex::new(r), writer: Mutex::new(w) }))
    }
}

/// One VLESS UDP stream carries packets to a single target.
struct VlessUdp {
    target: Address,
    reader: Mutex<ReadHalf<VlessStream<BoxStream>>>,
    writer: Mutex<WriteHalf<VlessStream<BoxStream>>>,
}

#[async_trait]
impl UdpSession for VlessUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        if target != &self.target {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "vless udp: one target per session"));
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

// Keep the trait object usable as a ProxyStream.
const _: fn() = || {
    fn assert<T: ProxyStream>() {}
    assert::<VlessStream<BoxStream>>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid() {
        assert_eq!(
            parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811"),
            [0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11]
        );
        let v5 = parse_uuid("my password");
        assert_eq!(v5[6] >> 4, 5, "version 5");
        assert_eq!(v5[8] >> 6, 2, "RFC 4122 variant");
    }

    #[test]
    fn request_layout() {
        let r = encode_request(&[7; 16], CMD_TCP, &Address::Domain("a.com".into(), 443));
        assert_eq!(r[0], 0);
        assert_eq!(&r[1..17], &[7; 16]);
        assert_eq!(&r[17..], &[0, 1, 0x01, 0xbb, 2, 5, b'a', b'.', b'c', b'o', b'm']);
        let r = encode_request(&[0; 16], CMD_UDP, &Address::Ip("[::1]:53".parse().unwrap()));
        assert_eq!(&r[17..22], &[0, 2, 0, 53, 3]);
    }
}
