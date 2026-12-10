//! mieru outbound (TCP or UDP underlay; TCP and UDP relay).
//!
//! Implemented from the public protocol description in enfein/mieru
//! (docs/protocol.md) plus black-box observation of the official client and
//! server; the GPL-licensed implementation's source was not read or used.

pub mod proto;
pub mod stream;
pub mod udp;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use runnet_config::MieruNode;
use runnet_core::address::socks;
use runnet_core::{Address, BoxStream, BoxUdp, Dns, Outbound, UdpSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub struct MieruOutbound {
    name: String,
    server: Address,
    username: String,
    password: String,
    udp: bool,
    /// UDP underlay instead of TCP.
    udp_transport: bool,
    dns: Arc<Dns>,
}

impl MieruOutbound {
    pub fn new(node: &MieruNode, dns: Arc<Dns>) -> Self {
        Self {
            name: node.name.clone(),
            server: Address::domain(&node.server, node.port),
            username: node.username.clone(),
            password: node.password.clone(),
            udp: node.udp,
            udp_transport: node.transport.eq_ignore_ascii_case("udp"),
            dns,
        }
    }

    async fn open(&self, socks_request: &[u8]) -> io::Result<BoxStream> {
        if self.udp_transport {
            let addr = match &self.server {
                Address::Ip(a) => *a,
                Address::Domain(h, p) => {
                    let ip =
                        *self.dns.lookup(h).await?.first().ok_or_else(|| io::Error::other("server has no address"))?;
                    std::net::SocketAddr::new(ip, *p)
                }
            };
            let sock = runnet_core::net::udp_socket(addr.is_ipv6())?;
            sock.connect(addr).await?;
            return Ok(Box::new(udp::open(sock, &self.username, &self.password, socks_request)));
        }
        let tcp = runnet_core::outbound::dial(&self.dns, &self.server).await?;
        Ok(Box::new(stream::MieruStream::client(tcp, &self.username, &self.password, socks_request).connect().await?))
    }
}

#[async_trait]
impl Outbound for MieruOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Mieru"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let mut req = vec![5, 1, 0];
        socks::encode(target, &mut req);
        self.open(&req).await
    }

    async fn connect_udp(&self, _target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(runnet_core::udp::unsupported(&self.name));
        }
        // SOCKS5 UDP ASSOCIATE inside the session; datagrams are framed as
        // 0x00 | len(2) | SOCKS5 UDP packet | 0xff in the data stream.
        let s = self.open(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let (r, w) = tokio::io::split(s);
        Ok(Arc::new(MieruUdp { reader: Mutex::new(r), writer: Mutex::new(w) }))
    }
}

struct MieruUdp {
    reader: Mutex<ReadHalf<BoxStream>>,
    writer: Mutex<WriteHalf<BoxStream>>,
}

#[async_trait]
impl UdpSession for MieruUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        let mut pkt = vec![0, 0, 0];
        socks::encode(target, &mut pkt);
        pkt.extend_from_slice(data);
        let len =
            u16::try_from(pkt.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let mut frame = Vec::with_capacity(pkt.len() + 4);
        frame.push(0x00);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&pkt);
        frame.push(0xff);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.reader.lock().await;
        let mut head = [0u8; 3];
        r.read_exact(&mut head).await?;
        if head[0] != 0x00 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mieru udp: bad frame marker"));
        }
        let len = u16::from_be_bytes([head[1], head[2]]) as usize;
        let mut pkt = vec![0u8; len + 1];
        r.read_exact(&mut pkt).await?;
        if pkt[len] != 0xff || len < 3 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mieru udp: bad frame"));
        }
        let (from, used) = socks::decode(&pkt[3..len])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mieru udp: bad address"))?;
        let data = &pkt[3 + used..len];
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }
}
