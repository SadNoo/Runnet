//! Shadowsocks outbound: AEAD (SIP004) and AEAD-2022 (SIP022), TCP and UDP.
//! Own implementation; see `tcp.rs` for why the shadowsocks crate's stream
//! was replaced.

pub mod addr;
pub mod crypto;
pub mod tcp;
pub mod udp;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use runnet_config::SsNode;
use runnet_core::{Address, BoxStream, BoxUdp, Dns, Outbound, UdpSession};
use tokio::net::UdpSocket;

use crate::crypto::{Keys, Method};

pub struct SsOutbound {
    name: String,
    keys: Arc<Keys>,
    /// The server endpoint, dialed through our DNS + bound sockets.
    server_addr: Address,
    dns: Arc<Dns>,
    udp: bool,
}

impl SsOutbound {
    pub fn new(node: &SsNode, dns: Arc<Dns>) -> io::Result<Self> {
        let method = Method::parse(&node.method).ok_or_else(|| {
            invalid(format!(
                "node `{}`: unsupported method `{}` (AEAD: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305; \
                 2022: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305)",
                node.name, node.method
            ))
        })?;
        let keys = Keys::new(method, &node.password).map_err(|e| invalid(format!("node `{}`: {e}", node.name)))?;
        Ok(Self {
            name: node.name.clone(),
            keys: Arc::new(keys),
            server_addr: Address::domain(&node.server, node.port),
            dns,
            udp: node.udp,
        })
    }

    async fn server_socket_addr(&self) -> io::Result<SocketAddr> {
        match &self.server_addr {
            Address::Ip(a) => Ok(*a),
            Address::Domain(h, p) => {
                let ip = *self.dns.lookup(h).await?.first().ok_or_else(|| io::Error::other("no address"))?;
                Ok(SocketAddr::new(ip, *p))
            }
        }
    }
}

#[async_trait]
impl Outbound for SsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Shadowsocks"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let tcp = runnet_core::outbound::dial(&self.dns, &self.server_addr).await?;
        Ok(Box::new(tcp::SsStream::client(tcp, self.keys.clone(), target.clone())))
    }

    async fn connect_udp(&self, _target: &Address) -> io::Result<BoxUdp> {
        if !self.udp {
            return Err(runnet_core::udp::unsupported(&self.name));
        }
        let server = self.server_socket_addr().await?;
        let sock = runnet_core::net::udp_socket(server.is_ipv6())?;
        sock.connect(server).await?;
        Ok(Arc::new(SsUdp { sock, codec: udp::ClientCodec::new(self.keys.clone()) }))
    }
}

/// One UDP session: one socket, one SS-2022 session id.
struct SsUdp {
    sock: UdpSocket,
    codec: udp::ClientCodec,
}

#[async_trait]
impl UdpSession for SsUdp {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()> {
        self.sock.send(&self.codec.encode(target, data)).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut pkt = vec![0u8; 65_535];
        loop {
            let n = self.sock.recv(&mut pkt).await?;
            match self.codec.decode(&mut pkt[..n]) {
                Ok((from, data)) => {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    return Ok((len, from));
                }
                // Garbage / foreign packets are dropped, not fatal.
                Err(e) => tracing::debug!("ss udp: dropped packet: {e}"),
            }
        }
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
