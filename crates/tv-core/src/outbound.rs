use std::io;
use std::sync::Arc;

use crate::address::Address;
use crate::dns::Dns;
use crate::net;
use crate::udp::{self, BoxUdp, DirectUdp};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

/// Any bidirectional byte stream an outbound can hand back.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

pub type BoxStream = Box<dyn ProxyStream>;

/// Something that can open a TCP connection to `target`.
///
/// Every protocol, every policy group and the builtin DIRECT / REJECT
/// implement this; the engine does not care which one it talks to.
#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream>;

    /// Open a UDP session whose first packet goes to `target`.
    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        let _ = target;
        Err(udp::unsupported(self.name()))
    }

    /// Type name shown by the control API (Clash naming: Direct, Reject,
    /// Selector, Shadowsocks...).
    fn kind(&self) -> &'static str {
        "Unknown"
    }

    /// For groups: the currently used member.
    fn group_now(&self) -> Option<String> {
        None
    }

    /// For groups: member names in order.
    fn group_members(&self) -> Option<Vec<String>> {
        None
    }

    /// For groups: the leaf outbound that would currently be used. Used for logging.
    fn resolve_chain(&self) -> Vec<String> {
        vec![self.name().to_string()]
    }
}

pub struct Direct {
    dns: Arc<Dns>,
}

impl Direct {
    pub fn new(dns: Arc<Dns>) -> Self {
        Self { dns }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn name(&self) -> &str {
        "DIRECT"
    }

    fn kind(&self) -> &'static str {
        "Direct"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(dial(&self.dns, target).await?))
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        Ok(Arc::new(DirectUdp::new(self.dns.clone(), target).await?))
    }
}

/// Resolve (through our DNS) and connect directly, bound to the outbound interface.
pub async fn dial(dns: &Dns, target: &Address) -> io::Result<tokio::net::TcpStream> {
    match target {
        Address::Ip(a) => net::tcp_connect(*a).await,
        Address::Domain(h, p) => {
            let ips = dns.lookup(h).await?;
            net::tcp_connect_any(&ips, *p).await
        }
    }
}

pub struct Reject;

#[async_trait]
impl Outbound for Reject {
    fn name(&self) -> &str {
        "REJECT"
    }

    fn kind(&self) -> &'static str {
        "Reject"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{target} rejected by rule")))
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{target} rejected by rule")))
    }
}
