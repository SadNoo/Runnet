use std::io;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::address::Address;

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

    /// For groups: the leaf outbound that would currently be used. Used for logging.
    fn resolve_chain(&self) -> Vec<String> {
        vec![self.name().to_string()]
    }
}

pub struct Direct;

#[async_trait]
impl Outbound for Direct {
    fn name(&self) -> &str {
        "DIRECT"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let stream = match target {
            Address::Ip(a) => TcpStream::connect(a).await?,
            Address::Domain(h, p) => TcpStream::connect((h.as_str(), *p)).await?,
        };
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}

pub struct Reject;

#[async_trait]
impl Outbound for Reject {
    fn name(&self) -> &str {
        "REJECT"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{target} rejected by rule")))
    }
}
