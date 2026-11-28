//! Every socket the core opens to the outside world is created here, so that
//! it can be bound to the physical interface. Without that, in TUN mode the
//! core's own connections (to proxy servers, to DNS upstreams) would be routed
//! back into the TUN and loop forever.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Delay before racing the next address (RFC 8305 recommends 250 ms).
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

static INTERFACE: RwLock<Option<String>> = RwLock::new(None);

/// Bind all new outgoing sockets to `name` (e.g. `en0`); `None` disables binding.
/// The macOS shell calls this whenever the default route changes.
pub fn set_interface(name: Option<String>) {
    tracing::info!("outbound interface: {}", name.as_deref().unwrap_or("(default route)"));
    *INTERFACE.write().unwrap() = name;
}

pub fn interface() -> Option<String> {
    INTERFACE.read().unwrap().clone()
}

fn bind_to_interface(sock: &Socket, v6: bool) -> io::Result<()> {
    let Some(name) = interface() else { return Ok(()) };
    #[cfg(target_vendor = "apple")]
    {
        let cname = std::ffi::CString::new(name.clone()).map_err(|_| io::Error::other("bad interface name"))?;
        // SAFETY: valid NUL-terminated string.
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        let idx = std::num::NonZeroU32::new(idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("interface `{name}` not found")))?;
        if v6 { sock.bind_device_by_index_v6(Some(idx)) } else { sock.bind_device_by_index_v4(Some(idx)) }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = v6;
        sock.bind_device(Some(name.as_bytes()))
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = (sock, v6);
        tracing::warn!("binding to interface `{name}` is not supported on this platform");
        Ok(())
    }
}

/// Connect to one address (bound to the outbound interface).
pub async fn tcp_connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    bind_to_interface(&sock, addr.is_ipv6())?;
    sock.set_nonblocking(true)?;
    sock.set_tcp_nodelay(true)?;
    let sock = TcpSocket::from_std_stream(sock.into());
    match tokio::time::timeout(CONNECT_TIMEOUT, sock.connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out"))),
    }
}

/// Race connections to `ips` (in the given preference order), starting a new
/// attempt every 250 ms until one succeeds. Returns the first success.
pub async fn tcp_connect_any(ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    if ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address to connect to"));
    }
    if ips.len() == 1 {
        return tcp_connect(SocketAddr::new(ips[0], port)).await;
    }
    let mut set = JoinSet::new();
    let mut pending = ips.iter().copied();
    let mut last_err = None;
    if let Some(ip) = pending.next() {
        set.spawn(tcp_connect(SocketAddr::new(ip, port)));
    }
    loop {
        tokio::select! {
            res = set.join_next(), if !set.is_empty() => match res {
                Some(Ok(Ok(stream))) => return Ok(stream),
                Some(Ok(Err(e))) => {
                    last_err = Some(e);
                    // Failure: start the next attempt right away.
                    if let Some(ip) = pending.next() {
                        set.spawn(tcp_connect(SocketAddr::new(ip, port)));
                    } else if set.is_empty() {
                        break;
                    }
                }
                Some(Err(e)) => last_err = Some(io::Error::other(e)),
                None => break,
            },
            _ = tokio::time::sleep(HAPPY_EYEBALLS_DELAY), if pending.len() > 0 => {
                if let Some(ip) = pending.next() {
                    set.spawn(tcp_connect(SocketAddr::new(ip, port)));
                }
            }
        }
        if set.is_empty() && pending.len() == 0 {
            break;
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("all connection attempts failed")))
}

/// Unconnected UDP socket for one address family (bound to the outbound interface).
pub fn udp_socket(v6: bool) -> io::Result<UdpSocket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if v6 {
        sock.set_only_v6(true)?;
    }
    bind_to_interface(&sock, v6)?;
    sock.set_nonblocking(true)?;
    let any: SocketAddr = if v6 { (Ipv6Addr::UNSPECIFIED, 0).into() } else { (Ipv4Addr::UNSPECIFIED, 0).into() };
    sock.bind(&any.into())?;
    UdpSocket::from_std(sock.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn happy_eyeballs_skips_dead_address() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        // 127.0.0.2 on the same port refuses (nothing listens there on Linux),
        // the second address works.
        let ips: Vec<IpAddr> = vec!["127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let s = tcp_connect_any(&ips, port).await.unwrap();
        assert_eq!(s.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert!(tcp_connect_any(&[], port).await.is_err());
    }
}
