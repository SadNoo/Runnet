//! TUN inbound: a userspace TCP/IP stack (ipstack) turns raw packets into
//! TCP streams and UDP flows, which are routed through the engine like any
//! other connection. DNS sent into the TUN is answered by our DNS module
//! (fake-ip when enabled); fake IPs are mapped back to domains so domain
//! rules keep working.

pub mod device;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use runnet_config::Tun;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::Address;
use crate::engine::Engine;
use crate::udp::{MAX_DATAGRAM, UDP_IDLE_TIMEOUT};

const TAG: &str = "tun";

pub async fn serve<D>(device: D, cfg: Tun, engine: Arc<Engine>) -> io::Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stack_cfg = IpStackConfig::default();
    stack_cfg.mtu(cfg.mtu).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    stack_cfg.udp_timeout(UDP_IDLE_TIMEOUT);
    let mut stack = IpStack::new(stack_cfg, device);
    tracing::info!(address = %cfg.address, dns = %cfg.dns, mtu = cfg.mtu, "tun inbound started");
    let cfg = Arc::new(cfg);

    loop {
        let stream = stack.accept().await.map_err(|e| io::Error::other(e.to_string()))?;
        let engine = engine.clone();
        let cfg = cfg.clone();
        match stream {
            IpStackStream::Tcp(tcp) => {
                tokio::spawn(async move {
                    let (src, dst) = (tcp.local_addr(), tcp.peer_addr());
                    if is_dns(&cfg, dst, false) {
                        dns_over_tcp(tcp, &engine).await;
                    } else {
                        handle_tcp(tcp, src, dst, &engine).await;
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                tokio::spawn(async move {
                    let (src, dst) = (udp.local_addr(), udp.peer_addr());
                    if is_dns(&cfg, dst, cfg.hijack_dns) {
                        dns_over_udp(udp, &engine).await;
                    } else {
                        handle_udp(udp, src, dst, &engine).await;
                    }
                });
            }
            // ICMP and friends: not relayed (yet).
            IpStackStream::UnknownTransport(_) | IpStackStream::UnknownNetwork(_) => {}
        }
    }
}

fn is_dns(cfg: &Tun, dst: SocketAddr, hijack_all: bool) -> bool {
    dst.port() == 53 && (hijack_all || dst.ip() == std::net::IpAddr::V4(cfg.dns))
}

/// Destination as the engine should see it: fake IPs become domains again.
/// `None` for a fake IP we no longer know (e.g. cached by an app across a
/// restart) — there is nothing sensible to connect to.
fn map_target(engine: &Engine, dst: SocketAddr) -> Option<Address> {
    let dns = engine.dns();
    if dns.is_fake_range(dst.ip()) {
        return dns.reverse_fake(dst.ip()).map(|host| Address::Domain(host, dst.port()));
    }
    Some(Address::Ip(dst))
}

async fn handle_tcp(mut tcp: IpStackTcpStream, src: SocketAddr, dst: SocketAddr, engine: &Engine) {
    let Some(target) = map_target(engine, dst) else {
        tracing::debug!(%src, %dst, "tcp to unknown fake ip dropped");
        close_tcp(&mut tcp).await;
        return;
    };

    // Connections straight to an IP: try to recover the domain from the first bytes.
    let sniff = engine.sniff_config();
    let (early, route, dial) = match &target {
        Address::Ip(ip) if sniff.enable && sniff.ports.contains(&ip.port()) => {
            let timeout = std::time::Duration::from_millis(sniff.timeout);
            let (early, host) = crate::sniff::sniff_stream(&mut tcp, timeout).await;
            match host {
                Some(h) => {
                    tracing::debug!(%src, %dst, host = %h, "sniffed");
                    let domain = Address::Domain(h, ip.port());
                    let dial = if sniff.override_destination { domain.clone() } else { target.clone() };
                    (early, domain, dial)
                }
                None => (early, target.clone(), target.clone()),
            }
        }
        _ => (Vec::new(), target.clone(), target.clone()),
    };

    match engine.connect_routed(src, TAG, &route, &dial).await {
        Ok(mut conn) => {
            // Bytes consumed while sniffing go out first.
            if !early.is_empty() && conn.stream.write_all(&early).await.is_err() {
                return;
            }
            conn.relay(&mut tcp).await
        }
        // Dropping the stream alone leaves the app waiting; close it.
        Err(_) => close_tcp(&mut tcp).await,
    }
}

/// Close a TUN TCP stream we will not serve. ipstack only sends FIN once the
/// handshake reached Established and does not wake a pending shutdown when
/// that happens, so retry in short rounds (bounded to ~2 s).
async fn close_tcp(tcp: &mut IpStackTcpStream) {
    for _ in 0..40 {
        if tokio::time::timeout(std::time::Duration::from_millis(50), tcp.shutdown()).await.is_ok() {
            return;
        }
    }
}

async fn handle_udp(udp: IpStackUdpStream, src: SocketAddr, dst: SocketAddr, engine: &Engine) {
    let Some(target) = map_target(engine, dst) else {
        tracing::debug!(%src, %dst, "udp to unknown fake ip dropped");
        return;
    };
    let Ok(flow) = engine.connect_udp(src, TAG, &target).await else { return };
    let session = flow.session;
    let (mut rx, mut tx) = tokio::io::split(udp);

    let up = async {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            // ipstack ends the read with TimedOut once the flow is idle.
            let n = match rx.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if let Err(e) = session.send_to(&buf[..n], &target).await {
                tracing::debug!(id = flow.id, "udp send: {e}");
            }
        }
    };
    let down = async {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            match tokio::time::timeout(UDP_IDLE_TIMEOUT, session.recv_from(&mut buf)).await {
                // Replies are written by the flow, i.e. from `dst` (the fake IP
                // when there is one), whatever address the remote really used.
                Ok(Ok((n, _))) => {
                    if tx.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
        _ = flow.info.closed() => {}
    }
    tracing::debug!(id = flow.id, "udp flow closed");
}

async fn dns_over_udp(mut udp: IpStackUdpStream, engine: &Engine) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let n = match udp.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if let Some(resp) = engine.dns().handle_query(&buf[..n]).await
            && udp.write_all(&resp).await.is_err()
        {
            return;
        }
    }
}

async fn dns_over_tcp(mut tcp: IpStackTcpStream, engine: &Engine) {
    loop {
        let Ok(len) = tcp.read_u16().await else { return };
        let mut q = vec![0u8; len as usize];
        if tcp.read_exact(&mut q).await.is_err() {
            return;
        }
        let Some(resp) = engine.dns().handle_query(&q).await else { return };
        let mut out = (resp.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&resp);
        if tcp.write_all(&out).await.is_err() {
            return;
        }
    }
}
