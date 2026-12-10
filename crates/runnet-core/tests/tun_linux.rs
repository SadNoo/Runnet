//! Real TUN device on Linux. Needs root (CAP_NET_ADMIN) and `ip`:
//!
//!     cargo test -p runnet-core --test tun_linux -- --ignored
//!
//! Path under test: app DNS query -> TUN -> hijack -> fake IP; app TCP/UDP to
//! the fake IP -> TUN -> userspace stack -> fake IP mapped back to the domain
//! -> rules -> DIRECT (resolved through the configured upstream) -> echo.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use runnet_config::Config;
use runnet_core::{Dns, Engine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const IFACE: &str = "tvtest0";

fn ip(args: &str) {
    let ok = Command::new("ip").args(args.split(' ')).status().expect("run ip").success();
    assert!(ok, "ip {args} failed");
}

/// Upstream DNS: every A query is 127.0.0.1, everything else empty.
async fn upstream_dns() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.queries = req.queries.clone();
            if req.queries[0].query_type == RecordType::A {
                resp.add_answer(Record::from_rdata(req.queries[0].name.clone(), 60, RData::A(A(Ipv4Addr::LOCALHOST))));
            }
            s.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

async fn tcp_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

async fn udp_echo() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = s.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            s.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    port
}

async fn resolve_via_tun(name: &str) -> Ipv4Addr {
    let mut q = Message::query();
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A));
    let s = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    s.send_to(&q.to_vec().unwrap(), "172.29.0.2:53").await.unwrap();
    let mut buf = [0u8; 1500];
    let n = timeout(Duration::from_secs(3), s.recv(&mut buf)).await.expect("dns reply through tun").unwrap();
    let resp = Message::from_vec(&buf[..n]).unwrap();
    match resp.answers[0].data {
        RData::A(a) => a.0,
        ref other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and /dev/net/tun"]
async fn tun_end_to_end() {
    let dns_addr = upstream_dns().await;
    let tcp_port = tcp_echo().await;
    let udp_port = udp_echo().await;

    let yaml = format!(
        r#"
version: 1
dns:
  servers: [{{ name: up, address: "udp://{dns_addr}" }}]
  fake-ip: {{ range: 198.18.0.0/16 }}
tun:
  address: 172.29.0.1/30
  dns: 172.29.0.2
sniff:
  ports: [{tcp_port}]
rules:
  - "DOMAIN,sniffed.test,DIRECT"
  - "IP-CIDR,10.98.0.0/24,REJECT,no-resolve"
  - "IP-CIDR,10.99.0.0/24,REJECT,no-resolve"
  - "DOMAIN-SUFFIX,blocked.test,REJECT"
  - "FINAL,DIRECT"
"#
    );
    let cfg = Config::from_yaml(&yaml).unwrap();
    let dns = Dns::new(&cfg).unwrap();
    let engine = Arc::new(Engine::build(&cfg, dns, HashMap::new()).unwrap());
    let tun_cfg = cfg.config.tun.clone().unwrap();

    let device = runnet_core::tun::device::create_linux(IFACE, tun_cfg.mtu).unwrap();
    ip(&format!("addr add 172.29.0.1/30 dev {IFACE}"));
    ip(&format!("link set {IFACE} up"));
    ip(&format!("route add 198.18.0.0/16 dev {IFACE}"));
    ip(&format!("route add 10.99.0.0/24 dev {IFACE}"));
    ip(&format!("route add 10.98.0.0/24 dev {IFACE}"));
    tokio::spawn(runnet_core::tun::serve(device, tun_cfg, engine));

    // DNS through the TUN returns a fake IP.
    let fake = resolve_via_tun("echo.test").await;
    assert!(fake.octets()[0] == 198 && fake.octets()[1] == 18, "fake ip, got {fake}");
    assert_eq!(resolve_via_tun("echo.test").await, fake, "stable mapping");

    // TCP to the fake IP reaches the echo server on 127.0.0.1 (via DIRECT).
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect((fake, tcp_port))).await.unwrap().unwrap();
    let payload: Vec<u8> = (0..2_000_000u32).map(|i| (i * 7 % 253) as u8).collect();
    let (mut r, mut w) = s.split();
    let send = async {
        w.write_all(&payload).await.unwrap();
    };
    let mut got = vec![0u8; payload.len()];
    let (_, res) = tokio::join!(send, timeout(Duration::from_secs(20), r.read_exact(&mut got)));
    res.expect("tcp echo through tun timed out").unwrap();
    assert!(got == payload, "tcp payload mismatch");

    // UDP to the fake IP, replies come back from the fake IP.
    let u = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    for size in [1usize, 600, 1400] {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        u.send_to(&data, (fake, udp_port)).await.unwrap();
        let mut buf = [0u8; 2000];
        let (n, from) = timeout(Duration::from_secs(3), u.recv_from(&mut buf)).await.expect("udp echo").unwrap();
        assert_eq!(&buf[..n], &data[..]);
        assert_eq!(from, SocketAddr::new(IpAddr::V4(fake), udp_port));
    }

    // Domain rule on a fake IP: REJECT closes the connection.
    let blocked = resolve_via_tun("ads.blocked.test").await;
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect((blocked, 80))).await.unwrap().unwrap();
    let mut b = [0u8; 1];
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await.expect("rejected connection should close");
    assert!(matches!(r, Ok(0) | Err(_)), "REJECT must not deliver data");

    // Sniffing: a plain IP that the IP rule would REJECT, but the HTTP Host
    // header names a domain with a DIRECT rule (resolved to the echo server).
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect(("10.98.0.9", tcp_port))).await.unwrap().unwrap();
    let req = b"GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n";
    s.write_all(req).await.unwrap();
    let mut back = vec![0u8; req.len()];
    timeout(Duration::from_secs(5), s.read_exact(&mut back)).await.expect("sniffed connection served").unwrap();
    assert_eq!(&back, req, "bytes read while sniffing are forwarded");
    // Same IP without a recognizable protocol: the IP rule applies (REJECT).
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect(("10.98.0.9", tcp_port))).await.unwrap().unwrap();
    s.write_all(b"\x00\x01binary").await.unwrap();
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await.expect("unsniffable connection closed");
    assert!(matches!(r, Ok(0) | Err(_)));

    // IP rule on a real IP.
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect(("10.99.0.7", 80))).await.unwrap().unwrap();
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await.expect("rejected connection should close");
    assert!(matches!(r, Ok(0) | Err(_)));
}
