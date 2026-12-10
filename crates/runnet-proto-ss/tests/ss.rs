//! End-to-end: runnet SS outbound <-> shadowsocks-rust server <-> local targets.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use runnet_config::{Config, SsNode};
use runnet_core::{Address, Dns, Engine, Outbound};
use runnet_proto_ss::SsOutbound;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const CASES: &[(&str, &str)] = &[
    ("2022-blake3-aes-128-gcm", "KXjU/wu5xCpZ+AHKBRGerw=="),
    ("2022-blake3-aes-256-gcm", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
    ("2022-blake3-chacha20-poly1305", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
    ("aes-128-gcm", "legacy-password"),
    ("chacha20-ietf-poly1305", "legacy-password"),
];

async fn ss_server(method: &str, password: &str) -> SocketAddr {
    let kind: CipherKind = method.parse().unwrap();
    let cfg = ServerConfig::new("127.0.0.1:0".parse::<SocketAddr>().unwrap(), password, kind).unwrap();
    let listener = ProxyListener::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let target = stream.handshake().await.unwrap();
                let mut upstream = TcpStream::connect(target.to_string()).await.unwrap();
                let _ = copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    addr
}

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Sends a banner before reading anything, like SSH / SMTP.
async fn banner_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                s.write_all(b"SSH-2.0-banner\r\n").await.unwrap();
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    addr
}

fn dns() -> Arc<Dns> {
    Dns::new(&Config::from_yaml("version: 1").unwrap()).unwrap()
}

fn node(method: &str, password: &str, server: SocketAddr) -> SsNode {
    SsNode {
        name: "ss".into(),
        server: server.ip().to_string(),
        port: server.port(),
        method: method.into(),
        password: password.into(),
        udp: true,
    }
}

/// Our SS server stream (same crate), for load tests.
async fn own_server(method: &str, password: &str) -> SocketAddr {
    use runnet_proto_ss::crypto::{Keys, Method};
    use runnet_proto_ss::tcp::SsStream;
    let keys = Arc::new(Keys::new(Method::parse(method).unwrap(), password).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let keys = keys.clone();
            tokio::spawn(async move {
                let mut ss = SsStream::server(s, keys);
                let target = ss.handshake().await.unwrap();
                let mut up = TcpStream::connect(target.to_string()).await.unwrap();
                let _ = copy_bidirectional(&mut ss, &mut up).await;
            });
        }
    });
    addr
}

/// 1 MB both ways at once against our own server stream.
#[tokio::test]
async fn echo_all_methods() {
    for (method, password) in CASES {
        echo_through(own_server(method, password).await, method, password, 1_000_000).await;
    }
}

/// Against shadowsocks-rust's server, below the socket buffer size: its
/// server stream itself stalls under bidirectional backpressure (seen with
/// its own client too, see stall_hunt.rs), which is not what we test here.
#[tokio::test]
async fn echo_all_methods_shadowsocks_rust() {
    for (method, password) in CASES {
        echo_through(ss_server(method, password).await, method, password, 64 * 1024).await;
    }
}

async fn echo_through(server: SocketAddr, method: &str, password: &str, size: u32) {
    let echo = echo_server().await;
    {
        let ob = SsOutbound::new(&node(method, password, server), dns()).unwrap();
        let mut s = ob.connect_tcp(&Address::Ip(echo)).await.unwrap();

        let payload: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let (mut r, mut w) = tokio::io::split(&mut s);
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let send = async {
            // Same as write_all(&payload) (one big buffer per call), but counted.
            let mut off = 0;
            while off < payload.len() {
                let k = w.write(&payload[off..]).await.unwrap();
                assert!(k > 0);
                off += k;
                sent.store(off, std::sync::atomic::Ordering::Relaxed);
            }
            w.flush().await.unwrap();
        };
        let mut got = vec![0u8; payload.len()];
        let mut n = 0;
        let recv = async {
            while n < got.len() {
                let k = r.read(&mut got[n..]).await.unwrap();
                assert!(k > 0, "{method}: eof after {n} bytes");
                n += k;
            }
        };
        let r = timeout(Duration::from_secs(20), async { tokio::join!(send, recv) }).await;
        assert!(
            r.is_ok(),
            "{method}: stalled, sent {} received {n} of {}",
            sent.load(std::sync::atomic::Ordering::Relaxed),
            payload.len()
        );
        assert!(got == payload, "{method}: payload mismatch");
    }
}

#[tokio::test]
async fn server_speaks_first() {
    let banner = banner_server().await;
    let (method, password) = CASES[0];
    let server = ss_server(method, password).await;
    let ob = SsOutbound::new(&node(method, password, server), dns()).unwrap();
    let mut s = ob.connect_tcp(&Address::Ip(banner)).await.unwrap();
    let mut buf = [0u8; 16];
    timeout(Duration::from_secs(3), s.read_exact(&mut buf)).await.expect("banner never arrived").unwrap();
    assert_eq!(&buf, b"SSH-2.0-banner\r\n");
}

#[tokio::test]
async fn wrong_key_fails() {
    let echo = echo_server().await;
    let server = ss_server(CASES[0].0, CASES[0].1).await;
    let ob = SsOutbound::new(&node(CASES[0].0, "AAAAAAAAAAAAAAAAAAAAAA==", server), dns()).unwrap();
    let mut s = ob.connect_tcp(&Address::Ip(echo)).await.unwrap();
    s.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    let r = timeout(Duration::from_secs(3), s.read_exact(&mut buf)).await;
    assert!(!matches!(r, Ok(Ok(_))), "data must not pass with a wrong key");
}

/// Full path: SOCKS5 and HTTP CONNECT -> mixed inbound -> rules -> select group -> SS.
#[tokio::test]
async fn mixed_inbound_through_engine() {
    let echo = echo_server().await;
    let (method, password) = CASES[0];
    let server = ss_server(method, password).await;
    let yaml = format!(
        r#"
version: 1
nodes:
  - {{ name: n1, type: ss, server: "{}", port: {}, method: {method}, password: "{password}" }}
groups:
  - {{ name: Proxy, type: select, use: [n1, DIRECT] }}
rules:
  - "DOMAIN,blocked.test,REJECT"
  - "FINAL,Proxy"
"#,
        server.ip(),
        server.port()
    );
    let cfg = Config::from_yaml(&yaml).unwrap();
    let dns = Dns::new(&cfg).unwrap();
    let ss = cfg.config.nodes.iter().map(|n| match n {
        runnet_config::Node::Ss(n) => {
            (n.name.clone(), Arc::new(SsOutbound::new(n, dns.clone()).unwrap()) as Arc<dyn Outbound>)
        }
        _ => unreachable!("only ss nodes in this config"),
    });
    let engine = Arc::new(Engine::build(&cfg, dns.clone(), ss.collect::<HashMap<_, _>>()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inbound = listener.local_addr().unwrap();
    tokio::spawn(runnet_core::inbound::mixed::serve(listener, engine.clone()));

    // SOCKS5 CONNECT to the echo server.
    let mut s = TcpStream::connect(inbound).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b2 = [0u8; 2];
    s.read_exact(&mut b2).await.unwrap();
    assert_eq!(b2, [5, 0]);
    let SocketAddr::V4(e4) = echo else { panic!() };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&e4.ip().octets());
    req.extend_from_slice(&e4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "socks5 reply");
    s.write_all(b"via-socks").await.unwrap();
    let mut got = [0u8; 9];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"via-socks");

    // HTTP CONNECT.
    let mut h = TcpStream::connect(inbound).await.unwrap();
    h.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\nearly").as_bytes()).await.unwrap();
    let mut head = [0u8; 39];
    h.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let mut got = [0u8; 5];
    h.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"early", "bytes sent right after the CONNECT head must be forwarded");

    // REJECT rule via SOCKS5 domain address.
    let mut s = TcpStream::connect(inbound).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    s.read_exact(&mut b2).await.unwrap();
    let host = b"blocked.test";
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.unwrap();
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 5, "REJECT maps to 'connection refused'");

    // Switching the group to DIRECT keeps working.
    assert!(engine.selector("Proxy").unwrap().select("DIRECT"));
    let mut h = TcpStream::connect(inbound).await.unwrap();
    h.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\nping").as_bytes()).await.unwrap();
    let mut head = [0u8; 43];
    h.read_exact(&mut head).await.unwrap();
    assert_eq!(&head[39..], b"ping");
}

// ---------------------------------------------------------------- UDP

use shadowsocks::relay::udprelay::proxy_socket::ProxySocket;
use tokio::net::UdpSocket;

async fn ss_udp_server(method: &str, password: &str) -> SocketAddr {
    let kind: CipherKind = method.parse().unwrap();
    let cfg = ServerConfig::new("127.0.0.1:0".parse::<SocketAddr>().unwrap(), password, kind).unwrap();
    let sock = ProxySocket::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
    let addr = sock.local_addr().unwrap();
    let sock = Arc::new(sock);
    let strict = kind.is_aead_2022();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        // Like sing-box: SS-2022 packets need a non-zero session ID and a
        // strictly increasing packet ID per session; replays are dropped.
        let mut last_packet: std::collections::HashMap<u64, u64> = Default::default();
        loop {
            let (n, peer, target, _, ctrl) = sock.recv_from_with_ctrl(&mut buf).await.unwrap();
            if strict {
                let ctrl = ctrl.clone().expect("2022 packets carry control data");
                assert_ne!(ctrl.client_session_id, 0, "client session id must be random, not 0");
                let last = last_packet.entry(ctrl.client_session_id).or_insert(0);
                if ctrl.packet_id <= *last && *last != 0 {
                    continue; // replayed packet id: drop silently, as sing-box does
                }
                *last = ctrl.packet_id;
            }
            let data = buf[..n].to_vec();
            let sock = sock.clone();
            // Reply within the client's session (SS-2022 clients reject
            // replies that carry another client session id).
            let reply_ctrl = ctrl.unwrap_or_default();
            tokio::spawn(async move {
                let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                up.connect(target.to_string()).await.unwrap();
                up.send(&data).await.unwrap();
                let mut b = vec![0u8; 65535];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), up.recv(&mut b)).await {
                    sock.send_to_with_ctrl(peer, &target, &reply_ctrl, &b[..n]).await.unwrap();
                }
            });
        }
    });
    addr
}

async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            s.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    addr
}

#[tokio::test]
async fn udp_all_methods() {
    let echo = udp_echo().await;
    for (method, password) in CASES {
        let server = ss_udp_server(method, password).await;
        let ob = SsOutbound::new(&node(method, password, server), dns()).unwrap();
        let session = ob.connect_udp(&Address::Ip(echo)).await.unwrap();
        for size in [1usize, 512, 1400, 8000] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            session.send_to(&payload, &Address::Ip(echo)).await.unwrap();
            let mut buf = vec![0u8; 65535];
            let (n, from) = timeout(Duration::from_secs(3), session.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("udp reply timeout: {method}"))
                .unwrap();
            assert_eq!(&buf[..n], &payload[..], "{method} size {size}");
            assert_eq!(from, Address::Ip(echo), "{method}: reply source");
        }
    }
}

#[tokio::test]
async fn udp_disabled_node() {
    let mut n = node(CASES[0].0, CASES[0].1, "127.0.0.1:1".parse().unwrap());
    n.udp = false;
    let ob = SsOutbound::new(&n, dns()).unwrap();
    let err = ob.connect_udp(&Address::Ip("1.1.1.1:53".parse().unwrap())).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
}

/// SOCKS5 UDP ASSOCIATE: one target via SS (FINAL), one via DIRECT (rule + hosts).
#[tokio::test]
async fn socks5_udp_associate() {
    let echo_ss = udp_echo().await;
    let echo_direct = udp_echo().await;
    let (method, password) = CASES[0];
    let server = ss_udp_server(method, password).await;
    let yaml = format!(
        r#"
version: 1
dns:
  hosts: {{ direct.test: 127.0.0.1 }}
nodes:
  - {{ name: n1, type: ss, server: "{}", port: {}, method: {method}, password: "{password}" }}
rules:
  - "DOMAIN,direct.test,DIRECT"
  - "FINAL,n1"
"#,
        server.ip(),
        server.port()
    );
    let cfg = Config::from_yaml(&yaml).unwrap();
    let dns = Dns::new(&cfg).unwrap();
    let runnet_config::Node::Ss(n) = &cfg.config.nodes[0] else { panic!("ss node expected") };
    let nodes =
        HashMap::from([(n.name.clone(), Arc::new(SsOutbound::new(n, dns.clone()).unwrap()) as Arc<dyn Outbound>)]);
    let engine = Arc::new(Engine::build(&cfg, dns, nodes).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inbound = listener.local_addr().unwrap();
    tokio::spawn(runnet_core::inbound::mixed::serve(listener, engine));

    let mut ctl = TcpStream::connect(inbound).await.unwrap();
    ctl.write_all(&[5, 1, 0]).await.unwrap();
    let mut b2 = [0u8; 2];
    ctl.read_exact(&mut b2).await.unwrap();
    ctl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    ctl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0);
    let relay = SocketAddr::new([rep[4], rep[5], rep[6], rep[7]].into(), u16::from_be_bytes([rep[8], rep[9]]));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = vec![0u8; 65535];

    // Via SS, IPv4 target.
    let SocketAddr::V4(e4) = echo_ss else { panic!() };
    let mut pkt = vec![0, 0, 0, 1];
    pkt.extend_from_slice(&e4.ip().octets());
    pkt.extend_from_slice(&e4.port().to_be_bytes());
    pkt.extend_from_slice(b"via-ss");
    client.send_to(&pkt, relay).await.unwrap();
    let n = timeout(Duration::from_secs(3), client.recv(&mut buf)).await.expect("ss reply").unwrap();
    assert_eq!(&buf[..n], &pkt[..], "reply carries the same header + payload");

    // Via DIRECT, domain target.
    let host = b"direct.test";
    let mut pkt = vec![0, 0, 0, 3, host.len() as u8];
    pkt.extend_from_slice(host);
    pkt.extend_from_slice(&echo_direct.port().to_be_bytes());
    pkt.extend_from_slice(b"via-direct");
    client.send_to(&pkt, relay).await.unwrap();
    let n = timeout(Duration::from_secs(3), client.recv(&mut buf)).await.expect("direct reply").unwrap();
    assert_eq!(&buf[..n], &pkt[..]);

    // Closing the TCP control connection ends the association.
    drop(ctl);
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.send_to(&pkt, relay).await.unwrap();
    assert!(timeout(Duration::from_millis(500), client.recv(&mut buf)).await.is_err());
}
