//! Diagnostic (ignored by default): echo 1 MB per SS-2022 method, through our
//! SsOutbound wrapper (A) or the bare shadowsocks ProxyClientStream (B), to
//! find which layer stalls under load. Run with `-- --ignored`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use runnet_config::{Config, SsNode};
use runnet_core::{Address, Dns, Outbound};
use runnet_proto_ss::SsOutbound;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const CASES: &[(&str, &str)] = &[
    ("2022-blake3-aes-128-gcm", "KXjU/wu5xCpZ+AHKBRGerw=="),
    ("2022-blake3-aes-256-gcm", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
    ("2022-blake3-chacha20-poly1305", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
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

/// `first_cap`: limit of the first write (the bare client stream needs it,
/// see FIRST_WRITE_CAP in the crate); later writes are unlimited.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(s: S, label: &str, first_cap: usize) {
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let sent = AtomicUsize::new(0);
    let send = async {
        let mut off = 0;
        while off < payload.len() {
            let end = if off == 0 { first_cap.min(payload.len()) } else { payload.len() };
            off += w.write(&payload[off..end]).await.unwrap();
            sent.store(off, Ordering::Relaxed);
        }
        w.flush().await.unwrap();
    };
    let mut got = vec![0u8; payload.len()];
    let mut n = 0;
    let recv = async {
        while n < got.len() {
            let k = r.read(&mut got[n..]).await.unwrap();
            assert!(k > 0, "{label}: eof at {n}");
            n += k;
        }
    };
    let ok = timeout(Duration::from_secs(10), async { tokio::join!(send, recv) }).await.is_ok();
    assert!(ok, "{label}: STALLED sent {} received {n}", sent.load(Ordering::Relaxed));
    assert!(got == payload, "{label}: mismatch");
}

#[tokio::test]
#[ignore]
async fn a_wrapper() {
    let e = echo_server().await;
    let dns = Dns::new(&Config::from_yaml("version: 1").unwrap()).unwrap();
    for (method, password) in CASES {
        let server = ss_server(method, password).await;
        let node = SsNode {
            name: "ss".into(),
            server: server.ip().to_string(),
            port: server.port(),
            method: (*method).into(),
            password: (*password).into(),
            udp: true,
        };
        let ob = SsOutbound::new(&node, dns.clone()).unwrap();
        let s = ob.connect_tcp(&Address::Ip(e)).await.unwrap();
        echo(s, &format!("A {method}"), usize::MAX).await;
    }
}

#[tokio::test]
#[ignore]
async fn b_bare() {
    let e = echo_server().await;
    for (method, password) in CASES {
        let server = ss_server(method, password).await;
        let cfg = ServerConfig::new(server, *password, method.parse().unwrap()).unwrap();
        let ctx = SsContext::new_shared(ServerType::Local);
        let tcp = TcpStream::connect(server).await.unwrap();
        let s = ProxyClientStream::from_stream(ctx, tcp, &cfg, SsAddress::SocketAddress(e));
        echo(s, &format!("B {method}"), 8192).await;
    }
    let _ = Arc::new(());
}

/// C: bare ProxyClientStream, but the TCP socket comes from our dialer.
#[tokio::test]
#[ignore]
async fn c_bare_our_socket() {
    let e = echo_server().await;
    for (method, password) in CASES {
        let server = ss_server(method, password).await;
        let cfg = ServerConfig::new(server, *password, method.parse().unwrap()).unwrap();
        let ctx = SsContext::new_shared(ServerType::Local);
        let tcp = runnet_core::net::tcp_connect(server).await.unwrap();
        let s = ProxyClientStream::from_stream(ctx, tcp, &cfg, SsAddress::SocketAddress(e));
        echo(s, &format!("C {method}"), 8192).await;
    }
}

/// E: no Shadowsocks at all: a plain TCP relay (copy_bidirectional) in front
/// of the echo server, same client pattern. Separates the harness from SS.
#[tokio::test]
#[ignore]
async fn e_plain_relay() {
    let e = echo_server().await;
    for _ in CASES {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut up = TcpStream::connect(e).await.unwrap();
                    let _ = copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        let s = TcpStream::connect(relay).await.unwrap();
        echo(s, "E plain", 8192).await;
    }
}

async fn bare_with(method: &str, password: &str, label: &str) {
    let e = echo_server().await;
    for _ in 0..3 {
        let server = ss_server(method, password).await;
        let cfg = ServerConfig::new(server, password, method.parse().unwrap()).unwrap();
        let ctx = SsContext::new_shared(ServerType::Local);
        let tcp = TcpStream::connect(server).await.unwrap();
        let s = ProxyClientStream::from_stream(ctx, tcp, &cfg, SsAddress::SocketAddress(e));
        echo(s, &format!("{label} {method}"), 8192).await;
    }
}

/// F: same crate, legacy AEAD cipher.
#[tokio::test]
#[ignore]
async fn f_bare_aead() {
    bare_with("aes-128-gcm", "legacy-password", "F").await;
}

/// G: same crate and stream framing, no encryption.
#[tokio::test]
#[ignore]
async fn g_bare_none() {
    bare_with("none", "", "G").await;
}

const SS_M: &str = "2022-blake3-aes-128-gcm";
const SS_P: &str = "KXjU/wu5xCpZ+AHKBRGerw==";

async fn bare_client(server: SocketAddr, target: SocketAddr) -> ProxyClientStream<TcpStream> {
    let cfg = ServerConfig::new(server, SS_P, SS_M.parse().unwrap()).unwrap();
    let tcp = TcpStream::connect(server).await.unwrap();
    ProxyClientStream::from_stream(
        SsContext::new_shared(ServerType::Local),
        tcp,
        &cfg,
        SsAddress::SocketAddress(target),
    )
}

/// H: download only. Target sends 1 MB right after the request arrives.
/// Exercises the server's encrypting writer and the client's decrypting reader.
#[tokio::test]
#[ignore]
async fn h_download() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).await.unwrap();
                let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
                s.write_all(&data).await.unwrap();
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    for _ in 0..3 {
        let server = ss_server(SS_M, SS_P).await;
        let mut c = bare_client(server, target).await;
        c.write_all(b"ping").await.unwrap();
        let mut got = vec![0u8; 1_000_000];
        let mut n = 0;
        let r = timeout(Duration::from_secs(10), async {
            while n < got.len() {
                let k = c.read(&mut got[n..]).await.unwrap();
                assert!(k > 0);
                n += k;
            }
        })
        .await;
        assert!(r.is_ok(), "H download: STALLED received {n}");
    }
}

/// I: upload only. Client sends 1 MB; target replies with the byte count.
/// Exercises the client's encrypting writer and the server's decrypting reader.
#[tokio::test]
#[ignore]
async fn i_upload() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = l.local_addr().unwrap();
    let total = Arc::new(AtomicUsize::new(0));
    let t2 = total.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let t2 = t2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut n = 0usize;
                while n < 1_000_000 {
                    let k = s.read(&mut buf).await.unwrap();
                    if k == 0 {
                        return;
                    }
                    n += k;
                    t2.store(n, Ordering::Relaxed);
                }
                s.write_all(&(n as u64).to_be_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
    for _ in 0..3 {
        let server = ss_server(SS_M, SS_P).await;
        let mut c = bare_client(server, target).await;
        let r = timeout(Duration::from_secs(10), async {
            let mut off = 0;
            while off < data.len() {
                let end = if off == 0 { 8192 } else { data.len() };
                off += c.write(&data[off..end]).await.unwrap();
            }
            c.flush().await.unwrap();
            let mut b = [0u8; 8];
            c.read_exact(&mut b).await.unwrap();
            assert_eq!(u64::from_be_bytes(b), 1_000_000);
        })
        .await;
        assert!(r.is_ok(), "I upload: STALLED target received {}", total.load(Ordering::Relaxed));
    }
}

/// J: our client stream against our own server stream (no shadowsocks crate).
#[tokio::test]
#[ignore]
async fn j_ours_both() {
    use runnet_proto_ss::crypto::{Keys, Method};
    use runnet_proto_ss::tcp::SsStream;
    let e = echo_server().await;
    for (method, password) in CASES {
        let keys = Arc::new(Keys::new(Method::parse(method).unwrap(), password).unwrap());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = l.local_addr().unwrap();
        let sk = keys.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let sk = sk.clone();
                tokio::spawn(async move {
                    let mut ss = SsStream::server(s, sk);
                    let target = ss.handshake().await.unwrap();
                    let Address::Ip(t) = target else { panic!() };
                    let mut up = TcpStream::connect(t).await.unwrap();
                    let _ = copy_bidirectional(&mut ss, &mut up).await;
                });
            }
        });
        let tcp = TcpStream::connect(server).await.unwrap();
        let s = SsStream::client(tcp, keys, Address::Ip(e));
        echo(s, &format!("J {method}"), usize::MAX).await;
    }
}
