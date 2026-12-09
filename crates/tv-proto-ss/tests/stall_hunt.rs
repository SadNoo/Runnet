//! Diagnostic (ignored by default): echo 1 MB per SS-2022 method, through our
//! SsOutbound wrapper (A) or the bare shadowsocks ProxyClientStream (B), to
//! find which layer stalls under load. Run with `-- --ignored`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tv_config::{Config, SsNode};
use tv_core::{Address, Dns, Outbound};
use tv_proto_ss::SsOutbound;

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
        let tcp = tv_core::net::tcp_connect(server).await.unwrap();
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
