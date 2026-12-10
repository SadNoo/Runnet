//! Throughput: our stream vs the shadowsocks crate, loopback, one direction.
//! `cargo test --release -p runnet-proto-ss --test bench -- --ignored --nocapture`

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use runnet_core::Address;
use runnet_proto_ss::crypto::{Keys, Method};
use runnet_proto_ss::tcp::SsStream;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOTAL: usize = 256 << 20;

async fn sink() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = vec![0u8; 1 << 16];
                let mut n = 0;
                while n < TOTAL {
                    let k = s.read(&mut b).await.unwrap();
                    if k == 0 {
                        break;
                    }
                    n += k;
                }
                s.write_all(b"done").await.unwrap();
            });
        }
    });
    a
}

async fn pump<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) -> f64 {
    let chunk = vec![7u8; 1 << 16];
    let t = Instant::now();
    let mut n = 0;
    // First write small (the crate needs it), then large.
    s.write_all(&chunk[..4096]).await.unwrap();
    n += 4096;
    while n < TOTAL {
        let k = (TOTAL - n).min(chunk.len());
        s.write_all(&chunk[..k]).await.unwrap();
        n += k;
    }
    s.flush().await.unwrap();
    let mut done = [0u8; 4];
    s.read_exact(&mut done).await.unwrap();
    TOTAL as f64 / t.elapsed().as_secs_f64() / (1 << 20) as f64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn throughput() {
    let target = sink().await;
    for (method, password) in [
        ("2022-blake3-aes-128-gcm", "KXjU/wu5xCpZ+AHKBRGerw=="),
        ("2022-blake3-chacha20-poly1305", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
        ("aes-256-gcm", "legacy"),
    ] {
        // Ours on both ends.
        let keys = Arc::new(Keys::new(Method::parse(method).unwrap(), password).unwrap());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ours = l.local_addr().unwrap();
        let sk = keys.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let sk = sk.clone();
                tokio::spawn(async move {
                    let mut ss = SsStream::server(s, sk);
                    let Address::Ip(t) = ss.handshake().await.unwrap() else { panic!() };
                    let mut up = TcpStream::connect(t).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut ss, &mut up).await;
                });
            }
        });

        // The crate on both ends.
        let cfg =
            ServerConfig::new("127.0.0.1:0".parse::<SocketAddr>().unwrap(), password, method.parse().unwrap()).unwrap();
        let listener = ProxyListener::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
        let theirs = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let t = s.handshake().await.unwrap();
                    let mut up = TcpStream::connect(t.to_string()).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        let ccfg = ServerConfig::new(theirs, password, method.parse().unwrap()).unwrap();
        // Alternate the two, several rounds, and compare medians: the
        // machine is shared, single runs are noisy.
        let (mut o, mut t) = (Vec::new(), Vec::new());
        for _ in 0..7 {
            let c = SsStream::client(TcpStream::connect(ours).await.unwrap(), keys.clone(), Address::Ip(target));
            o.push(pump(c).await);
            let c = ProxyClientStream::from_stream(
                SsContext::new_shared(ServerType::Local),
                TcpStream::connect(theirs).await.unwrap(),
                &ccfg,
                SsAddress::SocketAddress(target),
            );
            t.push(pump(c).await);
        }
        let med = |v: &mut Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        println!("{method:32} median ours {:6.0} MiB/s   shadowsocks crate {:6.0} MiB/s", med(&mut o), med(&mut t));
    }
}
