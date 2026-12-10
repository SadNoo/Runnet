//! SS-2022 multi-user (identity headers, `iPSK:uPSK`) against shadowsocks-rust
//! servers with a user manager: TCP and UDP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use runnet_core::Address;
use runnet_proto_ss::crypto::{Keys, Method};
use runnet_proto_ss::tcp::SsStream;
use runnet_proto_ss::udp::ClientCodec;
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::Context as SsContext;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use shadowsocks::relay::udprelay::proxy_socket::ProxySocket;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const IPSK: &str = "KXjU/wu5xCpZ+AHKBRGerw==";
const ALICE: &str = "AAECAwQFBgcICQoLDA0ODw==";
const BOB: &str = "EBESExQVFhcYGRobHB0eHw==";
const METHOD: &str = "2022-blake3-aes-128-gcm";

fn server_cfg(addr: SocketAddr) -> ServerConfig {
    let mut cfg = ServerConfig::new(addr, IPSK, METHOD.parse().unwrap()).unwrap();
    let mut users = ServerUserManager::new();
    users.add_user(ServerUser::with_encoded_key("alice", ALICE).unwrap());
    users.add_user(ServerUser::with_encoded_key("bob", BOB).unwrap());
    cfg.set_user_manager(users);
    cfg
}

#[tokio::test]
async fn tcp_identity_headers() {
    // Echo target.
    let el = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = el.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = el.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let cfg = server_cfg("127.0.0.1:0".parse().unwrap());
    let listener = ProxyListener::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
    let server = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                if let Ok(t) = s.handshake().await {
                    let mut up = TcpStream::connect(t.to_string()).await.unwrap();
                    let _ = copy_bidirectional(&mut s, &mut up).await;
                }
            });
        }
    });

    for (user, ok) in [(ALICE, true), (BOB, true), ("ICEiIyQlJicoKSorLC0uLw==", false)] {
        let keys = Arc::new(Keys::new(Method::parse(METHOD).unwrap(), &format!("{IPSK}:{user}")).unwrap());
        let tcp = TcpStream::connect(server).await.unwrap();
        let mut s = SsStream::client(tcp, keys, Address::Ip(echo));
        s.write_all(b"hello multi-user").await.unwrap();
        s.flush().await.unwrap();
        let mut b = [0u8; 16];
        let r = timeout(Duration::from_secs(2), s.read_exact(&mut b)).await;
        assert_eq!(matches!(r, Ok(Ok(_))) && &b == b"hello multi-user", ok, "user {user}");
    }
}

#[tokio::test]
async fn udp_identity_headers() {
    let cfg = server_cfg("127.0.0.1:0".parse().unwrap());
    let server = ProxySocket::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
    let saddr = server.local_addr().unwrap();
    let keys = Arc::new(Keys::new(Method::parse(METHOD).unwrap(), &format!("{IPSK}:{ALICE}")).unwrap());
    let codec = ClientCodec::new(keys);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Address::Ip("9.9.9.9:53".parse().unwrap());
    client.send_to(&codec.encode(&target, b"q"), saddr).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, peer, addr, _, ctrl) = timeout(Duration::from_secs(2), server.recv_from_with_ctrl(&mut buf))
        .await
        .expect("server got the packet")
        .expect("server accepted the identity header");
    assert_eq!(&buf[..n], b"q");
    let ctrl = ctrl.unwrap();
    assert!(ctrl.user.is_some(), "server identified the user");
    server.send_to_with_ctrl(peer, &addr, &ctrl, b"a").await.unwrap();
    let mut pkt = vec![0u8; 2048];
    let m = timeout(Duration::from_secs(2), client.recv(&mut pkt)).await.unwrap().unwrap();
    let (from, data) = codec.decode(&mut pkt[..m]).unwrap();
    assert_eq!((from, data.as_slice()), (target, &b"a"[..]));
}
