//! Our UDP codec against shadowsocks-rust's ProxySocket, each direction
//! separately, per method (diagnostic detail for failures).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use runnet_core::Address;
use runnet_proto_ss::crypto::{Keys, Method};
use runnet_proto_ss::udp::ClientCodec;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::udprelay::proxy_socket::ProxySocket;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const CASES: &[(&str, &str)] = &[
    ("aes-128-gcm", "legacy-password"),
    ("chacha20-ietf-poly1305", "legacy-password"),
    ("2022-blake3-aes-128-gcm", "KXjU/wu5xCpZ+AHKBRGerw=="),
    ("2022-blake3-aes-256-gcm", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
    ("2022-blake3-chacha20-poly1305", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
];

#[tokio::test]
async fn each_method_each_direction() {
    let mut report = Vec::new();
    for (method, password) in CASES {
        let cfg = ServerConfig::new("127.0.0.1:0".parse::<SocketAddr>().unwrap(), *password, method.parse().unwrap())
            .unwrap();
        let server = ProxySocket::bind(SsContext::new_shared(ServerType::Server), &cfg).await.unwrap();
        let saddr = server.local_addr().unwrap();
        let keys = Arc::new(Keys::new(Method::parse(method).unwrap(), password).unwrap());
        let codec = ClientCodec::new(keys);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Ip("1.2.3.4:53".parse().unwrap());

        // Client -> server.
        client.send_to(&codec.encode(&target, b"query"), saddr).await.unwrap();
        let mut buf = vec![0u8; 65535];
        let up = match timeout(Duration::from_secs(2), server.recv_from_with_ctrl(&mut buf)).await {
            Ok(Ok((n, peer, addr, _, ctrl))) => {
                let ok = &buf[..n] == b"query" && addr == SsAddress::SocketAddress("1.2.3.4:53".parse().unwrap());
                // Server -> client.
                server.send_to_with_ctrl(peer, &addr, &ctrl.unwrap_or_default(), b"answer").await.unwrap();
                let mut pkt = vec![0u8; 65535];
                let down = match timeout(Duration::from_secs(2), client.recv(&mut pkt)).await {
                    Ok(Ok(m)) => match codec.decode(&mut pkt[..m]) {
                        Ok((from, data)) => format!("down ok={} from={from}", data == b"answer"),
                        Err(e) => format!("down DECODE ERROR {e}"),
                    },
                    other => format!("down no packet {other:?}"),
                };
                format!("up ok={ok} | {down}")
            }
            Ok(Err(e)) => format!("up SERVER DECODE ERROR {e}"),
            Err(_) => "up timeout".into(),
        };
        report.push(format!("{method:32} {up}"));
    }
    let text = report.join("\n");
    println!("{text}");
    assert!(!text.contains("ERROR") && !text.contains("timeout") && !text.contains("ok=false"), "\n{text}");
}
