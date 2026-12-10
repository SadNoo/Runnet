//! AnyTLS against the sing-box anytls inbound.

mod common;

use common::*;
use runnet_config::{AnytlsNode, TlsConfig};
use runnet_proto_anytls::AnytlsOutbound;
use serde_json::json;

const PASSWORD: &str = "anytls-test-password";

fn node(port: u16, password: &str) -> AnytlsNode {
    AnytlsNode {
        name: "a".into(),
        server: "127.0.0.1".into(),
        port,
        password: password.into(),
        tls: TlsConfig { sni: Some("test.local".into()), insecure: true, ..Default::default() },
        idle_session_timeout: 60,
        udp: true,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("anytls-singbox");
    let (cert, key) = cert(&dir);
    let port = free_port();
    let cfg = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "anytls", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "name": "u", "password": PASSWORD }],
            "tls": { "enabled": true, "certificate_path": cert, "key_path": key }
        }],
        "outbounds": [{ "type": "direct" }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;

    let ob = AnytlsOutbound::new(&node(port, PASSWORD), dns()).unwrap();
    // Run every check twice: the second round reuses idle sessions.
    for round in 0..2 {
        check_tcp_echo(&ob, tcp_echo().await).await;
        check_server_first(&ob, banner_server().await).await;
        check_udp_echo(&ob, udp_echo().await, &[1, 600, 1400, 8000]).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let idle = ob.shared().idle_count();
        assert!(idle >= 1, "round {round}: no session returned to the pool");
    }
    // Many sequential streams should keep reusing a handful of sessions.
    for _ in 0..20 {
        check_server_first(&ob, banner_server().await).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(ob.shared().idle_count() <= 4, "sessions not reused: {}", ob.shared().idle_count());

    // Parallel streams each take their own session.
    let ob = std::sync::Arc::new(ob);
    let echo = tcp_echo().await;
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let ob = ob.clone();
            tokio::spawn(async move { check_tcp_echo(&*ob, echo).await })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }

    let bad = AnytlsOutbound::new(&node(port, "wrong"), dns()).unwrap();
    check_rejected(&bad, tcp_echo().await).await;
}
