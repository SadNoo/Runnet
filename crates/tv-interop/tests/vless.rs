//! VLESS + TLS against sing-box and Xray.

mod common;

use common::*;
use serde_json::json;
use tv_config::{TlsConfig, VlessNode};
use tv_proto_vless::VlessOutbound;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn node(port: u16, uuid: &str) -> VlessNode {
    VlessNode {
        name: "v".into(),
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.into(),
        flow: None,
        tls: Some(TlsConfig { sni: Some("test.local".into()), insecure: true, ..Default::default() }),
        udp: true,
    }
}

async fn run_checks(port: u16) {
    let ob = VlessOutbound::new(&node(port, UUID), dns()).unwrap();
    check_tcp_echo(&ob, tcp_echo().await).await;
    check_server_first(&ob, banner_server().await).await;
    check_udp_echo(&ob, udp_echo().await, &[1, 600, 1400, 8000]).await;
    let bad = VlessOutbound::new(&node(port, "00000000-0000-0000-0000-000000000000"), dns()).unwrap();
    check_rejected(&bad, tcp_echo().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("vless-singbox");
    let (cert, key) = cert(&dir);
    let port = free_port();
    let cfg = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "vless", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "uuid": UUID }],
            "tls": { "enabled": true, "certificate_path": cert, "key_path": key }
        }],
        "outbounds": [{ "type": "direct" }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_checks(port).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn xray() {
    let Some(bin) = bin("XRAY_BIN") else { return };
    let dir = workdir("vless-xray");
    let (cert, key) = cert(&dir);
    let port = free_port();
    let cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "clients": [{ "id": UUID }], "decryption": "none" },
            "streamSettings": { "network": "tcp", "security": "tls",
                "tlsSettings": { "certificates": [{ "certificateFile": cert, "keyFile": key }] } }
        }],
        // Recent Xray blocks private/loopback targets by default. The allow
        // rule is `finalRules` in releases and `firewall` in newer sources;
        // unknown keys are ignored, so set both.
        "outbounds": [{ "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }],
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_checks(port).await;
}
