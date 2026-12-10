//! VLESS + TLS against sing-box and Xray.

mod common;

use common::*;
use runnet_config::{TlsConfig, VlessNode};
use runnet_proto_vless::VlessOutbound;
use serde_json::json;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn node(port: u16, uuid: &str) -> VlessNode {
    VlessNode {
        name: "v".into(),
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.into(),
        flow: None,
        tls: Some(TlsConfig { sni: Some("test.local".into()), insecure: true, ..Default::default() }),
        reality: None,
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

// ---- REALITY ----

const SHORT_ID: &str = "0123abcd";

/// X25519 key pair as (private, public), base64url without padding.
fn reality_keys() -> (String, String) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let secret: [u8; 32] = rand::random();
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
    (b64.encode(secret), b64.encode(public.as_bytes()))
}

/// The "real website" REALITY borrows its handshake from: a local TLS 1.3
/// server for test.local.
async fn camouflage_target(dir: &std::path::Path) -> u16 {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let (cert, key) = cert(dir);
    let certs = vec![CertificateDer::from_pem_file(&cert).unwrap()];
    let key = PrivateKeyDer::from_pem_file(&key).unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { break };
            let a = acceptor.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                if let Ok(mut t) = a.accept(s).await {
                    let mut b = [0u8; 1024];
                    let _ = t.read(&mut b).await;
                }
            });
        }
    });
    port
}

fn reality_node(port: u16, public_key: &str, short_id: &str, flow: Option<&str>) -> VlessNode {
    VlessNode {
        name: "r".into(),
        server: "127.0.0.1".into(),
        port,
        uuid: UUID.into(),
        flow: flow.map(Into::into),
        tls: Some(TlsConfig { sni: Some("test.local".into()), ..Default::default() }),
        reality: Some(runnet_config::RealityConfig { public_key: public_key.into(), short_id: short_id.into() }),
        udp: true,
    }
}

async fn run_reality_checks(port: u16, public_key: &str, flow: Option<&str>, dir: &std::path::Path) {
    let ob = VlessOutbound::new(&reality_node(port, public_key, SHORT_ID, flow), dns()).unwrap();
    run_flow_checks(&ob, flow, dir).await;
    // Wrong short id or key: the server hands us to the real site, whose
    // certificate must be refused.
    for bad in [reality_node(port, public_key, "ffff", flow), reality_node(port, &reality_keys().1, SHORT_ID, flow)] {
        let ob = VlessOutbound::new(&bad, dns()).unwrap();
        let r = runnet_core::Outbound::connect_tcp(&ob, &runnet_core::Address::Ip(tcp_echo().await)).await;
        let err = r.err().expect("bad credentials must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    }
}

/// Echo checks over TCP / UDP and through an inner TLS 1.3 / 1.2 session.
async fn run_flow_checks(ob: &VlessOutbound, flow: Option<&str>, dir: &std::path::Path) {
    check_tcp_echo(ob, tcp_echo().await).await;
    check_server_first(ob, banner_server().await).await;
    check_udp_echo(ob, udp_echo().await, &[1, 600, 1400, 8000]).await;
    // Inner TLS: 1.3 takes Vision's direct path, 1.2 ends padding only.
    let (echo13, ca) = tls_echo(dir, true).await;
    check_tls_echo(ob, echo13, &ca).await;
    let (echo12, ca) = tls_echo(dir, false).await;
    check_tls_echo(ob, echo12, &ca).await;
    if flow.is_some() {
        let r = runnet_core::Outbound::connect_udp(ob, &runnet_core::Address::Domain("example.com".into(), 443)).await;
        assert_eq!(r.err().expect("udp/443 must be refused").kind(), std::io::ErrorKind::PermissionDenied);
    }
}

/// TLS echo server for test.local (TLS 1.3 or 1.2 only); returns its
/// address and the certificate to trust.
async fn tls_echo(
    dir: &std::path::Path,
    tls13: bool,
) -> (std::net::SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let sub = dir.join(format!("tls-echo-{tls13}"));
    std::fs::create_dir_all(&sub).unwrap();
    let (cert, key) = cert(&sub);
    let c = CertificateDer::from_pem_file(&cert).unwrap();
    let key = PrivateKeyDer::from_pem_file(&key).unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let version: &'static rustls::SupportedProtocolVersion =
        if tls13 { &rustls::version::TLS13 } else { &rustls::version::TLS12 };
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![c.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { break };
            let a = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(t) = a.accept(s).await {
                    let (mut r, mut w) = tokio::io::split(t);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
        }
    });
    (addr, c)
}

/// TLS handshake through the proxy, then a 1 MB echo in both directions.
async fn check_tls_echo(
    ob: &VlessOutbound,
    echo: std::net::SocketAddr,
    ca: &rustls::pki_types::CertificateDer<'static>,
) {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    let s = runnet_core::Outbound::connect_tcp(ob, &runnet_core::Address::Ip(echo)).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("test.local").unwrap();
    let t = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, s))
        .await
        .expect("inner tls handshake timed out")
        .expect("inner tls handshake");
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i * 13 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(t);
    let p = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&p).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut got)).await.expect("tls echo timed out").unwrap();
    assert!(got == payload, "tls echo mismatch");
    drop(writer.await.unwrap());
}

/// `go_target`: borrow the handshake of a TLS inbound on the same Go
/// server (supports X25519MLKEM768) instead of the rustls site (X25519).
async fn xray_reality(go_target: bool, flow: Option<&str>) {
    let Some(bin) = bin("XRAY_BIN") else { return };
    let dir = workdir(&format!("vless-xray-reality-{go_target}-{}", flow.is_some()));
    let (private, public) = reality_keys();
    let port = free_port();
    let mut inbounds = vec![];
    let target = if go_target {
        let (cert, key) = cert(&dir);
        let t = free_port();
        inbounds.push(json!({
            "listen": "127.0.0.1", "port": t, "protocol": "vless",
            "settings": { "clients": [{ "id": UUID }], "decryption": "none" },
            "streamSettings": { "network": "tcp", "security": "tls",
                "tlsSettings": { "certificates": [{ "certificateFile": cert, "keyFile": key }] } }
        }));
        t
    } else {
        camouflage_target(&dir).await
    };
    inbounds.push(json!({
        "listen": "127.0.0.1", "port": port, "protocol": "vless",
        "settings": { "clients": [{ "id": UUID, "flow": flow.unwrap_or_default() }], "decryption": "none" },
        "streamSettings": { "network": "tcp", "security": "reality",
            "realitySettings": {
                "target": format!("127.0.0.1:{target}"),
                "serverNames": ["test.local"],
                "privateKey": private,
                "shortIds": [SHORT_ID]
            } }
    }));
    let cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": inbounds,
        "outbounds": [{ "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }],
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_reality_checks(port, &public, flow, &dir).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn xray_reality_x25519() {
    xray_reality(false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn xray_reality_mlkem() {
    xray_reality(true, None).await;
}

async fn sing_box_reality(go_target: bool, flow: Option<&str>) {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir(&format!("vless-singbox-reality-{go_target}-{}", flow.is_some()));
    let (private, public) = reality_keys();
    let port = free_port();
    let mut inbounds = vec![];
    let target = if go_target {
        let (cert, key) = cert(&dir);
        let t = free_port();
        inbounds.push(json!({
            "type": "vless", "listen": "127.0.0.1", "listen_port": t,
            "users": [{ "uuid": UUID }],
            "tls": { "enabled": true, "certificate_path": cert, "key_path": key }
        }));
        t
    } else {
        camouflage_target(&dir).await
    };
    inbounds.push(json!({
        "type": "vless", "listen": "127.0.0.1", "listen_port": port,
        "users": [{ "uuid": UUID, "flow": flow.unwrap_or_default() }],
        "tls": { "enabled": true, "server_name": "test.local",
            "reality": { "enabled": true,
                "handshake": { "server": "127.0.0.1", "server_port": target },
                "private_key": private, "short_id": [SHORT_ID] } }
    }));
    let cfg = json!({ "log": { "level": "warn" }, "inbounds": inbounds, "outbounds": [{ "type": "direct" }] });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_reality_checks(port, &public, flow, &dir).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box_reality_x25519() {
    sing_box_reality(false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box_reality_mlkem() {
    sing_box_reality(true, None).await;
}

const VISION: Option<&str> = Some("xtls-rprx-vision");

#[tokio::test(flavor = "multi_thread")]
async fn xray_vision() {
    xray_reality(true, VISION).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box_vision() {
    sing_box_reality(true, VISION).await;
}

// ---- Vision over plain TLS ----

/// Vision node trusting `ca` (no `insecure`), or the system roots if None.
fn vision_tls_node(port: u16, ca: Option<&str>) -> VlessNode {
    VlessNode {
        flow: VISION.map(Into::into),
        tls: Some(TlsConfig { sni: Some("test.local".into()), ca: ca.map(Into::into), ..Default::default() }),
        ..node(port, UUID)
    }
}

async fn run_vision_tls_checks(port: u16, ca: &str, dir: &std::path::Path) {
    let ob = VlessOutbound::new(&vision_tls_node(port, Some(ca)), dns()).unwrap();
    run_flow_checks(&ob, VISION, dir).await;
    // Certificate checks stay on: an untrusted certificate is refused.
    let ob = VlessOutbound::new(&vision_tls_node(port, None), dns()).unwrap();
    let r = runnet_core::Outbound::connect_tcp(&ob, &runnet_core::Address::Ip(tcp_echo().await)).await;
    assert!(r.is_err(), "untrusted certificate must be refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn xray_vision_tls() {
    let Some(bin) = bin("XRAY_BIN") else { return };
    let dir = workdir("vless-xray-vision-tls");
    let (cert, key) = cert(&dir);
    let port = free_port();
    let cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "clients": [{ "id": UUID, "flow": VISION.unwrap() }], "decryption": "none" },
            "streamSettings": { "network": "tcp", "security": "tls",
                "tlsSettings": { "certificates": [{ "certificateFile": cert, "keyFile": key }] } }
        }],
        "outbounds": [{ "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }],
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_vision_tls_checks(port, &cert, &dir).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box_vision_tls() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("vless-singbox-vision-tls");
    let (cert, key) = cert(&dir);
    let port = free_port();
    let cfg = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "vless", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "uuid": UUID, "flow": VISION.unwrap() }],
            "tls": { "enabled": true, "certificate_path": cert, "key_path": key }
        }],
        "outbounds": [{ "type": "direct" }]
    });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, false).await;
    run_vision_tls_checks(port, &cert, &dir).await;
}
