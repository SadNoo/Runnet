//! Exported sing-box configs: accepted by `sing-box check`, and a client
//! built purely from our export carries traffic to sing-box servers.

mod common;

use std::time::Duration;

use common::*;
use runnet_convert::Format;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const FIXTURES: [&str; 5] = [
    include_str!("../../runnet-convert/fixtures/runnet.yaml"),
    include_str!("../../runnet-convert/fixtures/clash.yaml"),
    include_str!("../../runnet-convert/fixtures/surge.conf"),
    include_str!("../../runnet-convert/fixtures/sing-box.json"),
    include_str!("../../runnet-convert/fixtures/links.txt"),
];

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const SS_KEY: &str = "KXjU/wu5xCpZ+AHKBRGerw==";

/// `sing-box check`; builds without the clash API (local source builds)
/// are retried without `experimental`.
fn check(bin: &str, dir: &std::path::Path, cfg: &Value) {
    let run = |cfg: &Value| {
        std::fs::write(dir.join("check.json"), cfg.to_string()).unwrap();
        std::process::Command::new(bin).args(["check", "-c", "check.json"]).current_dir(dir).output().unwrap()
    };
    let mut out = run(cfg);
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("clash api is not included") {
        let mut c = cfg.clone();
        c.as_object_mut().unwrap().remove("experimental");
        out = run(&c);
    }
    assert!(out.status.success(), "sing-box check failed:\n{}\n{cfg:#}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn sing_box_accepts_exports() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("convert-check");
    for (i, text) in FIXTURES.iter().enumerate() {
        let out = runnet_convert::convert(text, None, Format::SingBox).unwrap_or_else(|e| panic!("fixture {i}: {e}"));
        let cfg: Value = serde_json::from_str(&out.value).unwrap();
        check(&bin, &dir, &cfg);
    }
}

/// SOCKS5 CONNECT to `target` through `proxy`, then a 64 KB echo.
async fn socks_echo(proxy: u16, target: std::net::SocketAddr) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(b, [5, 0]);
    let std::net::SocketAddr::V4(t) = target else { panic!() };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&t.ip().octets());
    req.extend_from_slice(&t.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "socks connect failed");
    let payload: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
    let (mut r, mut w) = s.into_split();
    let p = payload.clone();
    // Keep the write half open (no FIN) until the echo is back.
    let wr = tokio::spawn(async move {
        w.write_all(&p).await.unwrap();
        w
    });
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), r.read_exact(&mut got)).await.expect("echo timed out").unwrap();
    assert!(got == payload);
    drop(wr.await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn exported_client_works() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("convert-e2e");
    let (cert, key) = cert(&dir);

    // Servers: SS-2022, and VLESS REALITY + Vision borrowing the handshake
    // of a TLS inbound on the same process.
    let (ss_port, reality_port, tls_port) = (free_port(), free_port(), free_port());
    let private: [u8; 32] = rand::random();
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let server = json!({
        "log": { "level": "warn" },
        "inbounds": [
            { "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": ss_port,
              "method": "2022-blake3-aes-128-gcm", "password": SS_KEY },
            { "type": "vless", "listen": "127.0.0.1", "listen_port": tls_port, "users": [{ "uuid": UUID }],
              "tls": { "enabled": true, "certificate_path": cert, "key_path": key } },
            { "type": "vless", "listen": "127.0.0.1", "listen_port": reality_port,
              "users": [{ "uuid": UUID, "flow": "xtls-rprx-vision" }],
              "tls": { "enabled": true, "server_name": "test.local",
                "reality": { "enabled": true, "handshake": { "server": "127.0.0.1", "server_port": tls_port },
                  "private_key": b64.encode(private), "short_id": ["0123abcd"] } } }
        ],
        "outbounds": [{ "type": "direct" }]
    });
    std::fs::write(dir.join("server.json"), server.to_string()).unwrap();
    let _server = start(&bin, &["run", "-c", "server.json"], &dir, reality_port, false).await;

    let echo = tcp_echo().await;
    for (name, node) in [
        (
            "ss",
            format!(
                "{{ name: n, type: ss, server: 127.0.0.1, port: {ss_port}, method: 2022-blake3-aes-128-gcm, password: \"{SS_KEY}\" }}"
            ),
        ),
        (
            "reality",
            format!(
                "{{ name: n, type: vless, server: 127.0.0.1, port: {reality_port}, uuid: {UUID}, flow: xtls-rprx-vision, \
                 tls: {{ sni: test.local }}, reality: {{ public-key: {}, short-id: 0123abcd }} }}",
                b64.encode(public.as_bytes())
            ),
        ),
    ] {
        let mixed = free_port();
        let ours = format!(
            "version: 1\ngeneral: {{ mixed: {{ port: {mixed} }} }}\nnodes:\n  - {node}\n\
             groups:\n  - {{ name: Proxy, type: select, use: [n] }}\nrules: [\"FINAL,Proxy\"]\n"
        );
        let out = runnet_convert::convert(&ours, Some(Format::Runnet), Format::SingBox).unwrap();
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        let cdir = dir.join(name);
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(cdir.join("client.json"), &out.value).unwrap();
        let _client = start(&bin, &["run", "-c", "client.json"], &cdir, mixed, false).await;
        socks_echo(mixed, echo).await;
    }
}
