//! Hysteria 2 against the official hysteria server and sing-box.

mod common;

use common::*;
use runnet_config::{Hysteria2Node, TlsConfig};
use runnet_proto_hysteria2::Hysteria2Outbound;
use serde_json::json;

const PASSWORD: &str = "hy2-test-password";
const OBFS: &str = "hy2-obfs-password";

fn node(port: u16, password: &str, obfs: bool, up: Option<u64>) -> Hysteria2Node {
    Hysteria2Node {
        name: "h".into(),
        server: "127.0.0.1".into(),
        port,
        password: password.into(),
        tls: TlsConfig { sni: Some("test.local".into()), insecure: true, ..Default::default() },
        obfs: obfs.then(|| "salamander".into()),
        obfs_password: obfs.then(|| OBFS.into()),
        up,
        down: up,
        ports: None,
        hop_interval: None,
        udp: true,
    }
}

async fn run_checks(port: u16, obfs: bool, up: Option<u64>, udp_sizes: &[usize]) {
    let ob = Hysteria2Outbound::new(&node(port, PASSWORD, obfs, up), dns()).unwrap();
    check_tcp_echo(&ob, tcp_echo().await).await;
    check_server_first(&ob, banner_server().await).await;
    // Everything above ~1190 bytes is fragmented.
    check_udp_echo(&ob, udp_echo().await, udp_sizes).await;
    // Parallel streams share the one QUIC connection.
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
    let bad = Hysteria2Outbound::new(&node(port, "wrong", obfs, up), dns()).unwrap();
    check_rejected(&bad, tcp_echo().await).await;
}

fn official_config(port: u16, cert: &str, key: &str, obfs: bool) -> String {
    let mut c = format!(
        "listen: 127.0.0.1:{port}\ntls:\n  cert: {cert}\n  key: {key}\nauth:\n  type: password\n  password: {PASSWORD}\n"
    );
    if obfs {
        c += &format!("obfs:\n  type: salamander\n  salamander:\n    password: {OBFS}\n");
    }
    c
}

async fn official(obfs: bool, up: Option<u64>) {
    let Some(bin) = bin("HYSTERIA_BIN") else { return };
    let dir = workdir(&format!("hy2-official-{obfs}-{}", up.is_some()));
    let (cert, key) = cert(&dir);
    let port = free_udp_port();
    std::fs::write(dir.join("config.yaml"), official_config(port, &cert, &key, obfs)).unwrap();
    let _peer = start(&bin, &["server", "-c", "config.yaml"], &dir, port, true).await;
    // Both servers relay UDP packets of at most about 4 KB.
    run_checks(port, obfs, up, &[1, 600, 1400, 2500, 4000]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn official_plain_bbr() {
    official(false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn official_salamander_brutal() {
    official(true, Some(200)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    for obfs in [false, true] {
        let dir = workdir(&format!("hy2-singbox-{obfs}"));
        let (cert, key) = cert(&dir);
        let port = free_udp_port();
        let mut inbound = json!({
            "type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "password": PASSWORD }],
            "tls": { "enabled": true, "alpn": ["h3"], "certificate_path": cert, "key_path": key }
        });
        if obfs {
            inbound["obfs"] = json!({ "type": "salamander", "password": OBFS });
        }
        let cfg = json!({ "log": { "level": "warn" }, "inbounds": [inbound], "outbounds": [{ "type": "direct" }] });
        std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
        let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, true).await;
        run_checks(port, obfs, if obfs { Some(200) } else { None }, &[1, 600, 1400, 2500, 4000]).await;
    }
}

/// Upload speed with Brutal at a fixed rate vs BBR (loopback, so BBR is
/// limited only by CPU). Run with --ignored --nocapture.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn upload_rate() {
    use tokio::io::AsyncWriteExt;
    let Some(bin) = bin("HYSTERIA_BIN") else { return };
    let dir = workdir("hy2-rate");
    let (cert, key) = cert(&dir);
    let port = free_udp_port();
    std::fs::write(dir.join("config.yaml"), official_config(port, &cert, &key, false)).unwrap();
    let _peer = start(&bin, &["server", "-c", "config.yaml"], &dir, port, true).await;
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let received = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let r = received.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = sink.accept().await.unwrap();
            let r = r.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut b = vec![0u8; 65536];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 {
                        break;
                    }
                    r.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    // 10 ms each way, so the RTT is not loopback-tiny.
    let relay = delay_relay(port, std::time::Duration::from_millis(10)).await;
    for up in [Some(80), Some(400), None] {
        let ob = Hysteria2Outbound::new(&node(relay, PASSWORD, false, up), dns()).unwrap();
        let mut s = runnet_core::Outbound::connect_tcp(&ob, &runnet_core::Address::Ip(sink_addr)).await.unwrap();
        let chunk = vec![0u8; 64 * 1024];
        let writer = tokio::spawn(async move {
            loop {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        // Measure at the receiver, after a warm-up second.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let before = received.load(std::sync::atomic::Ordering::Relaxed);
        let start = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let got = received.load(std::sync::atomic::Ordering::Relaxed) - before;
        writer.abort();
        let mbps = got as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e6;
        eprintln!("up={up:?} Mbps: {mbps:.0}");
    }
}

/// UDP relay to 127.0.0.1:`to` that delays every packet; returns its port.
async fn delay_relay(to: u16, delay: std::time::Duration) -> u16 {
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(("127.0.0.1", to)).await.unwrap();
    let port = front.local_addr().unwrap().port();
    let client = Arc::new(std::sync::Mutex::new(None));
    let (f, b, c) = (front.clone(), back.clone(), client.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = f.recv_from(&mut buf).await {
            *c.lock().unwrap() = Some(from);
            let (b, pkt) = (b.clone(), buf[..n].to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = b.send(&pkt).await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = back.recv(&mut buf).await {
            let Some(to) = *client.lock().unwrap() else { continue };
            let (f, pkt) = (front.clone(), buf[..n].to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = f.send_to(&pkt, to).await;
            });
        }
    });
    port
}

// ---- port hopping ----

/// Stand-in for the server's DNAT rule: listens on `n` ports and forwards
/// to 127.0.0.1:`to`, one upstream socket per client address (so a hop
/// looks like a new client address to the server, as with real DNAT).
/// Returns the ports and a log of (front port, client port) seen.
async fn dnat_relay(
    to: u16,
    n: usize,
) -> (Vec<u16>, std::sync::Arc<std::sync::Mutex<std::collections::HashSet<(u16, u16)>>>) {
    use std::collections::{HashMap, HashSet};
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::UdpSocket;
    let seen = Arc::new(Mutex::new(HashSet::new()));
    // client address -> (upstream socket, front socket it last used)
    type Map = Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>>;
    let map: Map = Arc::new(Mutex::new(HashMap::new()));
    let mut ports = vec![];
    for _ in 0..n {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let fport = front.local_addr().unwrap().port();
        ports.push(fport);
        let (map, seen) = (map.clone(), seen.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((len, from)) = front.recv_from(&mut buf).await {
                seen.lock().unwrap().insert((fport, from.port()));
                let up = map.lock().unwrap().get(&from).cloned();
                let up = match up {
                    Some(u) => u,
                    None => {
                        let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        u.connect(("127.0.0.1", to)).await.unwrap();
                        map.lock().unwrap().insert(from, u.clone());
                        // Replies go back out of the port the client used.
                        let (u2, f2) = (u.clone(), front.clone());
                        tokio::spawn(async move {
                            let mut b = vec![0u8; 65536];
                            while let Ok(n) = u2.recv(&mut b).await {
                                let _ = f2.send_to(&b[..n], from).await;
                            }
                        });
                        u
                    }
                };
                let _ = up.send(&buf[..len]).await;
            }
        });
    }
    (ports, seen)
}

/// One TCP connection and one UDP session stay in use across several hops.
async fn run_hopping(server_port: u16, obfs: bool) {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ports, seen) = dnat_relay(server_port, 4).await;
    let spec = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    let mut n = node(ports[0], PASSWORD, obfs, None);
    n.ports = Some(spec);
    n.hop_interval = Some(5);
    let ob = Hysteria2Outbound::new(&n, dns()).unwrap();
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let mut s = runnet_core::Outbound::connect_tcp(&ob, &runnet_core::Address::Ip(echo)).await.unwrap();
    let u = runnet_core::Outbound::connect_udp(&ob, &runnet_core::Address::Ip(uecho)).await.unwrap();
    let start = Instant::now();
    let mut i = 0u32;
    while start.elapsed() < Duration::from_secs(12) {
        let msg = format!("ping {i}");
        s.write_all(msg.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut b = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.expect("tcp echo across hop").unwrap();
        assert_eq!(b, msg.as_bytes());
        // UDP may lose a packet right at a hop; retry a few times.
        let mut ok = false;
        for _ in 0..5 {
            u.send_to(msg.as_bytes(), &runnet_core::Address::Ip(uecho)).await.unwrap();
            let mut ub = [0u8; 64];
            if let Ok(Ok((len, _))) = tokio::time::timeout(Duration::from_millis(500), u.recv_from(&mut ub)).await
                && &ub[..len] == msg.as_bytes()
            {
                ok = true;
                break;
            }
        }
        assert!(ok, "udp echo across hop");
        i += 1;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let seen = seen.lock().unwrap().clone();
    let fronts: std::collections::HashSet<u16> = seen.iter().map(|(f, _)| *f).collect();
    let clients: std::collections::HashSet<u16> = seen.iter().map(|(_, c)| *c).collect();
    assert!(clients.len() >= 3, "expected at least 2 hops (new local ports), saw {seen:?}");
    assert!(fronts.len() >= 2, "expected several server ports, saw {seen:?}");
    // New streams still work after the hops.
    check_tcp_echo(&ob, tcp_echo().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn official_port_hopping() {
    let Some(bin) = bin("HYSTERIA_BIN") else { return };
    for obfs in [false, true] {
        let dir = workdir(&format!("hy2-official-hop-{obfs}"));
        let (cert, key) = cert(&dir);
        let port = free_udp_port();
        std::fs::write(dir.join("config.yaml"), official_config(port, &cert, &key, obfs)).unwrap();
        let _peer = start(&bin, &["server", "-c", "config.yaml"], &dir, port, true).await;
        run_hopping(port, obfs).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sing_box_port_hopping() {
    let Some(bin) = bin("SING_BOX_BIN") else { return };
    let dir = workdir("hy2-singbox-hop");
    let (cert, key) = cert(&dir);
    let port = free_udp_port();
    let inbound = json!({
        "type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
        "users": [{ "password": PASSWORD }],
        "tls": { "enabled": true, "alpn": ["h3"], "certificate_path": cert, "key_path": key }
    });
    let cfg = json!({ "log": { "level": "warn" }, "inbounds": [inbound], "outbounds": [{ "type": "direct" }] });
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    let _peer = start(&bin, &["run", "-c", "config.json"], &dir, port, true).await;
    run_hopping(port, false).await;
}
