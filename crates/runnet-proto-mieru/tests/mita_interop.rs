//! Interop with the official mieru server (mita), run as a separate process
//! (test peer only; nothing of it is linked or shipped). Skipped unless
//! MITA_BIN points to a mita binary. Linux, needs root (mita creates
//! /var/run/mita/mita.sock and expects a `mita` system user).

use std::net::SocketAddr;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use runnet_config::{Config, MieruNode};
use runnet_core::{Address, Dns, Outbound};
use runnet_proto_mieru::MieruOutbound;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

struct Mita(Child);
impl Drop for Mita {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// mita listening on `port` (TCP) and `uport` (UDP).
async fn start_mita(bin: &str, port: u16, uport: u16) -> Mita {
    let dir = std::env::temp_dir().join(format!("runnet-mita-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("server.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{ "portBindings": [{{ "port": {port}, "protocol": "TCP" }}, {{ "port": {uport}, "protocol": "UDP" }}],
                 "users": [{{ "name": "alice", "password": "secret-pw", "allowLoopbackIP": true }}],
                 "loggingLevel": "INFO", "mtu": 1400 }}"#
        ),
    )
    .unwrap();
    let _ = std::fs::create_dir_all("/var/run/mita");
    // Wrapped right away: the guard kills and reaps it on every path.
    let mita = Mita(
        Command::new(bin)
            .arg("run")
            .env("MITA_CONFIG_JSON_FILE", &cfg)
            .env("HOME", &dir)
            .stdout(std::fs::File::create(dir.join("mita.log")).unwrap())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start mita"),
    );
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return mita;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("mita did not start; see {}", dir.join("mita.log").display());
}

fn outbound(port: u16, password: &str, transport: &str) -> MieruOutbound {
    let node = MieruNode {
        name: "m".into(),
        server: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        password: password.into(),
        transport: transport.into(),
        udp: true,
    };
    MieruOutbound::new(&node, Dns::new(&Config::from_yaml("version: 1").unwrap()).unwrap())
}

async fn tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}

async fn banner() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(b"SSH-2.0-banner\r\n").await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    a
}

#[tokio::test(flavor = "multi_thread")]
async fn against_official_server() {
    let Ok(bin) = std::env::var("MITA_BIN") else {
        eprintln!("MITA_BIN not set; skipping mieru interop test");
        return;
    };
    let port = free_port();
    let uport = free_udp_port();
    let _mita = start_mita(&bin, port, uport).await;
    checks(outbound(port, "secret-pw", "tcp"), outbound(port, "wrong", "tcp")).await;
    checks(outbound(uport, "secret-pw", "udp"), outbound(uport, "wrong", "udp")).await;
    // UDP underlay through a relay that drops every 25th datagram each way.
    let lossy = lossy_relay(uport, 25).await;
    let ob = outbound(lossy, "secret-pw", "udp");
    let echo = tcp_echo().await;
    let s = ob.connect_tcp(&Address::Ip(echo)).await.unwrap();
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i * 11 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let p2 = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&p2).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(30), r.read_exact(&mut got)).await.expect("lossy echo timed out").unwrap();
    assert!(got == payload, "lossy echo mismatch");
    drop(writer.await.unwrap());
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// UDP relay to 127.0.0.1:`to` for one client that drops every `n`th
/// datagram (counted over both directions).
async fn lossy_relay(to: u16, n: u64) -> u16 {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = front.local_addr().unwrap().port();
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(("127.0.0.1", to)).await.unwrap();
    let count = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let client = Arc::new(tokio::sync::Mutex::new(None));
    let (f, b, c, cl) = (front.clone(), back.clone(), count.clone(), client.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((len, from)) = f.recv_from(&mut buf).await else { return };
            *cl.lock().await = Some(from);
            if c.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % n != n - 1 {
                let _ = b.send(&buf[..len]).await;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(len) = back.recv(&mut buf).await else { return };
            let to = *client.lock().await;
            if let Some(to) = to
                && count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % n != n - 1
            {
                let _ = front.send_to(&buf[..len], to).await;
            }
        }
    });
    port
}

async fn checks(ob: MieruOutbound, bad: MieruOutbound) {
    let ob = Arc::new(ob);

    // TCP: 1 MB echo, both directions concurrently.
    let echo = tcp_echo().await;
    let s = ob.connect_tcp(&Address::Ip(echo)).await.unwrap();
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let p2 = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&p2).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), r.read_exact(&mut got)).await.expect("echo timed out").unwrap();
    assert!(got == payload, "echo mismatch");
    let mut w = writer.await.unwrap();
    w.shutdown().await.unwrap(); // closeSessionRequest

    // Server speaks first.
    let mut s = ob.connect_tcp(&Address::Ip(banner().await)).await.unwrap();
    let mut b = [0u8; 16];
    timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.expect("banner").unwrap();
    assert_eq!(&b, b"SSH-2.0-banner\r\n");

    // Target refused: the failure surfaces on read.
    let closed = { TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap() };
    let mut s = ob.connect_tcp(&Address::Ip(closed)).await.unwrap();
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await.expect("refusal reported");
    assert!(r.is_err() || matches!(r, Ok(0)), "connection to a closed port must fail, got {r:?}");

    // UDP associate inside a session.
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let uaddr = u.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = u.recv_from(&mut buf).await.unwrap();
            u.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    let sess = ob.connect_udp(&Address::Ip(uaddr)).await.unwrap();
    for size in [1usize, 600, 1400, 40000] {
        let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        sess.send_to(&data, &Address::Ip(uaddr)).await.unwrap();
        let mut buf = vec![0u8; 65535];
        let (n, from) = timeout(Duration::from_secs(5), sess.recv_from(&mut buf)).await.expect("udp reply").unwrap();
        assert_eq!(&buf[..n], &data[..], "udp size {size}");
        assert_eq!(from, Address::Ip(uaddr));
    }

    // Wrong password: the server never answers / drops the connection.
    let mut s = bad.connect_tcp(&Address::Ip(echo)).await.unwrap();
    let _ = s.write_all(b"x").await;
    let _ = s.flush().await;
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await;
    assert!(!matches!(r, Ok(Ok(n)) if n > 0), "wrong password must not get data");
}
