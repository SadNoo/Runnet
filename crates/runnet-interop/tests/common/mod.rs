//! Shared helpers: external server processes, certificates, test targets.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use runnet_core::{Address, Dns, Outbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

/// A server process killed and reaped on drop.
pub struct Peer {
    child: Child,
    pub dir: PathBuf,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn bin(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => {
            // CI sets INTEROP_REQUIRE so a missing peer fails instead of
            // silently skipping.
            assert!(std::env::var_os("INTEROP_REQUIRE").is_none(), "{var} is required");
            eprintln!("{var} not set; skipping");
            None
        }
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn workdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("runnet-interop-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Self-signed certificate for `test.local`; returns (cert path, key path).
pub fn cert(dir: &Path) -> (String, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["test.local".to_string()]).unwrap();
    let c = dir.join("cert.pem");
    let k = dir.join("key.pem");
    std::fs::write(&c, ck.cert.pem()).unwrap();
    std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
    (c.display().to_string(), k.display().to_string())
}

/// Starts `bin args...` with a config file and waits until `port` accepts
/// (TCP) or a short grace period passes (UDP servers).
pub async fn start(bin: &str, args: &[&str], dir: &Path, port: u16, udp_only: bool) -> Peer {
    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let child = Command::new(bin)
        .args(args)
        .current_dir(dir)
        // Keep test peers offline (hysteria checks for updates by default).
        .env("HYSTERIA_DISABLE_UPDATE_CHECK", "1")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(Stdio::null())
        .spawn()
        .expect("start server");
    let peer = Peer { child, dir: dir.to_path_buf() };
    if udp_only {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        return peer;
    }
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return peer;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server did not start; log:\n{}", std::fs::read_to_string(dir.join("server.log")).unwrap_or_default());
}

pub fn dns() -> Arc<Dns> {
    Dns::new(&runnet_config::Config::from_yaml("version: 1").unwrap()).unwrap()
}

pub async fn tcp_echo() -> SocketAddr {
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

pub async fn banner_server() -> SocketAddr {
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

pub async fn udp_echo() -> SocketAddr {
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = u.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = u.recv_from(&mut buf).await.unwrap();
            u.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    a
}

/// 1 MB echo with both directions running at the same time.
pub async fn check_tcp_echo(ob: &dyn Outbound, echo: SocketAddr) {
    let s = ob.connect_tcp(&Address::Ip(echo)).await.expect("connect");
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let p = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&p).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), r.read_exact(&mut got)).await.expect("echo timed out").unwrap();
    assert!(got == payload, "echo mismatch");
    drop(writer.await.unwrap());
}

pub async fn check_server_first(ob: &dyn Outbound, banner: SocketAddr) {
    let mut s = ob.connect_tcp(&Address::Ip(banner)).await.expect("connect");
    let mut b = [0u8; 16];
    timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.expect("banner").unwrap();
    assert_eq!(&b, b"SSH-2.0-banner\r\n");
}

pub async fn check_udp_echo(ob: &dyn Outbound, echo: SocketAddr, sizes: &[usize]) {
    let sess = ob.connect_udp(&Address::Ip(echo)).await.expect("udp session");
    for &size in sizes {
        let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        sess.send_to(&data, &Address::Ip(echo)).await.unwrap();
        let mut buf = vec![0u8; 65535];
        let (n, from) = timeout(Duration::from_secs(5), sess.recv_from(&mut buf)).await.expect("udp reply").unwrap();
        assert_eq!(&buf[..n], &data[..], "udp size {size}");
        assert_eq!(from, Address::Ip(echo));
    }
}

/// The connection must not deliver data (rejected credentials).
pub async fn check_rejected(ob: &dyn Outbound, echo: SocketAddr) {
    let Ok(mut s) = ob.connect_tcp(&Address::Ip(echo)).await else { return };
    let _ = s.write_all(b"ping").await;
    let _ = s.flush().await;
    let mut b = [0u8; 4];
    let r = timeout(Duration::from_secs(5), s.read(&mut b)).await;
    assert!(!matches!(r, Ok(Ok(n)) if n > 0), "rejected credentials must not get data");
}
