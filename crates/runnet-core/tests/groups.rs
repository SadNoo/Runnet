//! url-test / fallback groups with fake nodes of controllable latency.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use runnet_config::Config;
use runnet_core::{Address, BoxStream, Dns, Engine, Outbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Node that adds latency before connecting directly, and can be "down".
struct FakeNode {
    name: String,
    delay: Duration,
    down: AtomicBool,
}

#[async_trait]
impl Outbound for FakeNode {
    fn name(&self) -> &str {
        &self.name
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        if self.down.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "node down"));
        }
        tokio::time::sleep(self.delay).await;
        let Address::Ip(a) = target else { panic!("test uses IP targets") };
        Ok(Box::new(TcpStream::connect(a).await?))
    }
}

async fn http_204() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    addr
}

async fn wait_for(engine: &Engine, group: &str, member: &str) {
    for _ in 0..100 {
        if engine.outbound(group).unwrap().group_now().as_deref() == Some(member) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{group} never switched to {member} (now {:?})", engine.outbound(group).unwrap().group_now());
}

#[tokio::test(flavor = "multi_thread")]
async fn url_test_and_fallback() {
    let http = http_204().await;
    let url = format!("http://{http}/generate_204");
    let yaml = format!(
        r#"
version: 1
nodes:
  - {{ name: slow, type: ss, server: 127.0.0.1, port: 1, method: aes-128-gcm, password: x }}
  - {{ name: fast, type: ss, server: 127.0.0.1, port: 1, method: aes-128-gcm, password: x }}
  - {{ name: spare, type: ss, server: 127.0.0.1, port: 1, method: aes-128-gcm, password: x }}
groups:
  - {{ name: Auto, type: url-test, use: [slow, fast], url: "{url}", interval: 10, tolerance: 30 }}
  - {{ name: Safe, type: fallback, use: [slow, fast, spare], url: "{url}", interval: 3600 }}
rules: ["FINAL,Safe"]
"#
    );
    let cfg = Config::from_yaml(&yaml).unwrap();
    let mk = |name: &str, ms: u64| {
        Arc::new(FakeNode { name: name.into(), delay: Duration::from_millis(ms), down: AtomicBool::new(false) })
    };
    let (slow, fast, spare) = (mk("slow", 200), mk("fast", 5), mk("spare", 5));
    let nodes: HashMap<String, Arc<dyn Outbound>> = [slow.clone(), fast.clone(), spare.clone()]
        .into_iter()
        .map(|n| (n.name.clone(), n as Arc<dyn Outbound>))
        .collect();
    let engine = Arc::new(Engine::build(&cfg, Dns::new(&cfg).unwrap(), nodes).unwrap());

    // Before any check: first member.
    assert_eq!(engine.outbound("Auto").unwrap().group_now().as_deref(), Some("slow"));
    assert_eq!(engine.outbound("Auto").unwrap().kind(), "URLTest");
    assert_eq!(engine.outbound("Safe").unwrap().kind(), "Fallback");

    engine.start_health_checks();
    // url-test: the fastest member. fallback: the first healthy one, even if slower.
    wait_for(&engine, "Auto", "fast").await;
    // Only Safe tests `spare`: once it is recorded, Safe's first check is done.
    for _ in 0..100 {
        if engine.history().get("spare").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(engine.outbound("Safe").unwrap().group_now().as_deref(), Some("slow"));
    let (_, d) = engine.history().get("slow").expect("tested");
    assert!(d.unwrap() >= Duration::from_millis(200));

    // Fallback fails over at connect time, without waiting for the next check.
    slow.down.store(true, Ordering::SeqCst);
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let conn = engine.connect(src, "test", &Address::Ip(http)).await.expect("failover to the next member");
    assert_eq!(conn.info.chain, vec!["Safe".to_string(), "slow".to_string()], "route was decided before failover");
    drop(conn);
    assert_eq!(engine.outbound("Safe").unwrap().group_now().as_deref(), Some("fast"));

    // Everything down: the error comes back, nothing hangs.
    fast.down.store(true, Ordering::SeqCst);
    spare.down.store(true, Ordering::SeqCst);
    assert!(engine.connect(src, "test", &Address::Ip(http)).await.is_err());

    // Recovery: the re-check after failures moves back to the first member.
    slow.down.store(false, Ordering::SeqCst);
    wait_for(&engine, "Safe", "slow").await;
}

#[tokio::test]
async fn fallback_switches_on_failover_before_any_check() {
    let http = http_204().await;
    let yaml = r#"
version: 1
nodes:
  - { name: a, type: ss, server: 127.0.0.1, port: 1, method: aes-128-gcm, password: x }
  - { name: b, type: ss, server: 127.0.0.1, port: 1, method: aes-128-gcm, password: x }
groups:
  - { name: Safe, type: fallback, use: [a, b], interval: 3600 }
rules: ["FINAL,Safe"]
"#;
    let cfg = Config::from_yaml(yaml).unwrap();
    let mk = |name: &str| Arc::new(FakeNode { name: name.into(), delay: Duration::ZERO, down: AtomicBool::new(false) });
    let (a, b) = (mk("a"), mk("b"));
    let nodes: HashMap<String, Arc<dyn Outbound>> =
        [a.clone(), b.clone()].into_iter().map(|n| (n.name.clone(), n as Arc<dyn Outbound>)).collect();
    // No health checks started: nothing has been tested yet.
    let engine = Engine::build(&cfg, Dns::new(&cfg).unwrap(), nodes).unwrap();
    a.down.store(true, Ordering::SeqCst);
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    engine.connect(src, "test", &Address::Ip(http)).await.expect("failover to b");
    assert_eq!(engine.outbound("Safe").unwrap().group_now().as_deref(), Some("b"));
}
