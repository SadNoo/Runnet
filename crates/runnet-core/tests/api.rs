//! Control API end to end over real sockets.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use runnet_config::Config;
use runnet_core::{Dns, Engine};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const SECRET: &str = "s3cret";

/// Minimal HTTP/1.1 client: returns (status, body).
async fn call(api: SocketAddr, method: &str, path: &str, body: Option<&str>, auth: bool) -> (u16, String) {
    let mut s = TcpStream::connect(api).await.unwrap();
    let body = body.unwrap_or("");
    let auth = if auth { format!("Authorization: Bearer {SECRET}\r\n") } else { String::new() };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await.unwrap().unwrap();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let status = raw[9..12].parse().unwrap();
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}

async fn json(api: SocketAddr, path: &str) -> Value {
    let (status, body) = call(api, "GET", path, None, true).await;
    assert_eq!(status, 200, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

/// HTTP server that answers anything with 204 after a short delay.
async fn http_204() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    addr
}

/// TCP server that keeps connections open and echoes.
async fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn control_api() {
    let cfg = Config::from_yaml(
        r#"
version: 1
groups:
  - { name: "🇭🇰 Proxy", type: select, use: [DIRECT, REJECT] }
rules:
  - "DOMAIN-SUFFIX,example.com,REJECT"
  - "FINAL,🇭🇰 Proxy"
"#,
    )
    .unwrap();
    let dns = Dns::new(&cfg).unwrap();
    let engine = Arc::new(Engine::build(&cfg, dns, HashMap::new()).unwrap());

    let api_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = api_l.local_addr().unwrap();
    let rules = cfg.rules.clone();
    tokio::spawn({
        let engine = engine.clone();
        async move { runnet_core::api::serve_on(api_l, Some(SECRET.into()), engine, 7890, &rules).await }
    });
    let mixed_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = mixed_l.local_addr().unwrap();
    tokio::spawn(runnet_core::inbound::mixed::serve(mixed_l, engine.clone()));

    // Auth.
    assert_eq!(call(api, "GET", "/version", None, false).await.0, 401);
    let (_, body) = call(api, "GET", &format!("/version?token={SECRET}"), None, false).await;
    assert!(body.contains("runnet"));
    assert_eq!(call(api, "OPTIONS", "/proxies", None, false).await.0, 204, "CORS preflight needs no auth");

    // Proxies, including the implicit GLOBAL group and URL-encoded names.
    let p = json(api, "/proxies").await;
    let group = &p["proxies"]["🇭🇰 Proxy"];
    assert_eq!(group["type"], "Selector");
    assert_eq!(group["now"], "DIRECT");
    assert_eq!(group["all"], serde_json::json!(["DIRECT", "REJECT"]));
    assert_eq!(p["proxies"]["GLOBAL"]["all"], serde_json::json!(["🇭🇰 Proxy", "DIRECT"]));
    assert_eq!(p["proxies"]["DIRECT"]["type"], "Direct");
    let enc = "/proxies/%F0%9F%87%AD%F0%9F%87%B0%20Proxy";
    assert_eq!(json(api, enc).await["now"], "DIRECT");

    // Select.
    assert_eq!(call(api, "PUT", enc, Some(r#"{"name":"REJECT"}"#), true).await.0, 204);
    assert_eq!(json(api, enc).await["now"], "REJECT");
    assert_eq!(call(api, "PUT", enc, Some(r#"{"name":"nope"}"#), true).await.0, 400);
    assert_eq!(call(api, "PUT", "/proxies/DIRECT", Some(r#"{"name":"x"}"#), true).await.0, 400);
    assert_eq!(call(api, "PUT", enc, Some(r#"{"name":"DIRECT"}"#), true).await.0, 204);

    // Mode.
    assert_eq!(json(api, "/configs").await["mode"], "rule");
    assert_eq!(json(api, "/configs").await["mode-list"], serde_json::json!(["rule", "global", "direct"]));
    assert_eq!(call(api, "PATCH", "/configs", Some(r#"{"mode":"direct"}"#), true).await.0, 204);
    assert_eq!(json(api, "/configs").await["mode"], "direct");
    assert_eq!(call(api, "PATCH", "/configs", Some(r#"{"mode":"bogus"}"#), true).await.0, 400);
    assert_eq!(call(api, "PATCH", "/configs", Some(r#"{"mode":"rule"}"#), true).await.0, 204);

    // Rules.
    let r = json(api, "/rules").await;
    assert_eq!(r["rules"][0]["type"], "DomainSuffix");
    assert_eq!(r["rules"][0]["payload"], "example.com");
    assert_eq!(r["rules"][1]["proxy"], "🇭🇰 Proxy");

    // Delay test through DIRECT against a local HTTP server; REJECT fails.
    let h = http_204().await;
    let d = json(api, &format!("/proxies/DIRECT/delay?url=http://{h}/generate_204&timeout=2000")).await;
    assert!(d["delay"].as_u64().unwrap() >= 30, "{d}");
    assert_eq!(call(api, "GET", &format!("/proxies/REJECT/delay?url=http://{h}/"), None, true).await.0, 503);
    let g = json(api, &format!("/group/%F0%9F%87%AD%F0%9F%87%B0%20Proxy/delay?url=http://{h}/")).await;
    assert!(g["DIRECT"].as_u64().is_some() && g.get("REJECT").is_none(), "{g}");

    // A live connection shows up with counters, and can be closed.
    let e = echo().await;
    let mut c = TcpStream::connect(mixed).await.unwrap();
    c.write_all(format!("CONNECT {e} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = [0u8; 39];
    c.read_exact(&mut head).await.unwrap();
    c.write_all(b"0123456789").await.unwrap();
    let mut back = [0u8; 10];
    c.read_exact(&mut back).await.unwrap();

    let conns = json(api, "/connections").await;
    let list = conns["connections"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{conns}");
    let conn = &list[0];
    assert_eq!(conn["metadata"]["network"], "tcp");
    assert_eq!(conn["metadata"]["type"], "mixed");
    assert_eq!(conn["metadata"]["destinationPort"], e.port().to_string());
    assert_eq!(conn["chains"], serde_json::json!(["DIRECT", "🇭🇰 Proxy"]));
    assert_eq!(conn["rule"], "Match");
    assert_eq!(conn["upload"], 10);
    assert_eq!(conn["download"], 10);
    assert!(conns["uploadTotal"].as_u64().unwrap() >= 10);

    let id = conn["id"].as_str().unwrap().to_string();
    assert_eq!(call(api, "DELETE", &format!("/connections/{id}"), None, true).await.0, 204);
    let mut b = [0u8; 1];
    let r = timeout(Duration::from_secs(3), c.read(&mut b)).await.expect("closed via api");
    assert!(matches!(r, Ok(0) | Err(_)));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(json(api, "/connections").await["connections"].as_array().unwrap().len(), 0);
    assert_eq!(call(api, "DELETE", "/connections/999", None, true).await.0, 404);

    // WebSocket: traffic ticks once per second.
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{api}/traffic?token={SECRET}")).await.unwrap();
    let msg = timeout(Duration::from_secs(3), ws.next()).await.unwrap().unwrap().unwrap();
    let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
    assert!(v["up"].is_u64() && v["down"].is_u64());

    // WebSocket: logs stream (needs the broadcast layer installed).
    use tracing_subscriber::layer::SubscriberExt;
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(runnet_core::logs::layer()));
    let (mut ws, _) =
        tokio_tungstenite::connect_async(format!("ws://{api}/logs?token={SECRET}&level=info")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    tracing::info!(answer = 42, "hello from the test");
    tracing::debug!("filtered out at level=info");
    let msg = timeout(Duration::from_secs(3), ws.next()).await.unwrap().unwrap().unwrap();
    let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
    assert_eq!(v["type"], "info");
    assert_eq!(v["payload"], "hello from the test answer=42");
}
