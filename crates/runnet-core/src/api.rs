//! Clash-compatible control API (the subset dashboards such as metacubexd /
//! zashboard and the macOS app use).
//!
//! HTTP: `/`, `/version`, `/configs` (GET, PATCH mode), `/proxies`,
//! `/proxies/{name}` (GET, PUT select), `/proxies/{name}/delay`,
//! `/group`, `/group/{name}/delay`, `/connections` (GET, DELETE),
//! `/connections/{id}` (DELETE), `/rules`, `/providers/proxies`.
//! WebSocket (or one JSON snapshot over plain HTTP): `/traffic`,
//! `/connections`, `/logs`, `/memory`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::SinkExt;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use runnet_config::Api;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::address::Address;
use crate::engine::{Engine, Mode};
use crate::stats::ConnInfo;

type Resp = Response<Full<Bytes>>;

const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

struct State {
    engine: Arc<Engine>,
    secret: Option<String>,
    /// Shown in GET /configs.
    mixed_port: u16,
    rules: Vec<(String, String, String)>,
}

pub async fn serve(
    cfg: Api,
    engine: Arc<Engine>,
    mixed_port: u16,
    rules: &[runnet_config::Rule],
) -> std::io::Result<()> {
    let listener = TcpListener::bind(cfg.listen).await?;
    serve_on(listener, cfg.secret, engine, mixed_port, rules).await
}

pub async fn serve_on(
    listener: TcpListener,
    secret: Option<String>,
    engine: Arc<Engine>,
    mixed_port: u16,
    rules: &[runnet_config::Rule],
) -> std::io::Result<()> {
    tracing::info!("control api listening on {}", listener.local_addr()?);
    if secret.is_none() && !listener.local_addr()?.ip().is_loopback() {
        tracing::warn!("control api is reachable from the network without a secret");
    }
    let rules = rules.iter().map(rule_json_parts).collect();
    let state = Arc::new(State { engine, secret, mixed_port, rules });
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(cors(handle(req, &state).await)) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

fn cors(mut r: Resp) -> Resp {
    let h = r.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"));
    h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Content-Type, Authorization"));
    h.insert("access-control-allow-private-network", HeaderValue::from_static("true"));
    r
}

fn json_resp(status: StatusCode, v: Value) -> Resp {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(v.to_string())))
        .unwrap()
}

fn ok(v: Value) -> Resp {
    json_resp(StatusCode::OK, v)
}

fn error(status: StatusCode, msg: &str) -> Resp {
    json_resp(status, json!({ "message": msg }))
}

fn no_content() -> Resp {
    Response::builder().status(StatusCode::NO_CONTENT).body(Full::new(Bytes::new())).unwrap()
}

fn query_params(req: &Request<Incoming>) -> HashMap<String, String> {
    req.uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (!k.is_empty()).then(|| (percent_decode(k), percent_decode(v)))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn authorized(req: &Request<Incoming>, secret: &Option<String>) -> bool {
    let Some(secret) = secret else { return true };
    if let Some(v) = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && v.strip_prefix("Bearer ").is_some_and(|t| t == secret)
    {
        return true;
    }
    // Browsers cannot set headers on WebSocket requests.
    query_params(req).get("token").is_some_and(|t| t == secret)
}

async fn handle(req: Request<Incoming>, st: &State) -> Resp {
    if req.method() == Method::OPTIONS {
        return no_content();
    }
    if !authorized(&req, &st.secret) {
        return error(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let path = req.uri().path().to_string();
    let segs: Vec<String> = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).map(percent_decode).collect();
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let method = req.method().clone();
    let engine = &st.engine;

    match (method, segs.as_slice()) {
        (Method::GET, []) => ok(json!({ "hello": "runnet" })),
        (Method::GET, ["version"]) => {
            ok(json!({ "version": concat!("runnet ", env!("CARGO_PKG_VERSION")), "meta": true }))
        }
        (Method::GET, ["configs"]) => ok(configs_json(st)),
        (Method::PATCH | Method::PUT, ["configs"]) => {
            let Some(body) = read_json(req).await else { return error(StatusCode::BAD_REQUEST, "invalid json") };
            if let Some(m) = body.get("mode").and_then(Value::as_str) {
                match Mode::parse(m) {
                    Some(mode) => engine.set_mode(mode),
                    None => return error(StatusCode::BAD_REQUEST, "mode must be rule, global or direct"),
                }
            }
            no_content()
        }
        (Method::GET, ["proxies"]) => {
            let all: serde_json::Map<String, Value> =
                engine.outbound_names().iter().filter_map(|n| proxy_json(engine, n).map(|v| (n.clone(), v))).collect();
            ok(json!({ "proxies": all }))
        }
        (Method::GET, ["proxies", name]) => match proxy_json(engine, name) {
            Some(v) => ok(v),
            None => error(StatusCode::NOT_FOUND, "Resource not found"),
        },
        (Method::PUT, ["proxies", name]) => {
            let Some(sel) = engine.selector(name).cloned() else {
                return error(StatusCode::BAD_REQUEST, "Must be a Selector");
            };
            let Some(body) = read_json(req).await else { return error(StatusCode::BAD_REQUEST, "invalid json") };
            let Some(member) = body.get("name").and_then(Value::as_str) else {
                return error(StatusCode::BAD_REQUEST, "missing name");
            };
            if sel.select(member) {
                tracing::info!("group {name} -> {member}");
                no_content()
            } else {
                error(StatusCode::BAD_REQUEST, "Selector update error: not found")
            }
        }
        (Method::GET, ["proxies", name, "delay"]) => {
            let (url, timeout) = delay_params(&req);
            match engine.url_test(name, &url, timeout).await {
                Ok(d) => ok(json!({ "delay": d.as_millis() as u64 })),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    error(StatusCode::NOT_FOUND, "Resource not found")
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => error(StatusCode::GATEWAY_TIMEOUT, "Timeout"),
                Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, &format!("An error occurred in the delay test: {e}")),
            }
        }
        (Method::GET, ["group"]) => {
            let groups: Vec<Value> = engine
                .outbound_names()
                .iter()
                .filter(|n| engine.outbound(n).is_some_and(|o| o.group_members().is_some()))
                .filter_map(|n| proxy_json(engine, n))
                .collect();
            ok(json!({ "proxies": groups }))
        }
        (Method::GET, ["group", name, "delay"]) => {
            let Some(members) = engine.outbound(name).and_then(|o| o.group_members()) else {
                return error(StatusCode::NOT_FOUND, "Resource not found");
            };
            let (url, timeout) = delay_params(&req);
            let tests = members.iter().map(|m| engine.url_test(m, &url, timeout));
            let results = futures_util::future::join_all(tests).await;
            let map: serde_json::Map<String, Value> = members
                .into_iter()
                .zip(results)
                .filter_map(|(m, r)| r.ok().map(|d| (m, json!(d.as_millis() as u64))))
                .collect();
            ok(Value::Object(map))
        }
        (Method::GET, ["rules"]) => {
            let rules: Vec<Value> = st
                .rules
                .iter()
                .map(|(t, p, proxy)| json!({ "type": t, "payload": p, "proxy": proxy, "size": -1 }))
                .collect();
            ok(json!({ "rules": rules }))
        }
        (Method::GET, ["providers", "proxies"]) => ok(json!({ "providers": {} })),
        (Method::GET, ["providers", "rules"]) => ok(json!({ "providers": {} })),
        (Method::DELETE, ["connections"]) => {
            engine.tracker().close_all();
            no_content()
        }
        (Method::DELETE, ["connections", id]) => match id.parse::<u64>() {
            Ok(id) if engine.tracker().close(id) => no_content(),
            _ => error(StatusCode::NOT_FOUND, "Resource not found"),
        },
        (Method::GET, ["connections"]) => {
            if is_websocket(&req) {
                let interval = query_params(&req).get("interval").and_then(|v| v.parse().ok()).unwrap_or(1000u64);
                let engine = engine.clone();
                websocket(req, move |mut ws| async move {
                    let mut tick = tokio::time::interval(Duration::from_millis(interval.max(100)));
                    loop {
                        tick.tick().await;
                        if ws.send(Message::text(connections_json(&engine).to_string())).await.is_err() {
                            return;
                        }
                    }
                })
            } else {
                ok(connections_json(engine))
            }
        }
        (Method::GET, ["traffic"]) => {
            if is_websocket(&req) {
                let engine = engine.clone();
                websocket(req, move |mut ws| async move {
                    let totals = engine.tracker().totals.clone();
                    let (mut last_up, mut last_down) =
                        (totals.up.load(Ordering::Relaxed), totals.down.load(Ordering::Relaxed));
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    tick.tick().await;
                    loop {
                        tick.tick().await;
                        let (up, down) = (totals.up.load(Ordering::Relaxed), totals.down.load(Ordering::Relaxed));
                        let msg = json!({ "up": up - last_up, "down": down - last_down });
                        (last_up, last_down) = (up, down);
                        if ws.send(Message::text(msg.to_string())).await.is_err() {
                            return;
                        }
                    }
                })
            } else {
                let t = &engine.tracker().totals;
                ok(
                    json!({ "up": 0, "down": 0, "upTotal": t.up.load(Ordering::Relaxed), "downTotal": t.down.load(Ordering::Relaxed) }),
                )
            }
        }
        (Method::GET, ["memory"]) => {
            if is_websocket(&req) {
                websocket(req, |mut ws| async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    loop {
                        tick.tick().await;
                        if ws.send(Message::text(json!({ "inuse": 0, "oslimit": 0 }).to_string())).await.is_err() {
                            return;
                        }
                    }
                })
            } else {
                ok(json!({ "inuse": 0, "oslimit": 0 }))
            }
        }
        (Method::GET, ["logs"]) => {
            let max = crate::logs::severity(query_params(&req).get("level").map_or("info", String::as_str));
            if !is_websocket(&req) {
                return error(StatusCode::BAD_REQUEST, "logs are streamed over websocket");
            }
            websocket(req, move |mut ws| async move {
                let mut rx = crate::logs::subscribe();
                loop {
                    match rx.recv().await {
                        Ok(line) if crate::logs::severity(line.level) <= max => {
                            let text = serde_json::to_string(&line).unwrap_or_default();
                            if ws.send(Message::text(text)).await.is_err() {
                                return;
                            }
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return,
                    }
                }
            })
        }
        (Method::GET, ["tailscale"]) => match engine.tailnet() {
            Some(t) => ok(t.status().await),
            None => ok(json!({ "state": "Disabled", "peers": [], "routes": [] })),
        },
        (Method::POST, ["tailscale", action @ ("login" | "logout")]) => {
            let Some(t) = engine.tailnet() else { return error(StatusCode::NOT_FOUND, "Tailscale is not enabled") };
            let r = if *action == "login" { t.login().await } else { t.logout().await };
            match r {
                Ok(()) => no_content(),
                Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
            }
        }
        (Method::GET | Method::POST, ["tailscale", "ping", ip]) => {
            let Some(t) = engine.tailnet() else { return error(StatusCode::NOT_FOUND, "Tailscale is not enabled") };
            let Ok(ip) = ip.parse() else { return error(StatusCode::BAD_REQUEST, "not an IP address") };
            match t.ping(ip).await {
                Ok(v) => ok(v),
                Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
            }
        }
        _ => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn read_json(req: Request<Incoming>) -> Option<Value> {
    let body = req.into_body().collect().await.ok()?.to_bytes();
    if body.len() > 64 * 1024 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

fn delay_params(req: &Request<Incoming>) -> (String, Duration) {
    let q = query_params(req);
    let url = q.get("url").filter(|u| !u.is_empty()).cloned().unwrap_or_else(|| DEFAULT_TEST_URL.into());
    let ms = q.get("timeout").and_then(|t| t.parse().ok()).unwrap_or(5000u64).clamp(100, 30_000);
    (url, Duration::from_millis(ms))
}

fn configs_json(st: &State) -> Value {
    json!({
        "port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "mixed-port": st.mixed_port,
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "mode": st.engine.mode().as_str(),
        // Modes a client may switch to (sing-box's Clash API reports this too).
        "mode-list": ["rule", "global", "direct"],
        "log-level": "info",
        "ipv6": true,
        "tun": { "enable": false },
    })
}

fn proxy_json(engine: &Engine, name: &str) -> Option<Value> {
    let ob = engine.outbound(name)?;
    // Clash reports a failed test as delay 0 and alive=false.
    let (history, alive) = match engine.history().get(name) {
        Some((t, d)) => (json!([{ "time": rfc3339(t), "delay": d.map_or(0, |d| d.as_millis() as u64) }]), d.is_some()),
        None => (json!([]), true),
    };
    let mut v = json!({
        "name": name,
        "type": ob.kind(),
        "udp": true,
        "alive": alive,
        "history": history,
        "extra": {},
    });
    if let (Some(now), Some(all)) = (ob.group_now(), ob.group_members()) {
        v["now"] = json!(now);
        v["all"] = json!(all);
    }
    Some(v)
}

/// "DOMAIN-SUFFIX,google.com" -> ("DomainSuffix", "google.com"): Clash style.
fn split_rule(rule: &str) -> (String, String) {
    let (ty, payload) = rule.split_once(',').unwrap_or((rule, ""));
    let ty = match ty {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "IP-CIDR" => "IPCIDR",
        "GEOIP" => "GeoIP",
        "RULE-SET" => "RuleSet",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "FINAL" => "Match",
        other => other,
    };
    (ty.to_string(), payload.to_string())
}

fn rule_json_parts(r: &runnet_config::Rule) -> (String, String, String) {
    let text = match &r.kind {
        runnet_config::RuleKind::Domain(d) => format!("DOMAIN,{d}"),
        runnet_config::RuleKind::DomainSuffix(d) => format!("DOMAIN-SUFFIX,{d}"),
        runnet_config::RuleKind::DomainKeyword(d) => format!("DOMAIN-KEYWORD,{d}"),
        runnet_config::RuleKind::IpCidr { net, .. } => format!("IP-CIDR,{net}"),
        runnet_config::RuleKind::GeoIp { country, .. } => format!("GEOIP,{country}"),
        runnet_config::RuleKind::RuleSet { name, .. } => format!("RULE-SET,{name}"),
        runnet_config::RuleKind::ProcessName(n) => format!("PROCESS-NAME,{n}"),
        runnet_config::RuleKind::ProcessPath(p) => format!("PROCESS-PATH,{p}"),
        runnet_config::RuleKind::Final => "FINAL".into(),
    };
    let (t, p) = split_rule(&text);
    (t, p, r.target.clone())
}

fn conn_json(c: &ConnInfo) -> Value {
    let (dst_ip, dst_port, host) = match &c.target {
        Address::Ip(a) => (a.ip().to_string(), a.port(), String::new()),
        Address::Domain(h, p) => (String::new(), *p, h.clone()),
    };
    let (rule, payload) = split_rule(&c.rule);
    let mut chains = c.chain.clone();
    chains.reverse(); // Clash lists the leaf first.
    json!({
        "id": c.id.to_string(),
        "metadata": {
            "network": c.network,
            "type": c.inbound,
            "sourceIP": c.source.ip().to_string(),
            "sourcePort": c.source.port().to_string(),
            "destinationIP": dst_ip,
            "destinationPort": dst_port.to_string(),
            "host": host,
            "dnsMode": "normal",
            "process": c.process.as_deref().map(process_name).unwrap_or_default(),
            "processPath": c.process.clone().unwrap_or_default(),
        },
        "upload": c.up.load(Ordering::Relaxed),
        "download": c.down.load(Ordering::Relaxed),
        "start": rfc3339(c.start),
        "chains": chains,
        "rule": rule,
        "rulePayload": payload,
    })
}

/// `/Applications/Foo.app/Contents/MacOS/Foo` -> `Foo`.
fn process_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

fn connections_json(engine: &Engine) -> Value {
    let t = &engine.tracker().totals;
    let conns: Vec<Value> = engine.tracker().snapshot().iter().map(|c| conn_json(c)).collect();
    json!({
        "downloadTotal": t.down.load(Ordering::Relaxed),
        "uploadTotal": t.up.load(Ordering::Relaxed),
        "connections": conns,
        "memory": 0,
    })
}

/// UTC timestamp, e.g. `2026-11-28T09:30:00.123Z`.
fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

fn is_websocket(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Accepts the WebSocket upgrade and runs `f` on the socket.
fn websocket<F, Fut>(req: Request<Incoming>, f: F) -> Resp
where
    F: FnOnce(WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let Some(key) = req.headers().get("sec-websocket-key").map(|k| k.as_bytes().to_vec()) else {
        return error(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(&key);
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else { return };
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        // The producer ends when a send fails, i.e. the client went away.
        f(ws).await;
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("Sec-WebSocket-Accept", accept)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode("%F0%9F%87%AD%F0%9F%87%B0%20HK"), "🇭🇰 HK");
        assert_eq!(percent_decode("a+b%2"), "a b%2");
    }

    #[test]
    fn time() {
        assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_millis(1_795_000_000_123)), "2026-11-18T11:06:40.123Z");
        assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_secs(951_782_400 + 86_399)), "2000-02-29T23:59:59.000Z");
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn rules() {
        assert_eq!(split_rule("DOMAIN-SUFFIX,google.com"), ("DomainSuffix".into(), "google.com".into()));
        assert_eq!(split_rule("FINAL"), ("Match".into(), String::new()));
    }
}

#[cfg(test)]
mod process_name_tests {
    #[test]
    fn process_name_is_the_file_name() {
        assert_eq!(super::process_name("/Applications/Safari.app/Contents/MacOS/Safari"), "Safari");
        assert_eq!(super::process_name(r"C:\Program Files\app.exe"), "app.exe");
        assert_eq!(super::process_name("curl"), "curl");
    }
}
