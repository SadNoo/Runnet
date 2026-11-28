use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tv_config::{Group, Validated};

use crate::address::Address;
use crate::dns::Dns;
use crate::group::Selector;
use crate::outbound::{BoxStream, Direct, Outbound, Reject};
use crate::router::Router;
use crate::stats::{ConnInfo, CountingStream, CountingUdp, NewConn, Tracker};
use crate::udp::BoxUdp;

pub const GLOBAL: &str = "GLOBAL";

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("no outbound implementation for node `{0}`")]
    MissingNode(String),
}

/// Rule: use the rules. Global: everything through the `GLOBAL` group.
/// Direct: everything DIRECT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Global => "global",
            Mode::Direct => "direct",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        match s.to_ascii_lowercase().as_str() {
            "rule" => Some(Mode::Rule),
            "global" => Some(Mode::Global),
            "direct" => Some(Mode::Direct),
            _ => None,
        }
    }
}

/// Routing engine shared by all inbounds.
pub struct Engine {
    router: Router,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    /// Names in a stable order: builtins, nodes, groups (config order), GLOBAL.
    names: Vec<String>,
    selectors: HashMap<String, Arc<Selector>>,
    dns: Arc<Dns>,
    mode: RwLock<Mode>,
    tracker: Arc<Tracker>,
    next_id: AtomicU64,
}

impl Engine {
    /// `nodes` maps each config node name to its protocol implementation.
    pub fn build(
        cfg: &Validated,
        dns: Arc<Dns>,
        mut nodes: HashMap<String, Arc<dyn Outbound>>,
    ) -> Result<Self, BuildError> {
        let mut outbounds: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        let mut names = vec!["DIRECT".to_string(), "REJECT".to_string()];
        outbounds.insert("DIRECT".into(), Arc::new(Direct::new(dns.clone())));
        outbounds.insert("REJECT".into(), Arc::new(Reject));
        for node in &cfg.config.nodes {
            let ob = nodes.remove(node.name()).ok_or_else(|| BuildError::MissingNode(node.name().into()))?;
            outbounds.insert(node.name().into(), ob);
            names.push(node.name().into());
        }

        // Groups may reference other groups; validation guarantees no cycles,
        // so a depth-first build terminates.
        let groups: HashMap<&str, &Group> = cfg.config.groups.iter().map(|g| (g.name(), g)).collect();
        let mut selectors = HashMap::new();
        fn build_group(
            name: &str,
            groups: &HashMap<&str, &Group>,
            outbounds: &mut HashMap<String, Arc<dyn Outbound>>,
            selectors: &mut HashMap<String, Arc<Selector>>,
        ) -> Arc<dyn Outbound> {
            if let Some(ob) = outbounds.get(name) {
                return ob.clone();
            }
            let group = groups[name];
            let members = group.members().iter().map(|m| build_group(m, groups, outbounds, selectors)).collect();
            let sel = match group {
                Group::Select(_) => Arc::new(Selector::new(name.to_string(), members)),
            };
            selectors.insert(name.to_string(), sel.clone());
            outbounds.insert(name.to_string(), sel.clone());
            sel
        }
        for g in &cfg.config.groups {
            build_group(g.name(), &groups, &mut outbounds, &mut selectors);
            names.push(g.name().into());
        }

        // Implicit GLOBAL group for global mode, unless the config defines one.
        if !outbounds.contains_key(GLOBAL) {
            let mut members: Vec<Arc<dyn Outbound>> = Vec::new();
            for n in cfg.config.groups.iter().map(|g| g.name()).chain(cfg.config.nodes.iter().map(|n| n.name())) {
                members.push(outbounds[n].clone());
            }
            members.push(outbounds["DIRECT"].clone());
            let sel = Arc::new(Selector::new(GLOBAL.into(), members));
            selectors.insert(GLOBAL.into(), sel.clone());
            outbounds.insert(GLOBAL.into(), sel);
            names.push(GLOBAL.into());
        }

        Ok(Self {
            router: Router::new(cfg.rules.clone()),
            outbounds,
            names,
            selectors,
            dns,
            mode: RwLock::new(Mode::Rule),
            tracker: Arc::new(Tracker::default()),
            next_id: AtomicU64::new(1),
        })
    }

    pub fn dns(&self) -> &Arc<Dns> {
        &self.dns
    }

    pub fn tracker(&self) -> &Arc<Tracker> {
        &self.tracker
    }

    pub fn selector(&self, name: &str) -> Option<&Arc<Selector>> {
        self.selectors.get(name)
    }

    pub fn outbound(&self, name: &str) -> Option<&Arc<dyn Outbound>> {
        self.outbounds.get(name)
    }

    pub fn outbound_names(&self) -> &[String] {
        &self.names
    }

    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap()
    }

    pub fn set_mode(&self, mode: Mode) {
        tracing::info!("mode: {}", mode.as_str());
        *self.mode.write().unwrap() = mode;
    }

    async fn route(&self, target: &Address) -> (Arc<dyn Outbound>, String) {
        match self.mode() {
            Mode::Direct => (self.outbounds["DIRECT"].clone(), "MODE-DIRECT".into()),
            Mode::Global => (self.outbounds[GLOBAL].clone(), "MODE-GLOBAL".into()),
            Mode::Rule => {
                let decision = self.router.route(target, &*self.dns).await;
                (self.outbounds[decision.target].clone(), decision.rule)
            }
        }
    }

    /// Route a new UDP flow by its first packet's `target`.
    pub async fn connect_udp(&self, source: SocketAddr, inbound: &str, target: &Address) -> io::Result<UdpFlow> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (outbound, rule) = self.route(target).await;
        let chain = outbound.resolve_chain();
        let via = chain.join(" -> ");
        match outbound.connect_udp(target).await {
            Ok(session) => {
                tracing::info!(id, %source, inbound, %target, rule = %rule, via = %via, "udp opened");
                let guard = self.tracker.register(NewConn {
                    id,
                    network: "udp",
                    inbound: inbound.into(),
                    source,
                    target: target.clone(),
                    rule,
                    chain,
                });
                let info = guard.info.clone();
                Ok(UdpFlow { id, session: Arc::new(CountingUdp::new(session, guard)), info })
            }
            Err(e) => {
                tracing::info!(id, %source, inbound, %target, rule = %rule, via = %via, "udp refused: {e}");
                Err(e)
            }
        }
    }

    /// Route `target` and open the outbound connection.
    pub async fn connect(&self, source: SocketAddr, inbound: &str, target: &Address) -> io::Result<Connection> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (outbound, rule) = self.route(target).await;
        let chain = outbound.resolve_chain();
        let via = chain.join(" -> ");
        match outbound.connect_tcp(target).await {
            Ok(stream) => {
                tracing::info!(id, %source, inbound, %target, rule = %rule, via = %via, "tcp connected");
                let guard = self.tracker.register(NewConn {
                    id,
                    network: "tcp",
                    inbound: inbound.into(),
                    source,
                    target: target.clone(),
                    rule,
                    chain,
                });
                let info = guard.info.clone();
                Ok(Connection { id, stream: Box::new(CountingStream::new(stream, guard)), info })
            }
            Err(e) => {
                tracing::warn!(id, %source, inbound, %target, rule = %rule, via = %via, "tcp failed: {e}");
                Err(e)
            }
        }
    }

    /// Latency of `url` through outbound `name`: time until the first byte of
    /// the HTTP response (TCP + TLS + request), like Clash's delay test.
    pub async fn url_test(&self, name: &str, url: &str, timeout: Duration) -> io::Result<Duration> {
        let outbound = self
            .outbounds
            .get(name)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no outbound `{name}`")))?;
        let (tls, host, port, path) = parse_http_url(url)?;
        let start = Instant::now();
        let fut = async {
            let stream = outbound.connect_tcp(&Address::domain(&host, port)).await?;
            let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: testv\r\nConnection: close\r\n\r\n");
            if tls {
                let name = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let mut s = tokio_rustls::TlsConnector::from(crate::dns::upstream::default_tls_config())
                    .connect(name, stream)
                    .await?;
                first_byte(&mut s, &req).await
            } else {
                let mut s = stream;
                first_byte(&mut s, &req).await
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(())) => Ok(start.elapsed()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "delay test timed out")),
        }
    }
}

async fn first_byte<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: &str) -> io::Result<()> {
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut b = [0u8; 1];
    if s.read(&mut b).await? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed without a response"));
    }
    Ok(())
}

/// `http(s)://host[:port][/path]` → (tls, host, port, path).
fn parse_http_url(url: &str) -> io::Result<(bool, String, u16, String)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("unsupported url `{url}`"));
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse().map_err(|_| bad())?),
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return Err(bad());
    }
    Ok((tls, host.to_string(), port, path.to_string()))
}

pub struct UdpFlow {
    pub id: u64,
    pub session: BoxUdp,
    pub info: Arc<ConnInfo>,
}

pub struct Connection {
    pub id: u64,
    pub stream: BoxStream,
    pub info: Arc<ConnInfo>,
}

impl Connection {
    /// Pump bytes both ways until either side closes or the connection is
    /// closed through the control API.
    pub async fn relay<S: AsyncRead + AsyncWrite + Unpin>(mut self, client: &mut S) {
        let info = self.info.clone();
        tokio::select! {
            r = copy_bidirectional(client, &mut self.stream) => match r {
                Ok((up, down)) => tracing::debug!(id = self.id, up, down, "closed"),
                Err(e) => tracing::debug!(id = self.id, "closed with error: {e}"),
            },
            _ = info.closed() => tracing::debug!(id = self.id, "closed by api"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            parse_http_url("http://www.gstatic.com/generate_204").unwrap(),
            (false, "www.gstatic.com".into(), 80, "/generate_204".into())
        );
        assert_eq!(
            parse_http_url("https://cp.cloudflare.com").unwrap(),
            (true, "cp.cloudflare.com".into(), 443, "/".into())
        );
        assert_eq!(parse_http_url("http://127.0.0.1:8080/x").unwrap(), (false, "127.0.0.1".into(), 8080, "/x".into()));
        assert!(parse_http_url("ftp://x").is_err());
    }

    #[test]
    fn modes() {
        assert_eq!(Mode::parse("Global"), Some(Mode::Global));
        assert_eq!(Mode::parse("nope"), None);
    }
}
