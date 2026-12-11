use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use runnet_config::{Group, TAILSCALE, Validated};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};

use crate::address::Address;
use crate::dns::Dns;
use crate::group::{DelayHistory, Selector, Strategy, TestSettings, TestedGroup};
use crate::outbound::{BoxStream, Direct, Outbound, Reject};
use crate::process::Network;
use crate::providers::Providers;
use crate::router::{Router, Source};
use crate::stats::{ConnInfo, CountingStream, CountingUdp, NewConn, Tracker};
use crate::tailnet::Tailnet;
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
    tested: Vec<Arc<TestedGroup>>,
    history: Arc<DelayHistory>,
    dns: Arc<Dns>,
    mode: RwLock<Mode>,
    tracker: Arc<Tracker>,
    sniff: runnet_config::Sniff,
    providers: Arc<Providers>,
    next_id: AtomicU64,
    tailnet: std::sync::OnceLock<Arc<dyn Tailnet>>,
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
        if cfg.config.tailscale_enabled() {
            let ts = nodes.remove(TAILSCALE).unwrap_or_else(|| Arc::new(crate::tailnet::Unavailable));
            outbounds.insert(TAILSCALE.into(), ts);
            names.push(TAILSCALE.into());
        }
        for node in &cfg.config.nodes {
            let ob = nodes.remove(node.name()).ok_or_else(|| BuildError::MissingNode(node.name().into()))?;
            outbounds.insert(node.name().into(), ob);
            names.push(node.name().into());
        }

        // Groups may reference other groups; validation guarantees no cycles,
        // so a depth-first build terminates.
        let groups: HashMap<&str, &Group> = cfg.config.groups.iter().map(|g| (g.name(), g)).collect();
        struct Ctx<'a> {
            groups: HashMap<&'a str, &'a Group>,
            outbounds: HashMap<String, Arc<dyn Outbound>>,
            selectors: HashMap<String, Arc<Selector>>,
            tested: Vec<Arc<TestedGroup>>,
            history: Arc<DelayHistory>,
        }
        fn build_group(name: &str, cx: &mut Ctx<'_>) -> Arc<dyn Outbound> {
            if let Some(ob) = cx.outbounds.get(name) {
                return ob.clone();
            }
            let group = cx.groups[name];
            let members = group.members().iter().map(|m| build_group(m, cx)).collect();
            let ob: Arc<dyn Outbound> = match group {
                Group::Select(_) => {
                    let sel = Arc::new(Selector::new(name.to_string(), members));
                    cx.selectors.insert(name.to_string(), sel.clone());
                    sel
                }
                Group::UrlTest(t) | Group::Fallback(t) => {
                    let strategy = match group {
                        Group::UrlTest(_) => Strategy::UrlTest { tolerance: Duration::from_millis(t.tolerance) },
                        _ => Strategy::Fallback,
                    };
                    let settings = TestSettings {
                        url: t.url.clone(),
                        interval: Duration::from_secs(t.interval),
                        timeout: Duration::from_millis(t.timeout),
                    };
                    let g =
                        Arc::new(TestedGroup::new(name.to_string(), members, strategy, settings, cx.history.clone()));
                    cx.tested.push(g.clone());
                    g
                }
            };
            cx.outbounds.insert(name.to_string(), ob.clone());
            ob
        }
        let mut cx = Ctx {
            groups,
            outbounds,
            selectors: HashMap::new(),
            tested: Vec::new(),
            history: Arc::new(DelayHistory::default()),
        };
        for g in &cfg.config.groups {
            build_group(g.name(), &mut cx);
            names.push(g.name().into());
        }
        let Ctx { mut outbounds, mut selectors, tested, history, .. } = cx;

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

        let providers = Arc::new(Providers::new(cfg));
        Ok(Self {
            router: Router::with_providers(cfg.rules.clone(), Some(providers.clone())),
            providers,
            outbounds,
            names,
            selectors,
            tested,
            history,
            dns,
            mode: RwLock::new(Mode::Rule),
            tracker: Arc::new(Tracker::default()),
            sniff: cfg.config.sniff.clone(),
            next_id: AtomicU64::new(1),
            tailnet: std::sync::OnceLock::new(),
        })
    }

    /// Attach the running Tailscale node (once): tailnet traffic then goes
    /// to `TAILSCALE` in every mode.
    pub fn set_tailnet(&self, t: Arc<dyn Tailnet>) {
        let _ = self.tailnet.set(t);
    }

    pub fn tailnet(&self) -> Option<&Arc<dyn Tailnet>> {
        self.tailnet.get()
    }

    pub fn dns(&self) -> &Arc<Dns> {
        &self.dns
    }

    pub fn providers(&self) -> &Arc<Providers> {
        &self.providers
    }

    pub fn sniff_config(&self) -> &runnet_config::Sniff {
        &self.sniff
    }

    pub fn history(&self) -> &Arc<DelayHistory> {
        &self.history
    }

    /// Start background health checks of url-test / fallback groups.
    /// Must be called inside a tokio runtime; tasks stop with the runtime.
    pub fn start_health_checks(&self) {
        for g in &self.tested {
            tokio::spawn(g.clone().run());
        }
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

    /// Which outbound `target` goes to, and the rule that decided it.
    pub async fn route(&self, target: &Address) -> (Arc<dyn Outbound>, String) {
        let (o, rule, _) = self.route_from(target, None).await;
        (o, rule)
    }

    /// Like [`Engine::route`] with the connection's source (for process
    /// rules); also returns the owning process if one was looked up.
    pub async fn route_from(
        &self,
        target: &Address,
        source: Option<Source>,
    ) -> (Arc<dyn Outbound>, String, Option<String>) {
        if let Some(t) = self.tailnet.get()
            && t.owns(target)
            && let Some(ob) = self.outbounds.get(TAILSCALE)
        {
            return (ob.clone(), "TAILNET".into(), None);
        }
        match self.mode() {
            Mode::Direct => (self.outbounds["DIRECT"].clone(), "MODE-DIRECT".into(), None),
            Mode::Global => (self.outbounds[GLOBAL].clone(), "MODE-GLOBAL".into(), None),
            Mode::Rule => {
                let d = self.router.route_from(target, source, &*self.dns).await;
                (self.outbounds[d.target].clone(), d.rule, d.process)
            }
        }
    }

    /// Route a new UDP flow by its first packet's `target`.
    pub async fn connect_udp(&self, source: SocketAddr, inbound: &str, target: &Address) -> io::Result<UdpFlow> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let src = Source { addr: source, network: Network::Udp };
        let (outbound, rule, process) = self.route_from(target, Some(src)).await;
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
                    process,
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
        self.connect_routed(source, inbound, target, target).await
    }

    /// Route by `route` (e.g. a sniffed domain) but connect to `dial`.
    pub async fn connect_routed(
        &self,
        source: SocketAddr,
        inbound: &str,
        route: &Address,
        dial: &Address,
    ) -> io::Result<Connection> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let src = Source { addr: source, network: Network::Tcp };
        let (outbound, rule, process) = self.route_from(route, Some(src)).await;
        let chain = outbound.resolve_chain();
        let via = chain.join(" -> ");
        let target = route;
        match outbound.connect_tcp(dial).await {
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
                    process,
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

    /// Latency of `url` through outbound `name` (recorded in the delay history).
    pub async fn url_test(&self, name: &str, url: &str, timeout: Duration) -> io::Result<Duration> {
        let outbound = self
            .outbounds
            .get(name)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no outbound `{name}`")))?;
        let r = crate::probe::url_test(&*outbound, url, timeout).await;
        self.history.record(name, r.as_ref().ok().copied());
        r
    }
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
    fn modes() {
        assert_eq!(Mode::parse("Global"), Some(Mode::Global));
        assert_eq!(Mode::parse("nope"), None);
    }
}
