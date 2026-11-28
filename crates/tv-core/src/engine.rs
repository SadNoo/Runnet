use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tv_config::{Group, Validated};

use crate::address::Address;
use crate::dns::Dns;
use crate::group::Selector;
use crate::outbound::{BoxStream, Direct, Outbound, Reject};
use crate::router::Router;
use crate::udp::BoxUdp;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("no outbound implementation for node `{0}`")]
    MissingNode(String),
}

/// Routing engine shared by all inbounds.
pub struct Engine {
    router: Router,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    selectors: HashMap<String, Arc<Selector>>,
    dns: Arc<Dns>,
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
        outbounds.insert("DIRECT".into(), Arc::new(Direct::new(dns.clone())));
        outbounds.insert("REJECT".into(), Arc::new(Reject));
        for node in &cfg.config.nodes {
            let ob = nodes.remove(node.name()).ok_or_else(|| BuildError::MissingNode(node.name().into()))?;
            outbounds.insert(node.name().into(), ob);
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
        for name in groups.keys() {
            build_group(name, &groups, &mut outbounds, &mut selectors);
        }

        Ok(Self { router: Router::new(cfg.rules.clone()), outbounds, selectors, dns, next_id: AtomicU64::new(1) })
    }

    pub fn dns(&self) -> &Arc<Dns> {
        &self.dns
    }

    pub fn selector(&self, name: &str) -> Option<&Arc<Selector>> {
        self.selectors.get(name)
    }

    /// Route a new UDP flow by its first packet's `target`.
    pub async fn connect_udp(&self, source: SocketAddr, inbound: &str, target: &Address) -> io::Result<UdpFlow> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let decision = self.router.route(target, &*self.dns).await;
        let outbound = self.outbounds[decision.target].clone();
        let chain = outbound.resolve_chain().join(" -> ");
        match outbound.connect_udp(target).await {
            Ok(session) => {
                tracing::info!(id, %source, inbound, %target, rule = %decision.rule, via = %chain, "udp opened");
                Ok(UdpFlow { id, session })
            }
            Err(e) => {
                tracing::info!(id, %source, inbound, %target, rule = %decision.rule, via = %chain, "udp refused: {e}");
                Err(e)
            }
        }
    }

    /// Route `target` and open the outbound connection.
    pub async fn connect(&self, source: SocketAddr, inbound: &str, target: &Address) -> io::Result<Connection> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let decision = self.router.route(target, &*self.dns).await;
        let outbound = self.outbounds[decision.target].clone();
        let chain = outbound.resolve_chain().join(" -> ");
        match outbound.connect_tcp(target).await {
            Ok(stream) => {
                tracing::info!(id, %source, inbound, %target, rule = %decision.rule, via = %chain, "tcp connected");
                Ok(Connection { id, stream })
            }
            Err(e) => {
                tracing::warn!(id, %source, inbound, %target, rule = %decision.rule, via = %chain, "tcp failed: {e}");
                Err(e)
            }
        }
    }
}

pub struct UdpFlow {
    pub id: u64,
    pub session: BoxUdp,
}

pub struct Connection {
    pub id: u64,
    pub stream: BoxStream,
}

impl Connection {
    /// Pump bytes both ways until either side closes.
    pub async fn relay<S: AsyncRead + AsyncWrite + Unpin>(mut self, client: &mut S) {
        match copy_bidirectional(client, &mut self.stream).await {
            Ok((up, down)) => tracing::debug!(id = self.id, up, down, "closed"),
            Err(e) => tracing::debug!(id = self.id, "closed with error: {e}"),
        }
    }
}
