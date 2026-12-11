//! Starts a complete core from a validated config: nodes, engine, inbounds,
//! control API. Shared by the CLI and the Network Extension (via runnet-ffi).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use runnet_config::{Node, Validated};
use runnet_core::{Dns, Engine, Outbound};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

/// Protocol implementation for every node in the config.
pub fn build_nodes(cfg: &Validated, dns: &Arc<Dns>) -> Result<HashMap<String, Arc<dyn Outbound>>> {
    let mut nodes: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    for node in &cfg.config.nodes {
        let ob: Arc<dyn Outbound> = match node {
            Node::Ss(n) => Arc::new(runnet_proto_ss::SsOutbound::new(n, dns.clone())?),
            Node::Mieru(n) => Arc::new(runnet_proto_mieru::MieruOutbound::new(n, dns.clone())),
            Node::Vless(n) => Arc::new(runnet_proto_vless::VlessOutbound::new(n, dns.clone())?),
            Node::Anytls(n) => Arc::new(runnet_proto_anytls::AnytlsOutbound::new(n, dns.clone())?),
            Node::Hysteria2(n) => Arc::new(runnet_proto_hysteria2::Hysteria2Outbound::new(n, dns.clone())?),
        };
        nodes.insert(node.name().to_string(), ob);
    }
    Ok(nodes)
}

/// Builds everything without opening sockets (used by `runnet check`).
pub fn build_engine(cfg: &Validated) -> Result<Arc<Engine>> {
    let dns = Dns::new(cfg)?;
    let nodes = build_nodes(cfg, &dns)?;
    Ok(Arc::new(Engine::build(cfg, dns, nodes)?))
}

#[derive(Default)]
pub struct StartOptions {
    /// Already configured TUN device; required for TUN mode.
    #[cfg(unix)]
    pub tun: Option<runnet_core::tun::device::TunDevice>,
    /// Interface for outgoing sockets (overrides `general.interface`).
    pub interface: Option<String>,
    /// Base directory for caches and relative paths, used when the config
    /// has no `general.data-dir` (CLI: the config file's directory).
    pub data_dir: Option<std::path::PathBuf>,
}

pub struct Running {
    pub engine: Arc<Engine>,
    tasks: JoinSet<Result<()>>,
    #[cfg(feature = "tailscale")]
    tailscale: Option<Arc<runnet_tailscale::Tailscale>>,
}

impl Running {
    /// Waits until a service stops; returns its error (services only stop on errors).
    pub async fn wait(&mut self) -> Result<()> {
        match self.tasks.join_next().await {
            Some(r) => r?,
            None => Ok(()),
        }
    }

    pub fn shutdown(mut self) {
        self.tasks.abort_all();
        #[cfg(feature = "tailscale")]
        if let Some(ts) = self.tailscale.take() {
            ts.stop();
        }
    }
}

/// Binds all inbounds and the API. Errors such as an occupied port are
/// returned here, before anything runs.
pub async fn start(cfg: &Validated, opts: StartOptions) -> Result<Running> {
    runnet_core::net::set_interface(opts.interface.or_else(|| cfg.config.general.interface.clone()));
    let base = opts.data_dir.clone().unwrap_or_else(|| std::path::PathBuf::from("."));
    let data_dir = match &cfg.config.general.data_dir {
        Some(d) => base.join(d), // absolute paths replace `base`
        None => base,
    };
    let dns = Dns::new(cfg)?;
    #[allow(unused_mut)]
    let mut nodes = build_nodes(cfg, &dns)?;
    #[cfg(feature = "tailscale")]
    let tailscale = match cfg.config.tailscale.as_ref().filter(|t| t.enabled) {
        Some(t) => {
            let ts = runnet_tailscale::Tailscale::start(t, &data_dir).await.context("starting tailscale")?;
            nodes.insert(runnet_config::TAILSCALE.into(), ts.outbound());
            Some(ts)
        }
        None => None,
    };
    #[cfg(not(feature = "tailscale"))]
    if cfg.config.tailscale_enabled() {
        tracing::warn!("this build has no Tailscale support; `tailscale:` is ignored");
    }
    let engine = Arc::new(Engine::build(cfg, dns, nodes)?);
    #[cfg(feature = "tailscale")]
    if let Some(ts) = &tailscale {
        engine.set_tailnet(ts.clone());
    }
    engine.start_health_checks();
    runnet_core::providers::start(&engine, cfg, &data_dir);
    let mut tasks = JoinSet::new();

    if let Some(mixed) = &cfg.config.general.mixed {
        let listener = TcpListener::bind((mixed.listen, mixed.port))
            .await
            .with_context(|| format!("binding mixed inbound {}:{}", mixed.listen, mixed.port))?;
        let engine = engine.clone();
        tasks.spawn(async move { runnet_core::inbound::mixed::serve(listener, engine).await.context("mixed inbound") });
    }

    #[cfg(unix)]
    match (&cfg.config.tun, opts.tun) {
        (Some(tun), Some(device)) => {
            let (tun, engine) = (tun.clone(), engine.clone());
            tasks.spawn(async move { runnet_core::tun::serve(device, tun, engine).await.context("tun inbound") });
        }
        (Some(_), None) => anyhow::bail!("config enables tun but no tun device was provided"),
        _ => {}
    }

    if tasks.is_empty() {
        anyhow::bail!("no inbound configured (set general.mixed or tun)");
    }

    if let Some(api) = cfg.config.api.clone() {
        let listener =
            TcpListener::bind(api.listen).await.with_context(|| format!("binding control api {}", api.listen))?;
        let engine = engine.clone();
        let mixed_port = cfg.config.general.mixed.as_ref().map_or(0, |m| m.port);
        let rules = cfg.rules.clone();
        tasks.spawn(async move {
            runnet_core::api::serve_on(listener, api.secret, engine, mixed_port, &rules).await.context("control api")
        });
    }

    Ok(Running {
        engine,
        tasks,
        #[cfg(feature = "tailscale")]
        tailscale,
    })
}
