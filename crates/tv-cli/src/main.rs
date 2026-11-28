use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tv_config::{Config, Node, Validated};
use tv_core::{Dns, Engine, Outbound};

#[cfg(unix)]
mod tun_setup;

#[derive(Parser)]
#[command(name = "tv", version, about = "testv proxy core")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the proxy core.
    Run {
        #[arg(short, long, default_value = "config.yaml")]
        config: PathBuf,
    },
    /// Validate a config file and exit.
    Check {
        #[arg(short, long, default_value = "config.yaml")]
        config: PathBuf,
    },
    /// Print the JSON Schema of the config file.
    Schema,
}

fn load(path: &PathBuf) -> Result<Validated> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Config::from_yaml(&text).with_context(|| format!("invalid config {}", path.display()))
}

fn build_nodes(cfg: &Validated, dns: &Arc<Dns>) -> Result<HashMap<String, Arc<dyn Outbound>>> {
    let mut nodes: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    for node in &cfg.config.nodes {
        let ob: Arc<dyn Outbound> = match node {
            Node::Ss(n) => Arc::new(tv_proto_ss::SsOutbound::new(n, dns.clone())?),
        };
        nodes.insert(node.name().to_string(), ob);
    }
    Ok(nodes)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Schema => {
            println!("{}", serde_json::to_string_pretty(&tv_config::json_schema())?);
            Ok(())
        }
        Cmd::Check { config } => {
            let cfg = load(&config)?;
            build_nodes(&cfg, &Dns::new(&cfg)?)?;
            println!(
                "ok: {} nodes, {} groups, {} rules",
                cfg.config.nodes.len(),
                cfg.config.groups.len(),
                cfg.rules.len()
            );
            Ok(())
        }
        Cmd::Run { config } => {
            let cfg = load(&config)?;
            init_logging(&cfg.config.general.log_level);
            run(cfg).await
        }
    }
}

async fn run(cfg: Validated) -> Result<()> {
    let mut interface = cfg.config.general.interface.clone();
    #[cfg(unix)]
    if interface.is_none() && cfg.config.tun.as_ref().is_some_and(|t| t.auto_route) {
        interface = Some(tun_setup::default_interface().context("detecting the default interface for tun auto-route")?);
    }
    tv_core::net::set_interface(interface);

    let dns = Dns::new(&cfg)?;
    let engine = Arc::new(Engine::build(&cfg, dns.clone(), build_nodes(&cfg, &dns)?)?);
    let mut tasks = tokio::task::JoinSet::new();

    if let Some(mixed) = &cfg.config.general.mixed {
        let listener = TcpListener::bind((mixed.listen, mixed.port))
            .await
            .with_context(|| format!("binding mixed inbound {}:{}", mixed.listen, mixed.port))?;
        let engine = engine.clone();
        tasks.spawn(async move { tv_core::inbound::mixed::serve(listener, engine).await.context("mixed inbound") });
    }

    #[cfg(unix)]
    if let Some(tun) = &cfg.config.tun {
        let fake = cfg.config.dns.fake_ip.as_ref().map(|f| f.range);
        let device = tun_setup::setup(tun, fake)?;
        let (tun, engine) = (tun.clone(), engine.clone());
        tasks.spawn(async move { tv_core::tun::serve(device, tun, engine).await.context("tun inbound") });
    }

    if tasks.is_empty() {
        anyhow::bail!("no inbound configured (set general.mixed or tun)");
    }

    if let Some(api) = cfg.config.api.clone() {
        let engine = engine.clone();
        let mixed_port = cfg.config.general.mixed.as_ref().map_or(0, |m| m.port);
        let rules = cfg.rules.clone();
        tasks.spawn(async move { tv_core::api::serve(api, engine, mixed_port, &rules).await.context("control api") });
    }
    tokio::select! {
        Some(r) = tasks.join_next() => r??,
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}

fn init_logging(level: &str) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(tv_core::logs::layer())
        .init();
}
