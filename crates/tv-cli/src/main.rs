use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tv_config::{Config, Node, Validated};
use tv_core::{Dns, Engine, Outbound};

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
            tv_core::net::set_interface(cfg.config.general.interface.clone());
            let dns = Dns::new(&cfg)?;
            let engine = Arc::new(Engine::build(&cfg, dns.clone(), build_nodes(&cfg, &dns)?)?);

            let Some(mixed) = &cfg.config.general.mixed else {
                anyhow::bail!("no inbound configured (set general.mixed.port)");
            };
            let listener = TcpListener::bind((mixed.listen, mixed.port))
                .await
                .with_context(|| format!("binding mixed inbound {}:{}", mixed.listen, mixed.port))?;
            tokio::select! {
                r = tv_core::inbound::mixed::serve(listener, engine) => r.context("mixed inbound")?,
                _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
            }
            Ok(())
        }
    }
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();
}
