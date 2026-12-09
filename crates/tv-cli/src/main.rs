use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tv_config::{Config, Validated};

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
            tv_runtime::build_engine(&cfg)?;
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
            let dir = config.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
            run(cfg, dir.to_path_buf()).await
        }
    }
}

async fn run(cfg: Validated, config_dir: PathBuf) -> Result<()> {
    #[allow(unused_mut)]
    let mut opts = tv_runtime::StartOptions { data_dir: Some(config_dir), ..Default::default() };
    #[cfg(unix)]
    if let Some(tun) = &cfg.config.tun {
        if cfg.config.general.interface.is_none() && tun.auto_route {
            opts.interface =
                Some(tun_setup::default_interface().context("detecting the default interface for tun auto-route")?);
        }
        let fake = cfg.config.dns.fake_ip.as_ref().map(|f| f.range);
        opts.tun = Some(tun_setup::setup(tun, fake)?);
    }
    let mut running = tv_runtime::start(&cfg, opts).await?;
    tokio::select! {
        r = running.wait() => r?,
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
