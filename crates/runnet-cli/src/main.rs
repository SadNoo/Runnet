use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use runnet_config::{Config, Validated};

#[cfg(unix)]
mod tun_setup;

#[derive(Parser)]
#[command(name = "runnet", version, about = "Runnet proxy core")]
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
    /// Convert between runnet, Clash / mihomo, Surge, sing-box and share links.
    ///
    /// The input format is detected unless given. What cannot be carried
    /// over is listed on stderr.
    Convert {
        /// Input file (`-` for stdin).
        #[arg(short, long, default_value = "-")]
        input: PathBuf,
        /// Output file (stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// runnet, clash, surge, sing-box or links.
        #[arg(long)]
        from: Option<runnet_convert::Format>,
        /// runnet, clash, surge, sing-box or links.
        #[arg(long, default_value = "runnet")]
        to: runnet_convert::Format,
        /// Keep this config's settings (tun, dns, api...) and take only
        /// nodes, groups, rules and rule sets from the input. Implies --to runnet.
        #[arg(long)]
        merge_into: Option<PathBuf>,
    },
    /// Print a rule set (text, Clash YAML or sing-box `.srs`) as classical
    /// rule lines, to check what runnet will match.
    RuleSet {
        /// Rule set file.
        file: PathBuf,
        /// How text lines are read: classical, domain or ipcidr.
        #[arg(long, default_value = "classical")]
        behavior: String,
    },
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
            println!("{}", serde_json::to_string_pretty(&runnet_config::json_schema())?);
            Ok(())
        }
        Cmd::RuleSet { file, behavior } => {
            let behavior: runnet_config::Behavior = serde_yaml_ng::from_str(&behavior)
                .with_context(|| format!("unknown behavior `{behavior}` (classical, domain or ipcidr)"))?;
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let set = runnet_core::ruleset::RuleSetData::load(&bytes, behavior).map_err(anyhow::Error::msg)?;
            for line in set.to_lines() {
                println!("{line}");
            }
            if set.skipped > 0 {
                eprintln!("skipped {} unsupported rule(s)", set.skipped);
            }
            Ok(())
        }
        Cmd::Convert { input, output, from, to, merge_into } => {
            convert(&input, output.as_deref(), from, to, merge_into.as_deref())
        }
        Cmd::Check { config } => {
            let cfg = load(&config)?;
            runnet_runtime::build_engine(&cfg)?;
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

fn convert(
    input: &std::path::Path,
    output: Option<&std::path::Path>,
    from: Option<runnet_convert::Format>,
    to: runnet_convert::Format,
    merge_into: Option<&std::path::Path>,
) -> Result<()> {
    use std::io::Read;
    let text = if input.as_os_str() == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        std::fs::read_to_string(input).with_context(|| format!("reading {}", input.display()))?
    };
    let out = match merge_into {
        Some(base) => {
            let base = std::fs::read_to_string(base).with_context(|| format!("reading {}", base.display()))?;
            runnet_convert::merge_into(&text, from, &base)
        }
        None => runnet_convert::convert(&text, from, to),
    }
    .context("conversion failed")?;
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    match output {
        Some(p) => std::fs::write(p, &out.value).with_context(|| format!("writing {}", p.display()))?,
        None => print!("{}", out.value),
    }
    Ok(())
}

async fn run(cfg: Validated, config_dir: PathBuf) -> Result<()> {
    #[allow(unused_mut)]
    let mut opts = runnet_runtime::StartOptions { data_dir: Some(config_dir), ..Default::default() };
    #[cfg(unix)]
    if let Some(tun) = &cfg.config.tun {
        if cfg.config.general.interface.is_none() && tun.auto_route {
            opts.interface =
                Some(tun_setup::default_interface().context("detecting the default interface for tun auto-route")?);
        }
        let fake = cfg.config.dns.fake_ip.as_ref().map(|f| f.range);
        opts.tun = Some(tun_setup::setup(tun, fake)?);
    }
    let mut running = runnet_runtime::start(&cfg, opts).await?;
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
        .with(runnet_core::logs::layer())
        .init();
}
