//! TUN setup for running the core from the command line (as root).
//! The macOS app does this through the Network Extension instead.

use std::process::Command;

use anyhow::{Context, Result, bail};
use runnet_config::Tun;
use runnet_core::tun::device::TunDevice;

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("running {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Interface of the current default route, used to bind outgoing sockets so
/// they bypass the TUN routes we are about to install.
pub fn default_interface() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let out = run("ip", &["route", "show", "default"])?;
        let mut words = out.split_whitespace();
        while let Some(w) = words.next() {
            if w == "dev" {
                return words.next().map(str::to_string).context("no device in default route");
            }
        }
        bail!("no default route found")
    }
    #[cfg(target_vendor = "apple")]
    {
        let out = run("route", &["-n", "get", "default"])?;
        out.lines()
            .find_map(|l| l.trim().strip_prefix("interface:").map(|s| s.trim().to_string()))
            .context("no interface in default route")
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    bail!("default interface detection is not supported on this platform")
}

/// Creates and configures the TUN. Routes disappear with the interface when
/// the process exits.
pub fn setup(cfg: &Tun, fake_ip: Option<ipnet::Ipv4Net>) -> Result<TunDevice> {
    let addr = cfg.address;
    #[cfg(target_os = "linux")]
    {
        const NAME: &str = "tv0";
        let dev = runnet_core::tun::device::create_linux(NAME, cfg.mtu).context("creating tun (are you root?)")?;
        run("ip", &["addr", "add", &addr.to_string(), "dev", NAME])?;
        run("ip", &["link", "set", NAME, "mtu", &cfg.mtu.to_string(), "up"])?;
        let mut routes: Vec<String> = Vec::new();
        if let Some(f) = fake_ip {
            routes.push(f.to_string());
        }
        if cfg.auto_route {
            routes.extend(["0.0.0.0/1".into(), "128.0.0.0/1".into()]);
        }
        for r in &routes {
            run("ip", &["route", "add", r, "dev", NAME])?;
        }
        tracing::info!("tun {NAME} {addr}, routes: {}", routes.join(", "));
        Ok(dev)
    }
    #[cfg(target_vendor = "apple")]
    {
        let (dev, name) = runnet_core::tun::device::create_utun(cfg.mtu).context("creating utun (are you root?)")?;
        // Point-to-point: local = tun address, peer = the DNS address.
        run(
            "ifconfig",
            &[
                &name,
                "inet",
                &addr.addr().to_string(),
                &cfg.dns.to_string(),
                "netmask",
                &addr.netmask().to_string(),
                "mtu",
                &cfg.mtu.to_string(),
                "up",
            ],
        )?;
        let mut routes: Vec<String> = Vec::new();
        if let Some(f) = fake_ip {
            routes.push(f.to_string());
        }
        if cfg.auto_route {
            routes.extend(["0.0.0.0/1".into(), "128.0.0.0/1".into()]);
        }
        for r in &routes {
            run("route", &["-q", "-n", "add", "-net", r, "-interface", &name])?;
        }
        tracing::info!(
            "tun {name} {addr}, routes: {}. Set your DNS server to {} to use fake-ip for all apps.",
            routes.join(", "),
            cfg.dns
        );
        Ok(dev)
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = (addr, fake_ip);
        bail!("tun is not supported on this platform")
    }
}
