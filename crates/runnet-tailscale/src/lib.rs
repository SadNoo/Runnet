//! Built-in Tailscale node: a userspace tailnet device (tailscale.com/tsnet,
//! see `go/bridge.go`) that the core uses as the `TAILSCALE` outbound.
//!
//! Sign-in is automatic after the first time: with `auth-key` the node
//! registers by itself; otherwise the app opens the browser sign-in once and
//! the login is kept in the state directory for later starts.

use std::ffi::{CStr, CString, c_char, c_int};
use std::io;
use std::net::IpAddr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use runnet_config::TAILSCALE;
use runnet_core::outbound::{BoxStream, Outbound};
use runnet_core::tailnet::{Tailnet, is_tailnet_ip};
use runnet_core::udp::BoxUdp;
use runnet_core::{Address, UdpSession};
use serde_json::{Value, json};
use tokio::net::{UnixDatagram, UnixStream};

mod ffi {
    use std::ffi::{c_char, c_int};
    pub type LogFn = extern "C" fn(level: c_int, msg: *const c_char);
    unsafe extern "C" {
        pub fn runnet_ts_set_logger(f: LogFn);
        pub fn runnet_ts_start(cfg_json: *mut c_char) -> *mut c_char;
        pub fn runnet_ts_stop();
        pub fn runnet_ts_status() -> *mut c_char;
        pub fn runnet_ts_login() -> *mut c_char;
        pub fn runnet_ts_logout() -> *mut c_char;
        pub fn runnet_ts_ping(ip: *mut c_char, timeout_ms: c_int) -> *mut c_char;
        pub fn runnet_ts_dial(
            network: *mut c_char,
            addr: *mut c_char,
            timeout_ms: c_int,
            err_out: *mut *mut c_char,
        ) -> c_int;
        pub fn runnet_ts_free(p: *mut c_char);
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

extern "C" fn log_line(level: c_int, msg: *const c_char) {
    if msg.is_null() {
        return;
    }
    let msg = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
    match level {
        0 => tracing::debug!(target: "tailscale", "{msg}"),
        1 => tracing::info!(target: "tailscale", "{msg}"),
        2 => tracing::warn!(target: "tailscale", "{msg}"),
        _ => tracing::error!(target: "tailscale", "{msg}"),
    }
}

/// Takes ownership of a C string from Go (NULL = none).
fn take(p: *mut c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { ffi::runnet_ts_free(p) };
    Some(s)
}

fn cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"))
}

fn go_err(msg: String) -> io::Error {
    let kind = if msg.contains("not running") || msg.contains("NeedsLogin") {
        io::ErrorKind::NotConnected
    } else if msg.contains("deadline") || msg.contains("timeout") {
        io::ErrorKind::TimedOut
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, format!("tailscale: {msg}"))
}

/// Runs a blocking Go call off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(io::Error::other)
}

/// What routing needs from the status, refreshed every few seconds.
#[derive(Default)]
struct Routing {
    magic_suffix: Option<String>,
    routes: Vec<IpNet>,
}

pub struct Tailscale {
    routing: RwLock<Routing>,
    accept_routes: bool,
}

impl Tailscale {
    /// Starts the node (does not wait for sign-in). `data_dir` holds the
    /// default state directory.
    pub async fn start(cfg: &runnet_config::Tailscale, data_dir: &Path) -> io::Result<Arc<Self>> {
        let state_dir = match &cfg.state_dir {
            Some(d) => data_dir.join(d),
            None => data_dir.join("tailscale"),
        };
        let hostname = cfg.hostname.clone().unwrap_or_else(default_hostname);
        let conf = json!({
            "dir": state_dir,
            "hostname": hostname,
            "auth_key": cfg.auth_key.clone().unwrap_or_default(),
            "control_url": cfg.control_url.clone().unwrap_or_default(),
            "ephemeral": cfg.ephemeral,
            "accept_routes": cfg.accept_routes,
            "exit_node": cfg.exit_node.clone().unwrap_or_default(),
            "debug": tracing::enabled!(target: "tailscale", tracing::Level::DEBUG),
        });
        let conf = cstring(&conf.to_string())?;
        tracing::info!("tailscale: starting as {hostname} (state in {})", state_dir.display());
        blocking(move || unsafe {
            ffi::runnet_ts_set_logger(log_line);
            take(ffi::runnet_ts_start(arg(&conf)))
        })
        .await?
        .map_or(Ok(()), |e| Err(go_err(e)))?;
        let ts = Arc::new(Self { routing: RwLock::default(), accept_routes: cfg.accept_routes });
        tokio::spawn(refresh(Arc::downgrade(&ts)));
        Ok(ts)
    }

    /// Stops the node; the saved login stays for the next start.
    pub fn stop(&self) {
        unsafe { ffi::runnet_ts_stop() };
    }

    pub fn outbound(self: &Arc<Self>) -> Arc<dyn Outbound> {
        Arc::new(TailscaleOutbound { _ts: self.clone() })
    }

    async fn status_value() -> Value {
        match blocking(|| take(unsafe { ffi::runnet_ts_status() })).await {
            Ok(Some(s)) => serde_json::from_str(&s).unwrap_or_else(|e| json!({ "error": e.to_string() })),
            Ok(None) => json!({ "error": "no status" }),
            Err(e) => json!({ "error": e.to_string() }),
        }
    }

    fn update_routing(&self, st: &Value) {
        let mut r = self.routing.write().unwrap();
        r.magic_suffix = st["magic_dns_suffix"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase());
        r.routes = if self.accept_routes {
            st["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str()?.parse::<IpNet>().ok())
                // An exit node's 0.0.0.0/0 and ::/0 are not subnet routes.
                .filter(|n| n.prefix_len() > 0)
                .collect()
        } else {
            Vec::new()
        };
    }
}

/// Keeps the routing view current while the node exists.
async fn refresh(ts: std::sync::Weak<Tailscale>) {
    let mut last_state = String::new();
    let mut pending = String::new();
    loop {
        let st = Tailscale::status_value().await;
        let Some(ts) = ts.upgrade() else { return };
        ts.update_routing(&st);
        let state = st["state"].as_str().unwrap_or_default().to_string();
        // Report a state once it holds for two polls (an auth key or a saved
        // login passes through NeedsLogin for a moment).
        if state == pending && state != last_state {
            match state.as_str() {
                "Running" => tracing::info!(
                    "tailscale: connected as {} ({})",
                    st["self"]["dns_name"].as_str().unwrap_or("?"),
                    st["self"]["ips"][0].as_str().unwrap_or("?")
                ),
                "NeedsLogin" => tracing::warn!("tailscale: sign-in needed (open the app's Tailnet page)"),
                "NeedsMachineAuth" => tracing::warn!("tailscale: waiting for an admin to approve this device"),
                _ => {}
            }
            last_state = state.clone();
        }
        pending = state;
        drop(ts);
        tokio::time::sleep(Duration::from_secs(if last_state == "Running" { 5 } else { 2 })).await;
    }
}

/// `runnet-<host name>`, as a DNS label.
fn default_hostname() -> String {
    let mut buf = [0u8; 256];
    let host = if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        String::new()
    };
    let label: String = host
        .split('.')
        .next()
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let label = label.trim_matches('-');
    if label.is_empty() { "runnet".into() } else { format!("runnet-{label}") }
}

#[async_trait]
impl Tailnet for Tailscale {
    fn owns(&self, target: &Address) -> bool {
        match target {
            Address::Ip(sa) => {
                is_tailnet_ip(sa.ip()) || self.routing.read().unwrap().routes.iter().any(|n| n.contains(&sa.ip()))
            }
            Address::Domain(host, _) => {
                host.ends_with(".ts.net")
                    || self
                        .routing
                        .read()
                        .unwrap()
                        .magic_suffix
                        .as_deref()
                        .is_some_and(|s| host == s || host.strip_suffix(s).is_some_and(|h| h.ends_with('.')))
            }
        }
    }

    async fn status(&self) -> Value {
        let st = Self::status_value().await;
        self.update_routing(&st);
        st
    }

    async fn login(&self) -> io::Result<()> {
        blocking(|| take(unsafe { ffi::runnet_ts_login() })).await?.map_or(Ok(()), |e| Err(go_err(e)))
    }

    async fn logout(&self) -> io::Result<()> {
        blocking(|| take(unsafe { ffi::runnet_ts_logout() })).await?.map_or(Ok(()), |e| Err(go_err(e)))
    }

    async fn ping(&self, ip: IpAddr) -> io::Result<Value> {
        let ip = cstring(&ip.to_string())?;
        let s = blocking(move || take(unsafe { ffi::runnet_ts_ping(arg(&ip), 5000) })).await?;
        let v: Value = serde_json::from_str(&s.unwrap_or_default()).map_err(io::Error::other)?;
        match v["error"].as_str() {
            Some(e) => Err(go_err(e.into())),
            None => Ok(v),
        }
    }
}

/// Pointer for a string argument Go only reads (it copies with C.GoString).
fn arg(s: &CString) -> *mut c_char {
    s.as_ptr().cast_mut()
}

/// Dials through the tailnet; returns the bridge socket's descriptor.
async fn dial(network: &'static str, target: &Address) -> io::Result<OwnedFd> {
    let addr = match target {
        Address::Ip(sa) => sa.to_string(),
        Address::Domain(h, p) => format!("{h}:{p}"),
    };
    let addr = cstring(&addr)?;
    let network = cstring(network)?;
    blocking(move || {
        let mut err: *mut c_char = std::ptr::null_mut();
        let fd = unsafe { ffi::runnet_ts_dial(arg(&network), arg(&addr), DIAL_TIMEOUT.as_millis() as c_int, &mut err) };
        if fd < 0 {
            Err(go_err(take(err).unwrap_or_else(|| "dial failed".into())))
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    })
    .await?
}

struct TailscaleOutbound {
    _ts: Arc<Tailscale>,
}

#[async_trait]
impl Outbound for TailscaleOutbound {
    fn name(&self) -> &str {
        TAILSCALE
    }

    fn kind(&self) -> &'static str {
        "Tailscale"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let fd = dial("tcp", target).await?;
        let s = std::os::unix::net::UnixStream::from(fd);
        s.set_nonblocking(true)?;
        Ok(Box::new(UnixStream::from_std(s)?))
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        let fd = dial("udp", target).await?;
        let s = std::os::unix::net::UnixDatagram::from(fd);
        s.set_nonblocking(true)?;
        Ok(Arc::new(TailnetUdp { sock: UnixDatagram::from_std(s)?, target: target.clone() }))
    }
}

/// One UDP flow to a fixed tailnet address (flows are per target).
struct TailnetUdp {
    sock: UnixDatagram,
    target: Address,
}

#[async_trait]
impl UdpSession for TailnetUdp {
    async fn send_to(&self, data: &[u8], _target: &Address) -> io::Result<()> {
        self.sock.send(data).await.map(|_| ())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let n = self.sock.recv(buf).await?;
        Ok((n, self.target.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_is_a_label() {
        let h = default_hostname();
        assert!(h.starts_with("runnet"));
        assert!(h.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
    }

    #[test]
    fn owns_tailnet_addresses() {
        let ts = Tailscale { routing: RwLock::default(), accept_routes: true };
        ts.update_routing(&json!({
            "magic_dns_suffix": "tail1234.ts.net",
            "routes": ["10.0.0.0/24", "0.0.0.0/0", "::/0"],
        }));
        let ip = |s: &str| Address::Ip(s.parse().unwrap());
        let dom = |s: &str| Address::Domain(s.into(), 22);
        assert!(ts.owns(&ip("100.88.4.21:22")));
        assert!(ts.owns(&ip("[fd7a:115c:a1e0::5]:22")));
        assert!(ts.owns(&ip("10.0.0.9:80")));
        assert!(!ts.owns(&ip("10.0.1.9:80")));
        assert!(!ts.owns(&ip("1.1.1.1:443")), "exit node default routes are not subnet routes");
        assert!(ts.owns(&dom("nas.tail1234.ts.net")));
        assert!(ts.owns(&dom("other.ts.net")));
        assert!(!ts.owns(&dom("example.com")));
    }
}
