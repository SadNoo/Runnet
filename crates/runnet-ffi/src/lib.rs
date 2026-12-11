//! C ABI for the Apple shells (Network Extension and app). See `runnet_ffi.h`.
//!
//! Strings in are NUL-terminated UTF-8. Strings out are allocated here and
//! must be released with `runnet_string_free`. No function panics across the FFI
//! boundary.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Once, RwLock};
use std::time::Duration;

use runnet_config::{Config, Validated};
use serde_json::json;
use tokio::runtime::Runtime;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

/// Opaque handle for a running core.
pub struct RunnetInstance {
    runtime: Option<Runtime>,
}

// ---------------------------------------------------------------- logging

/// `level`: 0 error, 1 warn, 2 info, 3 debug, 4 trace.
pub type RunnetLogCallback = extern "C" fn(ctx: *mut c_void, level: c_int, message: *const c_char);

struct Callback {
    f: RunnetLogCallback,
    ctx: usize,
}

static CALLBACK: RwLock<Option<Callback>> = RwLock::new(None);
static DATA_DIR: RwLock<Option<String>> = RwLock::new(None);
static MAX_LEVEL: AtomicU8 = AtomicU8::new(2);
static LOGGING: Once = Once::new();

fn level_num(l: &Level) -> u8 {
    match *l {
        Level::ERROR => 0,
        Level::WARN => 1,
        Level::INFO => 2,
        Level::DEBUG => 3,
        Level::TRACE => 4,
    }
}

fn parse_level(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "error" => 0,
        "warn" | "warning" => 1,
        "debug" => 3,
        "trace" => 4,
        _ => 2,
    }
}

struct CallbackLayer;

struct Msg(String);

impl tracing::field::Visit for Msg {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            self.0.push_str(&format!(" {}={value}", field.name()));
        }
    }
}

impl<S: Subscriber> Layer<S> for CallbackLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let level = level_num(event.metadata().level());
        if level > MAX_LEVEL.load(Ordering::Relaxed) {
            return;
        }
        let guard = CALLBACK.read().unwrap();
        let Some(cb) = guard.as_ref() else { return };
        let mut msg = Msg(String::new());
        event.record(&mut msg);
        if let Ok(c) = CString::new(msg.0.replace('\0', "")) {
            (cb.f)(cb.ctx as *mut c_void, level as c_int, c.as_ptr());
        }
    }
}

struct LevelFilter;

impl<S: Subscriber> Layer<S> for LevelFilter {
    fn enabled(&self, meta: &tracing::Metadata<'_>, _: Context<'_, S>) -> bool {
        level_num(meta.level()) <= MAX_LEVEL.load(Ordering::Relaxed)
    }
}

fn init_logging() {
    LOGGING.call_once(|| {
        let subscriber =
            tracing_subscriber::registry().with(LevelFilter).with(CallbackLayer).with(runnet_core::logs::layer());
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// Receive log lines (e.g. forward them to os_log). Call before `runnet_start`.
/// `callback` may be NULL to stop logging. `ctx` is passed back unchanged.
#[unsafe(no_mangle)]
pub extern "C" fn runnet_set_log_callback(callback: Option<RunnetLogCallback>, ctx: *mut c_void) {
    init_logging();
    *CALLBACK.write().unwrap() = callback.map(|f| Callback { f, ctx: ctx as usize });
}

// ---------------------------------------------------------------- helpers

unsafe fn str_arg<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller passes a NUL-terminated string valid for this call.
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn out_string(s: String) -> *mut c_char {
    CString::new(s.replace('\0', "")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Writes `msg` into the caller's buffer (truncated, always NUL-terminated).
unsafe fn write_err(buf: *mut c_char, len: usize, msg: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(len - 1);
    // SAFETY: caller guarantees `buf` has `len` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), n);
        *buf.add(n) = 0;
    }
}

fn parse(yaml: Option<&str>) -> anyhow::Result<Validated> {
    let yaml = yaml.ok_or_else(|| anyhow::anyhow!("config is not valid UTF-8 or NULL"))?;
    Ok(Config::from_yaml(yaml)?)
}

// ---------------------------------------------------------------- API

/// Validates a config (including building every node). Returns 0 if valid,
/// otherwise -1 and a message in `err_buf`.
///
/// # Safety
/// `config_yaml` must be a NUL-terminated string; `err_buf` NULL or `err_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_check_config(
    config_yaml: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> c_int {
    let r = catch_unwind(|| {
        let cfg = parse(unsafe { str_arg(config_yaml) })?;
        runnet_runtime::build_engine(&cfg)?;
        anyhow::Ok(())
    });
    match r {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            unsafe { write_err(err_buf, err_len, &format!("{e:#}")) };
            -1
        }
        Err(_) => {
            unsafe { write_err(err_buf, err_len, "internal error (panic)") };
            -1
        }
    }
}

/// What the Network Extension needs for NEPacketTunnelNetworkSettings, as JSON:
/// `{"enabled", "address", "netmask", "dns", "mtu", "auto_route",
///   "include_routes_v4": [[addr, mask]...], "include_routes_v6": [[addr, prefix]...],
///   "exclude_routes_v4": [...],
///   "exclude_routes_v6": [[addr, prefix]...], "api": "127.0.0.1:9090" | null,
///   "api_secret": "..." | null, "tailscale": bool}`
/// or `{"error": "..."}`. Free the result with `runnet_string_free`.
///
/// # Safety
/// `config_yaml` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_tun_settings_json(config_yaml: *const c_char) -> *mut c_char {
    let r = catch_unwind(|| -> anyhow::Result<serde_json::Value> {
        let cfg = parse(unsafe { str_arg(config_yaml) })?;
        let api = cfg.config.api.as_ref().map(|a| a.listen.to_string());
        let secret = cfg.config.api.as_ref().and_then(|a| a.secret.clone());
        let Some(tun) = &cfg.config.tun else {
            return Ok(json!({
                "enabled": false, "api": api, "api_secret": secret, "tailscale": cfg.config.tailscale_enabled(),
            }));
        };
        let mut include = Vec::new();
        if let Some(f) = &cfg.config.dns.fake_ip {
            include.push(json!([f.range.network().to_string(), f.range.netmask().to_string()]));
        }
        let mut include6 = Vec::new();
        if cfg.config.tailscale_enabled() {
            // Tailnet addresses must enter the TUN even without auto-route,
            // and fd7a:115c:a1e0::/48 sits inside the default fc00::/7 exclusion
            // (the more specific route wins).
            include.push(json!(["100.64.0.0", "255.192.0.0"]));
            include6.push(json!(["fd7a:115c:a1e0::", 48]));
        }
        let (mut ex4, mut ex6) = (Vec::new(), Vec::new());
        for r in &tun.exclude_routes {
            match r {
                ipnet::IpNet::V4(n) => ex4.push(json!([n.network().to_string(), n.netmask().to_string()])),
                ipnet::IpNet::V6(n) => ex6.push(json!([n.network().to_string(), n.prefix_len()])),
            }
        }
        Ok(json!({
            "enabled": true,
            "address": tun.address.addr().to_string(),
            "netmask": tun.address.netmask().to_string(),
            "dns": tun.dns.to_string(),
            "mtu": tun.mtu,
            "auto_route": tun.auto_route,
            "include_routes_v4": include,
            "include_routes_v6": include6,
            "exclude_routes_v4": ex4,
            "exclude_routes_v6": ex6,
            "api": api,
            "api_secret": secret,
            "tailscale": cfg.config.tailscale_enabled(),
        }))
    });
    let v = match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({ "error": format!("{e:#}") }),
        Err(_) => json!({ "error": "internal error (panic)" }),
    };
    out_string(v.to_string())
}

/// Starts the core. `tun_fd`: the utun fd, or -1 to look up the Network
/// Extension's utun automatically (only used when the config has `tun`).
/// `interface`: physical interface for outgoing sockets (e.g. "en0"), or NULL.
/// Returns NULL on failure with a message in `err_buf`.
///
/// # Safety
/// String arguments NUL-terminated or NULL; `err_buf` NULL or `err_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_start(
    config_yaml: *const c_char,
    tun_fd: c_int,
    interface: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut RunnetInstance {
    init_logging();
    let yaml = unsafe { str_arg(config_yaml) };
    let iface = unsafe { str_arg(interface) }.filter(|s| !s.is_empty()).map(str::to_string);

    let r = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<RunnetInstance> {
        let cfg = parse(yaml)?;
        MAX_LEVEL.store(parse_level(&cfg.config.general.log_level), Ordering::Relaxed);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("runnet-core")
            .enable_all()
            .build()?;

        let running = runtime.block_on(async {
            #[allow(unused_mut)]
            let data_dir = DATA_DIR.read().unwrap().clone().map(std::path::PathBuf::from);
            let mut opts = runnet_runtime::StartOptions { interface: iface, data_dir, ..Default::default() };
            if let Some(tun) = &cfg.config.tun {
                let fd = if tun_fd >= 0 { Some(tun_fd) } else { find_utun() };
                let fd = fd.ok_or_else(|| anyhow::anyhow!("tun enabled but no utun file descriptor found"))?;
                opts.tun =
                    Some(runnet_core::tun::device::TunDevice::from_fd(fd, cfg!(target_vendor = "apple"), tun.mtu)?);
            }
            runnet_runtime::start(&cfg, opts).await
        })?;
        runtime.spawn(async move {
            let mut running = running;
            if let Err(e) = running.wait().await {
                tracing::error!("core stopped: {e:#}");
            }
        });
        tracing::info!("core started ({} nodes, {} rules)", cfg.config.nodes.len(), cfg.rules.len());
        Ok(RunnetInstance { runtime: Some(runtime) })
    }));
    match r {
        Ok(Ok(inst)) => Box::into_raw(Box::new(inst)),
        Ok(Err(e)) => {
            tracing::error!("start failed: {e:#}");
            unsafe { write_err(err_buf, err_len, &format!("{e:#}")) };
            std::ptr::null_mut()
        }
        Err(_) => {
            unsafe { write_err(err_buf, err_len, "internal error (panic)") };
            std::ptr::null_mut()
        }
    }
}

fn find_utun() -> Option<c_int> {
    #[cfg(target_vendor = "apple")]
    {
        runnet_core::tun::device::find_ne_utun_fd()
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        None
    }
}

/// Stops the core and frees the handle. NULL is ignored.
///
/// # Safety
/// `inst` must come from `runnet_start` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_stop(inst: *mut RunnetInstance) {
    if inst.is_null() {
        return;
    }
    // SAFETY: pointer created by Box::into_raw in runnet_start.
    let mut inst = unsafe { Box::from_raw(inst) };
    if let Some(rt) = inst.runtime.take() {
        rt.shutdown_timeout(Duration::from_secs(2));
    }
    tracing::info!("core stopped");
}

/// Updates the interface outgoing sockets bind to (call on network changes).
/// NULL or "" clears it.
///
/// # Safety
/// `name` NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_set_interface(name: *const c_char) {
    let name = unsafe { str_arg(name) }.filter(|s| !s.is_empty()).map(str::to_string);
    runnet_core::net::set_interface(name);
}

/// Directory for downloaded rule sets / GeoIP data and relative paths in the
/// config (the app passes its App Group container). Call before `runnet_start`.
///
/// # Safety
/// `path` NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_set_data_dir(path: *const c_char) {
    *DATA_DIR.write().unwrap() = unsafe { str_arg(path) }.map(str::to_string);
}

/// Converts a config between formats, as JSON:
/// `{"output": "...", "warnings": ["..."]}` or `{"error": "..."}`.
/// `from`: "clash", "surge", "sing-box", "links", "runnet", or NULL / "" to detect.
/// `to`: the same names. With `base_yaml` (our config) the result is our
/// YAML: `base_yaml` with nodes, groups, rules and rule sets taken from
/// `input`; `to` is ignored then. Free the result with `runnet_string_free`.
///
/// # Safety
/// String arguments NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_convert_json(
    input: *const c_char,
    from: *const c_char,
    to: *const c_char,
    base_yaml: *const c_char,
) -> *mut c_char {
    let r = catch_unwind(|| -> anyhow::Result<serde_json::Value> {
        let input = unsafe { str_arg(input) }.ok_or_else(|| anyhow::anyhow!("input is not valid UTF-8 or NULL"))?;
        let fmt = |s: Option<&str>| -> anyhow::Result<Option<runnet_convert::Format>> {
            match s.filter(|s| !s.is_empty()) {
                Some(s) => Ok(Some(s.parse().map_err(anyhow::Error::msg)?)),
                None => Ok(None),
            }
        };
        let from = fmt(unsafe { str_arg(from) })?;
        let out = match unsafe { str_arg(base_yaml) } {
            Some(base) => runnet_convert::merge_into(input, from, base)?,
            None => {
                let to = fmt(unsafe { str_arg(to) })?.unwrap_or(runnet_convert::Format::Runnet);
                runnet_convert::convert(input, from, to)?
            }
        };
        Ok(json!({ "output": out.value, "warnings": out.warnings }))
    });
    let v = match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({ "error": format!("{e:#}") }),
        Err(_) => json!({ "error": "internal error (panic)" }),
    };
    out_string(v.to_string())
}

/// Version string, e.g. "0.1.0". Free with `runnet_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn runnet_version() -> *mut c_char {
    out_string(env!("CARGO_PKG_VERSION").to_string())
}

/// Frees a string returned by this library. NULL is ignored.
///
/// # Safety
/// `s` must come from this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runnet_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: created by CString::into_raw.
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn take(p: *mut c_char) -> String {
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_string();
        unsafe { runnet_string_free(p) };
        s
    }

    #[test]
    fn convert_json() {
        let links = c("ss://YWVzLTEyOC1nY206cHc@1.2.3.4:8388#a\nvmess://x");
        let v: serde_json::Value = serde_json::from_str(&take(unsafe {
            runnet_convert_json(links.as_ptr(), std::ptr::null(), c("clash").as_ptr(), std::ptr::null())
        }))
        .unwrap();
        assert!(v["output"].as_str().unwrap().contains("cipher: aes-128-gcm"), "{v}");
        assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
        let base = c("version: 1\napi: { listen: 127.0.0.1:9091 }\n");
        let v: serde_json::Value = serde_json::from_str(&take(unsafe {
            runnet_convert_json(links.as_ptr(), c("").as_ptr(), std::ptr::null(), base.as_ptr())
        }))
        .unwrap();
        let out = v["output"].as_str().unwrap();
        assert!(out.contains("127.0.0.1:9091") && out.contains("aes-128-gcm"), "{out}");
        let v: serde_json::Value = serde_json::from_str(&take(unsafe {
            runnet_convert_json(c("?").as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null())
        }))
        .unwrap();
        assert!(v["error"].is_string());
    }

    #[test]
    fn check_config() {
        let mut err = [0 as c_char; 256];
        assert_eq!(unsafe { runnet_check_config(c("version: 1").as_ptr(), err.as_mut_ptr(), err.len()) }, 0);
        assert_eq!(unsafe { runnet_check_config(c("version: 9").as_ptr(), err.as_mut_ptr(), err.len()) }, -1);
        let msg = unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap();
        assert!(msg.contains("version 9"), "{msg}");
        assert_eq!(unsafe { runnet_check_config(std::ptr::null(), std::ptr::null_mut(), 0) }, -1);
        // Tiny buffer: truncated, NUL-terminated, no overflow.
        let mut small = [1 as c_char; 4];
        unsafe { runnet_check_config(c("nope: [").as_ptr(), small.as_mut_ptr(), small.len()) };
        assert_eq!(small[3], 0);
    }

    #[test]
    fn tun_settings() {
        let yaml = "version: 1\ndns:\n  servers: [{ name: a, address: 1.1.1.1 }]\n  fake-ip: {}\ntun: {}\napi: {}\n";
        let v: serde_json::Value =
            serde_json::from_str(&take(unsafe { runnet_tun_settings_json(c(yaml).as_ptr()) })).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["address"], "172.19.0.1");
        assert_eq!(v["netmask"], "255.255.255.252");
        assert_eq!(v["dns"], "172.19.0.2");
        assert_eq!(v["include_routes_v4"][0], json!(["198.18.0.0", "255.254.0.0"]));
        assert_eq!(v["exclude_routes_v4"][0], json!(["10.0.0.0", "255.0.0.0"]));
        assert_eq!(v["exclude_routes_v6"][0], json!(["fc00::", 7]));
        assert_eq!(v["api"], "127.0.0.1:9090");

        let v: serde_json::Value =
            serde_json::from_str(&take(unsafe { runnet_tun_settings_json(c("version: 1").as_ptr()) })).unwrap();
        assert_eq!(v["enabled"], false);
        let v: serde_json::Value =
            serde_json::from_str(&take(unsafe { runnet_tun_settings_json(c("bad").as_ptr()) })).unwrap();
        assert!(v["error"].is_string());
    }

    extern "C" fn collect(ctx: *mut c_void, level: c_int, msg: *const c_char) {
        let v = unsafe { &*(ctx as *const std::sync::Mutex<Vec<(c_int, String)>>) };
        v.lock().unwrap().push((level, unsafe { CStr::from_ptr(msg) }.to_string_lossy().into_owned()));
    }

    #[test]
    fn start_stop_with_logs() {
        let logs: &'static std::sync::Mutex<Vec<(c_int, String)>> = Box::leak(Box::default());
        runnet_set_log_callback(Some(collect), logs as *const _ as *mut c_void);

        // Port 0 binds a random free port.
        let yaml = "version: 1\ngeneral: { mixed: { port: 0 } }\n";
        let mut err = [0 as c_char; 256];
        let inst = unsafe { runnet_start(c(yaml).as_ptr(), -1, std::ptr::null(), err.as_mut_ptr(), err.len()) };
        assert!(!inst.is_null(), "{:?}", unsafe { CStr::from_ptr(err.as_ptr()) });
        unsafe { runnet_stop(inst) };
        unsafe { runnet_stop(std::ptr::null_mut()) };

        // Tun without a device fails cleanly with a message.
        let yaml = "version: 1\ndns:\n  servers: [{ name: a, address: 1.1.1.1 }]\ntun: {}\n";
        let inst = unsafe { runnet_start(c(yaml).as_ptr(), -1, std::ptr::null(), err.as_mut_ptr(), err.len()) };
        assert!(inst.is_null());
        assert!(unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap().contains("utun"));

        let got = logs.lock().unwrap();
        assert!(got.iter().any(|(l, m)| *l == 2 && m.contains("core started")), "{got:?}");
        assert!(got.iter().any(|(l, m)| *l == 0 && m.contains("start failed")), "{got:?}");
        assert_eq!(take(runnet_version()), env!("CARGO_PKG_VERSION"));
    }
}
