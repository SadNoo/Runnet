//! Rule sets and the GeoIP database: loaded from local files or downloaded
//! (through an outbound), cached on disk, refreshed in the background.
//!
//! Startup never waits for the network: local and cached files are loaded
//! right away, downloads happen in the background. Until a set is loaded it
//! is empty, so its rules simply do not match.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use tv_config::{RuleKind, Validated};

use crate::engine::Engine;
use crate::geoip::GeoIp;
use crate::ruleset::RuleSetData;

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RULESET_BYTES: usize = 32 << 20;
const MAX_GEOIP_BYTES: usize = 128 << 20;
/// Retry delay after a failed download.
const RETRY: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub struct Providers {
    sets: HashMap<String, RwLock<Arc<RuleSetData>>>,
    geoip: RwLock<Option<Arc<GeoIp>>>,
}

impl Providers {
    /// Empty placeholders for every configured set.
    pub fn new(cfg: &Validated) -> Providers {
        Providers {
            sets: cfg.config.rule_sets.keys().map(|k| (k.clone(), RwLock::new(Arc::default()))).collect(),
            geoip: RwLock::new(None),
        }
    }

    pub fn set(&self, name: &str) -> Option<Arc<RuleSetData>> {
        self.sets.get(name).map(|s| s.read().unwrap().clone())
    }

    pub fn geoip(&self) -> Option<Arc<GeoIp>> {
        self.geoip.read().unwrap().clone()
    }

    fn store_set(&self, name: &str, data: RuleSetData) {
        if let Some(slot) = self.sets.get(name) {
            *slot.write().unwrap() = Arc::new(data);
        }
    }

    fn store_geoip(&self, db: GeoIp) {
        *self.geoip.write().unwrap() = Some(Arc::new(db));
    }
}

/// Whether any rule needs a GeoIP database (`GEOIP,LAN` does not).
pub fn needs_geoip(cfg: &Validated) -> bool {
    cfg.rules.iter().any(|r| matches!(&r.kind, RuleKind::GeoIp { country, .. } if country != "LAN"))
}

fn cache_name(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

fn resolve(dir: &Path, p: &str) -> PathBuf {
    let p = Path::new(p);
    if p.is_absolute() { p.to_path_buf() } else { dir.join(p) }
}

/// Write via a temporary file so readers never see a partial file.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

fn age(path: &Path) -> Option<Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(modified).ok()
}

/// Loads local / cached data now and starts background refreshers.
/// Must run inside a tokio runtime.
pub fn start(engine: &Arc<Engine>, cfg: &Validated, data_dir: &Path) {
    let providers = engine.providers().clone();
    let cache = data_dir.join("cache");

    for (name, rs) in &cfg.config.rule_sets {
        let parse = {
            let behavior = rs.behavior;
            let name = name.clone();
            move |bytes: &[u8]| -> Result<RuleSetData, String> {
                let text = std::str::from_utf8(bytes).map_err(|_| "rule set is not UTF-8".to_string())?;
                let set = RuleSetData::parse(text, behavior)?;
                if set.skipped > 0 {
                    tracing::debug!("rule set {name}: skipped {} unsupported lines", set.skipped);
                }
                Ok(set)
            }
        };
        match (&rs.path, &rs.url) {
            (Some(path), _) => {
                let path = resolve(data_dir, path);
                match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| parse(&b)) {
                    Ok(set) => {
                        tracing::info!("rule set {name}: {} entries from {}", set.len(), path.display());
                        providers.store_set(name, set);
                    }
                    Err(e) => tracing::error!("rule set {name}: {}: {e}", path.display()),
                }
            }
            (None, Some(url)) => {
                let file = cache.join(format!("rule-set-{}.txt", cache_name(name)));
                let job = Job {
                    label: format!("rule set {name}"),
                    url: url.clone(),
                    via: rs.via.clone(),
                    file,
                    interval: Duration::from_secs(rs.interval),
                    max_bytes: MAX_RULESET_BYTES,
                };
                let (providers, name) = (providers.clone(), name.clone());
                job.spawn(engine.clone(), move |bytes| {
                    let set = parse(bytes)?;
                    let n = set.len();
                    providers.store_set(&name, set);
                    Ok(n)
                });
            }
            (None, None) => unreachable!("validated"),
        }
    }

    if needs_geoip(cfg) {
        let g = &cfg.config.geoip;
        let load = {
            let providers = providers.clone();
            move |bytes: &[u8]| -> Result<usize, String> {
                let db = GeoIp::from_bytes(bytes.to_vec())?;
                providers.store_geoip(db);
                Ok(bytes.len())
            }
        };
        match (&g.path, &g.url) {
            (Some(path), _) => {
                let path = resolve(data_dir, path);
                match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| load(&b)) {
                    Ok(_) => tracing::info!("geoip database loaded from {}", path.display()),
                    Err(e) => tracing::error!("geoip {}: {e}", path.display()),
                }
            }
            (None, Some(url)) => {
                let job = Job {
                    label: "geoip database".into(),
                    url: url.clone(),
                    via: g.via.clone(),
                    file: cache.join("geoip.mmdb"),
                    interval: Duration::from_secs(g.interval),
                    max_bytes: MAX_GEOIP_BYTES,
                };
                job.spawn(engine.clone(), load);
            }
            (None, None) => tracing::warn!("GEOIP rules are configured but `geoip` has neither path nor url"),
        }
    }
}

struct Job {
    label: String,
    url: String,
    via: String,
    file: PathBuf,
    interval: Duration,
    max_bytes: usize,
}

impl Job {
    /// Loads the cached copy now, then keeps it fresh in the background.
    /// `apply` parses and installs the data, returning a size for the log.
    fn spawn<F>(self, engine: Arc<Engine>, apply: F)
    where
        F: Fn(&[u8]) -> Result<usize, String> + Send + Sync + 'static,
    {
        if let Ok(bytes) = std::fs::read(&self.file) {
            match apply(&bytes) {
                Ok(n) => tracing::info!("{}: {n} loaded from cache", self.label),
                Err(e) => tracing::warn!("{}: cached copy unusable: {e}", self.label),
            }
        }
        tokio::spawn(async move {
            loop {
                let wait = match age(&self.file) {
                    Some(a) if a < self.interval => self.interval - a,
                    _ => match self.download(&engine, &apply).await {
                        Ok(()) => self.interval,
                        Err(e) => {
                            tracing::warn!(
                                "{}: download failed: {e}; retrying in {} min",
                                self.label,
                                RETRY.as_secs() / 60
                            );
                            RETRY
                        }
                    },
                };
                tokio::time::sleep(wait).await;
            }
        });
    }

    async fn download<F>(&self, engine: &Engine, apply: &F) -> Result<(), String>
    where
        F: Fn(&[u8]) -> Result<usize, String>,
    {
        let outbound = engine.outbound(&self.via).ok_or_else(|| format!("no outbound `{}`", self.via))?.clone();
        let bytes = crate::fetch::http_get(&*outbound, &self.url, DOWNLOAD_TIMEOUT, self.max_bytes)
            .await
            .map_err(|e| e.to_string())?;
        // Validate before replacing the cache.
        let n = apply(&bytes)?;
        write_atomic(&self.file, &bytes).map_err(|e| format!("writing {}: {e}", self.file.display()))?;
        tracing::info!("{}: {n} updated from {}", self.label, self.url);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tv_config::Config;

    use super::*;
    use crate::address::Address;
    use crate::dns::Dns;

    /// Serves `/redirect` -> 302 `/ads.list`, `/ads.list`, `/geo.mmdb`.
    async fn server(mmdb: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mmdb = mmdb.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (status, body): (&str, Vec<u8>) = match path.as_str() {
                        "/redirect" => ("302 Found\r\nLocation: /ads.list", Vec::new()),
                        "/ads.list" => {
                            ("200 OK", b"# ads\nDOMAIN-SUFFIX,ads.test\nIP-CIDR,10.10.0.0/16\nURL-REGEX,^x\n".to_vec())
                        }
                        "/geo.mmdb" => ("200 OK", mmdb),
                        _ => ("404 Not Found", Vec::new()),
                    };
                    let head =
                        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                });
            }
        });
        (addr, h)
    }

    fn engine(yaml: &str) -> (Arc<Engine>, Validated) {
        let cfg = Config::from_yaml(yaml).unwrap();
        let dns = Dns::new(&cfg).unwrap();
        (Arc::new(Engine::build(&cfg, dns, HashMap::new()).unwrap()), cfg)
    }

    async fn rule_for(engine: &Engine, target: &str) -> String {
        engine.route(&Address::parse_authority(target).unwrap()).await.1
    }

    async fn wait_loaded(engine: &Engine) {
        for _ in 0..100 {
            if engine.providers().set("ads").is_some_and(|s| !s.is_empty()) && engine.providers().geoip().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("providers never loaded");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn download_cache_and_route() {
        let dir = std::env::temp_dir().join(format!("tv-providers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("local.txt"), "+.local-set.test\n").unwrap();

        let mmdb = crate::geoip::test_mmdb::build(&[("1.0.0.0/8", "CN")]);
        let (http, srv) = server(mmdb).await;
        let yaml = format!(
            r#"
version: 1
rule-sets:
  ads: {{ url: "http://{http}/redirect" }}
  mine: {{ path: local.txt, behavior: domain }}
geoip: {{ url: "http://{http}/geo.mmdb" }}
rules:
  - "RULE-SET,ads,REJECT,no-resolve"
  - "RULE-SET,mine,DIRECT"
  - "GEOIP,LAN,DIRECT"
  - "GEOIP,CN,DIRECT"
  - "FINAL,REJECT"
"#
        );
        let (e, cfg) = engine(&yaml);
        start(&e, &cfg, &dir);
        // Local file: available immediately.
        assert_eq!(rule_for(&e, "www.local-set.test:443").await, "RULE-SET,mine");
        wait_loaded(&e).await;

        assert_eq!(rule_for(&e, "x.ads.test:443").await, "RULE-SET,ads");
        assert_eq!(rule_for(&e, "10.10.3.4:80").await, "RULE-SET,ads");
        assert_eq!(rule_for(&e, "192.168.1.2:80").await, "GEOIP,LAN");
        assert_eq!(rule_for(&e, "1.2.3.4:443").await, "GEOIP,CN");
        assert_eq!(rule_for(&e, "8.8.8.8:443").await, "FINAL");
        assert!(dir.join("cache/rule-set-ads.txt").exists() && dir.join("cache/geoip.mmdb").exists());

        // Restart without the server: the cache is used right away.
        srv.abort();
        let (e2, cfg2) = engine(&yaml);
        start(&e2, &cfg2, &dir);
        assert_eq!(rule_for(&e2, "x.ads.test:443").await, "RULE-SET,ads");
        assert_eq!(rule_for(&e2, "1.2.3.4:443").await, "GEOIP,CN");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bad_download_keeps_previous_data() {
        let dir = std::env::temp_dir().join(format!("tv-providers-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("cache")).unwrap();
        // A valid cached copy, and a server that returns garbage for the mmdb.
        std::fs::write(dir.join("cache/geoip.mmdb"), crate::geoip::test_mmdb::build(&[("1.0.0.0/8", "JP")])).unwrap();
        let (http, _srv) = server(b"garbage".to_vec()).await;
        // Make the cache look stale so a download is attempted.
        let f = std::fs::File::options().write(true).open(dir.join("cache/geoip.mmdb")).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(30 * 86_400)).unwrap();
        let yaml = format!(
            "version: 1\ngeoip: {{ url: \"http://{http}/geo.mmdb\" }}\nrules: [\"GEOIP,JP,DIRECT\", \"FINAL,REJECT\"]\n"
        );
        let (e, cfg) = engine(&yaml);
        start(&e, &cfg, &dir);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(rule_for(&e, "1.1.1.1:443").await, "GEOIP,JP", "garbage download must not replace good data");
        assert!(GeoIp::from_bytes(std::fs::read(dir.join("cache/geoip.mmdb")).unwrap()).is_ok(), "cache untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
