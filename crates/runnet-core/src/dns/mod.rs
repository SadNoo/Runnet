//! DNS: resolving for our own connections, and answering queries hijacked
//! from the TUN (optionally with fake IPs).

mod fakeip;
pub mod upstream;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use runnet_config::{Strategy, Upstream as UpstreamCfg, Validated};

pub use fakeip::FakePool;
use upstream::{HttpsUpstream, Target, TcpUpstream, TlsUpstream, UdpUpstream, Upstream};

use crate::address::Address;
use crate::router::{NoResolve, Resolve, Router};

const SYSTEM: &str = "system";
const CACHE_CAP: usize = 8192;
const MIN_TTL: u32 = 10;
const MAX_TTL: u32 = 3600;
const NEGATIVE_TTL: u32 = 30;
/// Short TTL for fake answers so apps re-query after a core restart.
const FAKE_TTL: u32 = 1;

struct CacheEntry {
    ips: Vec<IpAddr>,
    ttl: u32,
    expires: Instant,
}

pub struct Dns {
    servers: HashMap<String, Arc<dyn Upstream>>,
    router: Router,
    hosts: HashMap<String, IpAddr>,
    strategy: Strategy,
    cache: Mutex<HashMap<(String, RecordType), CacheEntry>>,
    fake: Option<FakePool>,
    fake_exclude: Vec<String>,
}

impl Dns {
    pub fn new(cfg: &Validated) -> io::Result<Arc<Dns>> {
        let dns_cfg = &cfg.config.dns;
        // Two passes: bootstrap servers must exist before servers that use them.
        Ok(Arc::new_cyclic(|weak: &std::sync::Weak<Dns>| {
            let mut servers: HashMap<String, Arc<dyn Upstream>> = HashMap::new();
            for (server, up) in dns_cfg.servers.iter().zip(&cfg.dns_upstreams) {
                let target = |ep: &runnet_config::Endpoint| match ep.socket_addr() {
                    Some(a) => Target::Fixed(a),
                    None => {
                        let weak = weak.clone();
                        let via = server.bootstrap.clone().expect("validated: hostname servers have a bootstrap");
                        Target::Resolve {
                            host: ep.host.clone(),
                            port: ep.port,
                            bootstrap: Arc::new(move |host: String| {
                                let weak = weak.clone();
                                let via = via.clone();
                                Box::pin(async move {
                                    let dns = weak.upgrade().ok_or_else(|| io::Error::other("dns shut down"))?;
                                    dns.lookup_via(&via, &host).await
                                })
                            }),
                        }
                    }
                };
                let sni = |ep: &runnet_config::Endpoint| server.sni.clone().unwrap_or_else(|| ep.host.clone());
                let upstream: Arc<dyn Upstream> = match up {
                    UpstreamCfg::System => continue,
                    UpstreamCfg::Udp(ep) => match ep.socket_addr() {
                        Some(a) => Arc::new(UdpUpstream::new(a)),
                        None => Arc::new(TcpUpstream::new(target(ep))),
                    },
                    UpstreamCfg::Tcp(ep) => Arc::new(TcpUpstream::new(target(ep))),
                    UpstreamCfg::Tls(ep) => Arc::new(TlsUpstream::new(target(ep), sni(ep))),
                    UpstreamCfg::Https { endpoint, path } => {
                        let authority = if endpoint.port == 443 {
                            bracket(&endpoint.host)
                        } else {
                            format!("{}:{}", bracket(&endpoint.host), endpoint.port)
                        };
                        Arc::new(HttpsUpstream::new(target(endpoint), sni(endpoint), authority, path.clone()))
                    }
                };
                servers.insert(server.name.clone(), upstream);
            }
            let fake = dns_cfg.fake_ip.as_ref().map(|f| FakePool::new(f.range));
            Dns {
                servers,
                router: Router::new(cfg.dns_rules.clone()),
                hosts: dns_cfg.hosts.iter().map(|(k, v)| (runnet_config::rule::normalize_host(k), *v)).collect(),
                strategy: dns_cfg.strategy,
                cache: Mutex::new(HashMap::new()),
                fake,
                fake_exclude: dns_cfg.fake_ip.as_ref().map(|f| f.exclude.clone()).unwrap_or_default(),
            }
        }))
    }

    /// Real addresses for `host`, ordered by the configured strategy.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let host = runnet_config::rule::normalize_host(host);
        if let Some(ip) = self.hosts.get(&host) {
            return Ok(vec![*ip]);
        }
        let server = self.server_for(&host).await;
        self.lookup_via(&server, &host).await
    }

    async fn server_for(&self, host: &str) -> String {
        let target = Address::Domain(host.to_string(), 0);
        self.router.route(&target, &NoResolve).await.target.to_string()
    }

    async fn lookup_via(&self, server: &str, host: &str) -> io::Result<Vec<IpAddr>> {
        if server == SYSTEM {
            let ips: Vec<IpAddr> = tokio::net::lookup_host((host, 0)).await?.map(|a| a.ip()).collect();
            return Ok(order(ips, self.strategy));
        }
        let (want_a, want_aaaa) = match self.strategy {
            Strategy::Ipv4Only => (true, false),
            Strategy::Ipv6Only => (false, true),
            _ => (true, true),
        };
        let a =
            async { if want_a { self.lookup_type(server, host, RecordType::A).await } else { Ok((Vec::new(), 0)) } };
        let aaaa = async {
            if want_aaaa { self.lookup_type(server, host, RecordType::AAAA).await } else { Ok((Vec::new(), 0)) }
        };
        let (a, aaaa) = tokio::join!(a, aaaa);
        let mut ips = Vec::new();
        let mut first_err = None;
        for r in [a, aaaa] {
            match r {
                Ok((v, _)) => ips.extend(v),
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        if ips.is_empty() {
            return Err(first_err
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{host}: no address records"))));
        }
        Ok(order(ips, self.strategy))
    }

    /// One record type through one server, cached by TTL.
    async fn lookup_type(&self, server: &str, host: &str, qtype: RecordType) -> io::Result<(Vec<IpAddr>, u32)> {
        let key = (host.to_string(), qtype);
        if let Some(e) = self.cache.lock().unwrap().get(&key)
            && e.expires > Instant::now()
        {
            let remaining = e.expires.saturating_duration_since(Instant::now()).as_secs() as u32;
            return Ok((e.ips.clone(), remaining.clamp(1, e.ttl)));
        }
        let upstream = self.servers.get(server).ok_or_else(|| io::Error::other(format!("no dns server `{server}`")))?;

        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(fqdn(host)?, qtype));
        let raw = query.to_vec().map_err(io::Error::other)?;
        let resp = upstream.exchange(&raw).await.map_err(|e| {
            tracing::debug!("dns {host} {qtype} via {}: {e}", upstream.describe());
            e
        })?;
        let resp = Message::from_vec(&resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if !matches!(resp.metadata.response_code, ResponseCode::NoError | ResponseCode::NXDomain) {
            return Err(io::Error::other(format!("{host}: dns error {}", resp.metadata.response_code)));
        }

        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        for rec in &resp.answers {
            match &rec.data {
                RData::A(a) if qtype == RecordType::A => ips.push(IpAddr::V4(a.0)),
                RData::AAAA(a) if qtype == RecordType::AAAA => ips.push(IpAddr::V6(a.0)),
                _ => continue,
            }
            ttl = ttl.min(rec.ttl);
        }
        let ttl = if ips.is_empty() { NEGATIVE_TTL } else { ttl.clamp(MIN_TTL, MAX_TTL) };
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_CAP {
            let now = Instant::now();
            cache.retain(|_, e| e.expires > now);
            if cache.len() >= CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(
            key,
            CacheEntry { ips: ips.clone(), ttl, expires: Instant::now() + Duration::from_secs(ttl as u64) },
        );
        Ok((ips, ttl))
    }

    // ---------------------------------------------------------- fake-ip

    pub fn fake_ip_enabled(&self) -> bool {
        self.fake.is_some()
    }

    /// Domain behind a fake IP, if `ip` is one we handed out.
    pub fn reverse_fake(&self, ip: IpAddr) -> Option<String> {
        match (ip, &self.fake) {
            (IpAddr::V4(v4), Some(pool)) => pool.lookup(v4),
            _ => None,
        }
    }

    pub fn is_fake_range(&self, ip: IpAddr) -> bool {
        matches!((ip, &self.fake), (IpAddr::V4(v4), Some(pool)) if pool.contains(v4))
    }

    // ---------------------------------------------------------- hijack server

    /// Answer a DNS query coming from the TUN (or any local client).
    /// Returns `None` for packets that are not parseable queries.
    pub async fn handle_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_vec(packet).ok()?;
        let q = req.queries.first()?.clone();
        let host = runnet_config::rule::normalize_host(&q.name.to_ascii());
        let qtype = q.query_type;

        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.queries = req.queries.clone();

        let answer = |resp: &mut Message, ips: &[IpAddr], ttl: u32| {
            for ip in ips {
                let data = match (ip, qtype) {
                    (IpAddr::V4(v4), RecordType::A) => RData::A(A(*v4)),
                    (IpAddr::V6(v6), RecordType::AAAA) => RData::AAAA(AAAA(*v6)),
                    _ => continue,
                };
                resp.add_answer(Record::from_rdata(q.name.clone(), ttl, data));
            }
        };

        let is_addr = matches!(qtype, RecordType::A | RecordType::AAAA);
        if is_addr && let Some(ip) = self.hosts.get(&host) {
            answer(&mut resp, &[*ip], MIN_TTL);
            return resp.to_vec().ok();
        }

        let fake = self.fake.as_ref().filter(|_| !runnet_config::dns::fake_ip_excluded(&self.fake_exclude, &host));
        if let Some(pool) = fake {
            match qtype {
                RecordType::A => {
                    answer(&mut resp, &[IpAddr::V4(pool.allocate(&host))], FAKE_TTL);
                    return resp.to_vec().ok();
                }
                // Empty answers: apps fall back to the fake A record. HTTPS/SVCB
                // records could carry real IP hints that bypass fake-ip.
                RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => return resp.to_vec().ok(),
                _ => {}
            }
        }

        let server = self.server_for(&host).await;
        if is_addr {
            match self.lookup_type_or_system(&server, &host, qtype).await {
                Ok((ips, ttl)) => answer(&mut resp, &ips, ttl),
                Err(e) => {
                    tracing::debug!("dns {host} {qtype}: {e}");
                    resp.metadata.response_code = ResponseCode::ServFail;
                }
            }
            return resp.to_vec().ok();
        }

        // Anything else: forward as is.
        match self.servers.get(&server) {
            Some(up) => match up.exchange(packet).await {
                Ok(raw) => Some(raw),
                Err(e) => {
                    tracing::debug!("dns {host} {qtype} via {}: {e}", up.describe());
                    resp.metadata.response_code = ResponseCode::ServFail;
                    resp.to_vec().ok()
                }
            },
            None => {
                resp.metadata.response_code = ResponseCode::ServFail;
                resp.to_vec().ok()
            }
        }
    }

    async fn lookup_type_or_system(
        &self,
        server: &str,
        host: &str,
        qtype: RecordType,
    ) -> io::Result<(Vec<IpAddr>, u32)> {
        if server == SYSTEM {
            let ips = self.lookup_via(SYSTEM, host).await?;
            let want_v4 = qtype == RecordType::A;
            return Ok((ips.into_iter().filter(|ip| ip.is_ipv4() == want_v4).collect(), MIN_TTL));
        }
        self.lookup_type(server, host, qtype).await
    }
}

impl Resolve for Dns {
    async fn resolve(&self, host: &str, _port: u16) -> Vec<IpAddr> {
        self.lookup(host).await.unwrap_or_default()
    }
}

fn fqdn(host: &str) -> io::Result<Name> {
    Name::from_ascii(format!("{host}.")).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn bracket(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}

fn order(mut ips: Vec<IpAddr>, strategy: Strategy) -> Vec<IpAddr> {
    match strategy {
        Strategy::Ipv4First => ips.sort_by_key(|ip| ip.is_ipv6()),
        Strategy::Ipv6First => ips.sort_by_key(|ip| ip.is_ipv4()),
        Strategy::Ipv4Only => ips.retain(IpAddr::is_ipv4),
        Strategy::Ipv6Only => ips.retain(IpAddr::is_ipv6),
    }
    ips
}
