//! DNS module against local fake servers: UDP (+TC fallback to TCP), TCP,
//! DoT and DoH, plus routing, cache, hosts and fake-ip hijack behaviour.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full};
use runnet_config::Config;
use runnet_core::Dns;
use runnet_core::dns::upstream::{HttpsUpstream, Target, TlsUpstream, Upstream, tls_config_with_roots};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Fake authoritative server logic, shared by all transports.
fn answer(query: &[u8], via_udp: bool, counter: &AtomicUsize) -> Vec<u8> {
    counter.fetch_add(1, Ordering::SeqCst);
    let req = Message::from_vec(query).unwrap();
    let q = req.queries[0].clone();
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.queries = req.queries.clone();
    let name = q.name.to_ascii();
    let rec = |d: RData| Record::from_rdata(q.name.clone(), 300, d);
    match (name.as_str(), q.query_type) {
        ("a.test.", RecordType::A) => resp.add_answer(rec(RData::A(A(Ipv4Addr::new(1, 2, 3, 4))))),
        ("a.test.", RecordType::AAAA) => resp.add_answer(rec(RData::AAAA(AAAA("2001:db8::1".parse().unwrap())))),
        ("txt.test.", RecordType::TXT) => resp.add_answer(rec(RData::TXT(TXT::try_from("hi".to_string()).unwrap()))),
        ("big.test.", RecordType::A) if via_udp => {
            resp.metadata.truncation = true;
            &mut resp
        }
        ("big.test.", RecordType::A) => resp.add_answer(rec(RData::A(A(Ipv4Addr::new(9, 9, 9, 9))))),
        ("v6only.test.", RecordType::AAAA) => resp.add_answer(rec(RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)))),
        (_, RecordType::A | RecordType::AAAA | RecordType::TXT) if name.ends_with(".test.") => &mut resp,
        _ => {
            resp.metadata.response_code = ResponseCode::NXDomain;
            &mut resp
        }
    };
    resp.to_vec().unwrap()
}

async fn handle_framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut s: S, counter: Arc<AtomicUsize>) {
    loop {
        let Ok(n) = s.read_u16().await else { return };
        let mut buf = vec![0u8; n as usize];
        if s.read_exact(&mut buf).await.is_err() {
            return;
        }
        let r = answer(&buf, false, &counter);
        let mut out = (r.len() as u16).to_be_bytes().to_vec();
        out.extend(r);
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// UDP + TCP on the same port.
async fn plain_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let counter = Arc::new(AtomicUsize::new(0));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let c = counter.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let r = answer(&buf[..n], true, &c);
            udp.send_to(&r, peer).await.unwrap();
        }
    });
    let c = counter.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = tcp.accept().await.unwrap();
            tokio::spawn(handle_framed(s, c.clone()));
        }
    });
    (addr, counter)
}

fn self_signed() -> (rustls::RootCertStore, Arc<rustls::ServerConfig>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    (roots, Arc::new(server))
}

fn query(name: &str, t: RecordType) -> Vec<u8> {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), t));
    m.to_vec().unwrap()
}

fn a_records(resp: &[u8]) -> Vec<IpAddr> {
    Message::from_vec(resp)
        .unwrap()
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

fn dns_with(yaml_dns: &str) -> Arc<Dns> {
    let cfg = Config::from_yaml(&format!("version: 1\ndns:\n{yaml_dns}")).unwrap();
    Dns::new(&cfg).unwrap()
}

#[tokio::test]
async fn lookup_udp_cache_and_strategy() {
    let (addr, counter) = plain_server().await;
    let dns = dns_with(&format!("  servers: [{{ name: s, address: \"udp://{addr}\" }}]\n"));

    let ips = dns.lookup("A.test").await.unwrap();
    assert_eq!(ips, vec![IpAddr::from([1, 2, 3, 4]), "2001:db8::1".parse().unwrap()], "ipv4-first order");
    let n = counter.load(Ordering::SeqCst);
    assert_eq!(n, 2, "A + AAAA");
    dns.lookup("a.test.").await.unwrap();
    assert_eq!(counter.load(Ordering::SeqCst), n, "second lookup served from cache");

    // Truncated UDP answer falls back to TCP.
    assert_eq!(dns.lookup("big.test").await.unwrap(), vec![IpAddr::from([9, 9, 9, 9])]);
    // Empty answers are an error, NXDOMAIN too.
    assert!(dns.lookup("empty.test").await.is_err());
    assert!(dns.lookup("nope.invalid").await.is_err());

    let v4only = dns_with(&format!("  servers: [{{ name: s, address: \"udp://{addr}\" }}]\n  strategy: ipv4-only\n"));
    assert!(v4only.lookup("v6only.test").await.is_err());
    assert_eq!(v4only.lookup("a.test").await.unwrap(), vec![IpAddr::from([1, 2, 3, 4])]);
}

#[tokio::test]
async fn rules_hosts_and_literals() {
    let (good, _) = plain_server().await;
    // Default (first) server is dead: only the rule-routed domain resolves.
    let dns = dns_with(&format!(
        "  servers:\n    - {{ name: dead, address: \"udp://127.0.0.1:9\" }}\n    - {{ name: good, address: \"tcp://{good}\" }}\n  rules: [\"DOMAIN-SUFFIX,test,good\"]\n  hosts: {{ Router.LAN: 192.168.1.1 }}\n"
    ));
    assert_eq!(dns.lookup("a.test").await.unwrap()[0], IpAddr::from([1, 2, 3, 4]));
    assert_eq!(dns.lookup("router.lan").await.unwrap(), vec![IpAddr::from([192, 168, 1, 1])]);
    assert_eq!(dns.lookup("10.0.0.1").await.unwrap(), vec![IpAddr::from([10, 0, 0, 1])]);
    assert!(dns.lookup("other.example").await.is_err());
}

#[tokio::test]
async fn hijack_with_fake_ip() {
    let (addr, _) = plain_server().await;
    let dns = dns_with(&format!(
        "  servers: [{{ name: s, address: \"udp://{addr}\" }}]\n  fake-ip: {{ range: 198.18.0.0/16, exclude: [\"+.real.test\"] }}\n"
    ));
    assert!(dns.fake_ip_enabled());

    let resp = dns.handle_query(&query("a.test.", RecordType::A)).await.unwrap();
    let ips = a_records(&resp);
    assert_eq!(ips.len(), 1);
    let fake = ips[0];
    assert!(dns.is_fake_range(fake));
    assert_eq!(dns.reverse_fake(fake).as_deref(), Some("a.test"));
    assert_eq!(Message::from_vec(&resp).unwrap().answers[0].ttl, 1);

    // AAAA / HTTPS get empty answers under fake-ip.
    let resp = dns.handle_query(&query("a.test.", RecordType::AAAA)).await.unwrap();
    assert!(a_records(&resp).is_empty());
    assert_eq!(Message::from_vec(&resp).unwrap().metadata.response_code, ResponseCode::NoError);

    // Excluded domains are resolved for real (fake server answers empty for x.real.test).
    let resp = dns.handle_query(&query("x.real.test.", RecordType::A)).await.unwrap();
    assert!(a_records(&resp).is_empty());
    assert!(!dns.is_fake_range(IpAddr::from([1, 2, 3, 4])));

    // Other types are forwarded upstream untouched.
    let resp = dns.handle_query(&query("txt.test.", RecordType::TXT)).await.unwrap();
    let m = Message::from_vec(&resp).unwrap();
    assert!(matches!(&m.answers[0].data, RData::TXT(_)));

    // Garbage is dropped, not answered.
    assert!(dns.handle_query(b"\x00\x01garbage").await.is_none());
}

#[tokio::test]
async fn hijack_without_fake_ip_returns_real_answers() {
    let (addr, _) = plain_server().await;
    let dns = dns_with(&format!("  servers: [{{ name: s, address: \"udp://{addr}\" }}]\n"));
    let resp = dns.handle_query(&query("a.test.", RecordType::A)).await.unwrap();
    assert_eq!(a_records(&resp), vec![IpAddr::from([1, 2, 3, 4])]);
    let m = Message::from_vec(&resp).unwrap();
    assert!(m.metadata.recursion_available);
    assert!(m.answers[0].ttl <= 300 && m.answers[0].ttl >= 10);
}

#[tokio::test]
async fn dot_and_doh() {
    let (roots, server_cfg) = self_signed();
    let counter = Arc::new(AtomicUsize::new(0));

    // DoT server.
    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg.clone());
    let c = counter.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = dot.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let c = c.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(s).await {
                    handle_framed(tls, c).await;
                }
            });
        }
    });

    // DoH server (HTTP/2 over TLS).
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let c = counter.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = doh.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let c = c.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else { return };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let c = c.clone();
                    async move {
                        assert_eq!(req.method(), hyper::Method::POST);
                        assert_eq!(req.uri().path(), "/dns-query");
                        assert_eq!(req.headers()["content-type"], "application/dns-message");
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let r = answer(&body, false, &c);
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(r))))
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let dot_up = TlsUpstream::with_tls(
        Target::Fixed(dot_addr),
        "localhost".into(),
        tls_config_with_roots(roots.clone(), vec![]),
    );
    let doh_up = HttpsUpstream::with_tls(
        Target::Fixed(doh_addr),
        "localhost".into(),
        format!("localhost:{}", doh_addr.port()),
        "/dns-query".into(),
        tls_config_with_roots(roots, vec![b"h2".to_vec()]),
    );

    for up in [&dot_up as &dyn Upstream, &doh_up] {
        // Several queries over the same (reused) connection.
        for _ in 0..3 {
            let q = query("a.test.", RecordType::A);
            let resp = up.exchange(&q).await.unwrap();
            assert_eq!(&resp[..2], &q[..2], "{}: id preserved", up.describe());
            assert_eq!(a_records(&resp), vec![IpAddr::from([1, 2, 3, 4])], "{}", up.describe());
        }
    }
    assert_eq!(counter.load(Ordering::SeqCst), 6);

    // Wrong SNI must fail certificate verification.
    let bad = TlsUpstream::with_tls(
        Target::Fixed(dot_addr),
        "example.com".into(),
        tls_config_with_roots(rustls::RootCertStore::empty(), vec![]),
    );
    assert!(bad.exchange(&query("a.test.", RecordType::A)).await.is_err());
}
