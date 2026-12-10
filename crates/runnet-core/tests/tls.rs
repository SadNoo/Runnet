//! Shared TLS client: verification modes against a local self-signed server.

use std::sync::Arc;

use runnet_config::TlsConfig;
use runnet_core::tls::TlsClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn verification_modes() {
    let ck = rcgen::generate_simple_self_signed(vec!["test.local".to_string()]).unwrap();
    let cert_der = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = acceptor.accept(s).await {
                    let mut b = [0u8; 4];
                    if t.read_exact(&mut b).await.is_ok() {
                        let _ = t.write_all(&b).await;
                    }
                }
            });
        }
    });

    async fn ping(c: &TlsClient, addr: std::net::SocketAddr) -> std::io::Result<Option<Vec<u8>>> {
        let mut t = c.connect(TcpStream::connect(addr).await?).await?;
        t.write_all(b"ping").await?;
        let mut b = [0u8; 4];
        t.read_exact(&mut b).await?;
        assert_eq!(&b, b"ping");
        Ok(t.get_ref().1.alpn_protocol().map(|a| a.to_vec()))
    }

    // Default: self-signed certificate is rejected.
    let strict = TlsClient::new(&TlsConfig::default(), "test.local", &[]).unwrap();
    assert!(ping(&strict, addr).await.is_err());

    // insecure: accepted; ALPN negotiated from the defaults.
    let cfg = TlsConfig { insecure: true, ..Default::default() };
    let c = TlsClient::new(&cfg, "test.local", &["h2"]).unwrap();
    assert_eq!(ping(&c, addr).await.unwrap(), Some(b"h2".to_vec()));

    // Trusting the certificate as a CA works with normal verification.
    let dir = std::env::temp_dir().join(format!("runnet-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("ca.pem");
    std::fs::write(&pem, ck.cert.pem()).unwrap();
    let cfg = TlsConfig { ca: Some(pem.display().to_string()), ..Default::default() };
    let c = TlsClient::new(&cfg, "127.0.0.1", &[]).unwrap();
    assert!(ping(&c, addr).await.is_err(), "wrong name must still fail");
    let cfg = TlsConfig { ca: Some(pem.display().to_string()), sni: Some("test.local".into()), ..Default::default() };
    let c = TlsClient::new(&cfg, "127.0.0.1", &[]).unwrap();
    ping(&c, addr).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
