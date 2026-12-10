//! Outer TLS for Vision without REALITY.
//!
//! Vision has to drop the outer TLS layer mid-stream ("direct" mode) and
//! read/write the socket raw, which rustls cannot do. So rustls only does
//! the handshake (with normal certificate checks), and our own TLS 1.3
//! record layer (shared with REALITY) carries the traffic:
//!
//! * a per-connection key log hands us the client/server application
//!   traffic secrets (so KeyUpdate keeps working);
//! * we drive the rustls handshake ourselves, feeding it one TLS record
//!   at a time and stopping as soon as it is done, so nothing past the
//!   server's Finished is consumed (tokio-rustls keeps reading whatever is
//!   already there, e.g. a session ticket) and the record layer starts at
//!   the very next byte.
//!
//! Xray only allows Vision on TLS 1.3, so the handshake is TLS 1.3 only.

use std::io;
use std::sync::{Arc, Mutex};

use runnet_config::TlsConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::reality::tls13::{Keys, Suite, TlsStream, bad};

pub struct VisionTlsClient {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl VisionTlsClient {
    pub fn new(cfg: &TlsConfig, server: &str) -> io::Result<Self> {
        Ok(Self {
            config: runnet_core::tls::client_config_tls13(cfg, &[])?,
            name: runnet_core::tls::server_name(cfg, server)?,
        })
    }

    pub async fn connect(&self, mut tcp: TcpStream) -> io::Result<TlsStream> {
        let log = Arc::new(SecretLog::default());
        let mut config = (*self.config).clone();
        config.key_log = log.clone();
        let mut conn = ClientConnection::new(Arc::new(config), self.name.clone()).map_err(tls_err)?;
        handshake(&mut conn, &mut tcp).await?;
        let id = conn.negotiated_cipher_suite().map(|s| u16::from(s.suite())).ok_or_else(|| bad("no cipher suite"))?;
        let suite = Suite::from_id(id).ok_or_else(|| bad(format!("unsupported cipher suite {id:#06x}")))?;
        let (client, server) = log.take().ok_or_else(|| bad("traffic secrets not available"))?;
        Ok(TlsStream::new(tcp, Keys::new(suite, server), Keys::new(suite, client), Vec::new()))
    }
}

/// Runs the handshake, reading exactly one record per step.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut ClientConnection, io: &mut S) -> io::Result<()> {
    let mut out = Vec::new();
    loop {
        while conn.wants_write() {
            conn.write_tls(&mut out)?;
        }
        if !out.is_empty() {
            io.write_all(&out).await?;
            io.flush().await?;
            out.clear();
        }
        if !conn.is_handshaking() {
            return Ok(());
        }
        let mut rec = vec![0u8; 5];
        io.read_exact(&mut rec).await?;
        let len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        rec.resize(5 + len, 0);
        io.read_exact(&mut rec[5..]).await?;
        let mut r = &rec[..];
        while !r.is_empty() {
            conn.read_tls(&mut r)?;
            if let Err(e) = conn.process_new_packets() {
                // Send the alert rustls queued, then fail.
                while conn.wants_write() {
                    let _ = conn.write_tls(&mut out);
                }
                let _ = io.write_all(&out).await;
                return Err(tls_err(e));
            }
        }
    }
}

fn tls_err(e: rustls::Error) -> io::Error {
    let kind = match e {
        rustls::Error::InvalidCertificate(_) => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, format!("tls: {e}"))
}

/// Collects the first application traffic secrets of one connection.
#[derive(Debug, Default)]
struct SecretLog(Mutex<Secrets>);

#[derive(Debug, Default)]
struct Secrets {
    client: Option<Vec<u8>>,
    server: Option<Vec<u8>>,
}

impl SecretLog {
    fn take(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut g = self.0.lock().unwrap();
        Some((g.client.take()?, g.server.take()?))
    }
}

impl rustls::KeyLog for SecretLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        let mut g = self.0.lock().unwrap();
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => g.client = Some(secret.to_vec()),
            "SERVER_TRAFFIC_SECRET_0" => g.server = Some(secret.to_vec()),
            _ => {}
        }
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(label, "CLIENT_TRAFFIC_SECRET_0" | "SERVER_TRAFFIC_SECRET_0")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// The server sends data (half-RTT) in the same flight as its Finished,
    /// then a session ticket: the handshake must stop at Finished and our
    /// record layer must read the rest.
    #[tokio::test]
    async fn handshake_stops_at_finished() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut scfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        scfg.send_half_rtt_data = true;
        let scfg = Arc::new(scfg);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(scfg).unwrap();
            while !conn.wants_write() {
                conn.read_tls(&mut sock).unwrap();
                conn.process_new_packets().unwrap();
            }
            conn.writer().write_all(b"hello").unwrap();
            let mut flight = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut flight).unwrap();
            }
            sock.write_all(&flight).unwrap();
            let mut t = rustls::StreamOwned::new(conn, sock);
            let mut b = [0u8; 4];
            t.read_exact(&mut b).unwrap();
            t.write_all(&b).unwrap();
            t.conn.send_close_notify();
            t.flush().unwrap();
        });
        let dir = std::env::temp_dir().join(format!("runnet-vision-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, ck.cert.pem()).unwrap();
        let cfg =
            TlsConfig { sni: Some("test.local".into()), ca: Some(ca.display().to_string()), ..Default::default() };
        let client = VisionTlsClient::new(&cfg, "127.0.0.1").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let mut t = client.connect(TcpStream::connect(addr).await.unwrap()).await.unwrap();
        let mut b = [0u8; 5];
        t.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        t.write_all(b"ping").await.unwrap();
        t.flush().await.unwrap();
        let mut b = Vec::new();
        t.read_to_end(&mut b).await.unwrap();
        assert_eq!(b, b"ping");
        server.join().unwrap();
    }
}
