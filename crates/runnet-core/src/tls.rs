//! Shared TLS client for TLS-based protocols (VLESS, AnyTLS, Hysteria2).

use std::io;
use std::sync::Arc;

use runnet_config::TlsConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Accepts any certificate but still checks handshake signatures, so the
/// peer must own the key of the certificate it presents.
#[derive(Debug)]
struct NoCertCheck(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NoCertCheck {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// rustls client config from node settings. `default_alpn` applies when the
/// node sets none (e.g. `h3` for Hysteria2).
pub fn client_config(cfg: &TlsConfig, default_alpn: &[&str]) -> io::Result<Arc<ClientConfig>> {
    build_config(cfg, default_alpn, rustls::DEFAULT_VERSIONS)
}

/// Like [`client_config`] but TLS 1.3 only.
pub fn client_config_tls13(cfg: &TlsConfig, default_alpn: &[&str]) -> io::Result<Arc<ClientConfig>> {
    build_config(cfg, default_alpn, &[&rustls::version::TLS13])
}

fn build_config(
    cfg: &TlsConfig,
    default_alpn: &[&str],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> io::Result<Arc<ClientConfig>> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(|e| invalid(e.to_string()))?;
    let mut config = if cfg.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertCheck(provider.signature_verification_algorithms)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        if let Some(path) = &cfg.ca {
            let pem = std::fs::read(path).map_err(|e| invalid(format!("tls ca {path}: {e}")))?;
            let mut added = 0;
            for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
                let cert: CertificateDer<'static> = cert.map_err(|e| invalid(format!("tls ca {path}: {e}")))?;
                roots.add(cert).map_err(|e| invalid(format!("tls ca {path}: {e}")))?;
                added += 1;
            }
            if added == 0 {
                return Err(invalid(format!("tls ca {path}: no certificate found")));
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let alpn: Vec<Vec<u8>> = if cfg.alpn.is_empty() {
        default_alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    } else {
        cfg.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

/// Server name to present: the configured SNI or the server address.
pub fn server_name(cfg: &TlsConfig, server: &str) -> io::Result<ServerName<'static>> {
    let name = cfg.sni.clone().unwrap_or_else(|| server.to_string());
    ServerName::try_from(name.clone()).map_err(|_| invalid(format!("invalid TLS server name `{name}`")))
}

#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl TlsClient {
    pub fn new(cfg: &TlsConfig, server: &str, default_alpn: &[&str]) -> io::Result<Self> {
        Ok(Self { connector: TlsConnector::from(client_config(cfg, default_alpn)?), name: server_name(cfg, server)? })
    }

    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S) -> io::Result<TlsStream<S>> {
        self.connector.connect(self.name.clone(), stream).await
    }
}
