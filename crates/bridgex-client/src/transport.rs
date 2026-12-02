//! Transport security for control and data connections: TLS by default, plaintext only for
//! loopback or when explicitly requested.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig as TlsConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::error::ClientError;
use crate::ClientConfig;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Object-safe bundle of the stream traits both transports provide.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A control or data connection, TLS-wrapped or plain.
pub type BoxIo = Box<dyn Io>;

/// The host part of a `host:port` address (brackets of IPv6 literals removed).
pub(crate) fn host_of(server: &str) -> &str {
    let host = server.rsplit_once(':').map_or(server, |(h, _)| h);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether to speak TLS to `server`.
///
/// Plaintext needs `insecure_plaintext`, or a loopback host with no custom CA configured
/// (a CA means the operator expects TLS). Everything else is TLS.
pub(crate) fn use_tls(server: &str, insecure_plaintext: bool, has_ca: bool) -> bool {
    !(insecure_plaintext || (is_loopback_host(host_of(server)) && !has_ca))
}

/// Connects (and optionally secures) streams to one server. Cheap to clone; clones share the
/// TLS config, so data connections can resume the control connection's sessions.
#[derive(Clone)]
pub struct Dialer {
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer")
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

impl Dialer {
    pub(crate) async fn new(cfg: &ClientConfig) -> Result<Self, ClientError> {
        Self::for_server(&cfg.server, cfg.insecure_plaintext, cfg.ca_cert.as_deref()).await
    }

    /// Transport rules for `server` (`host:port`): TLS unless `insecure_plaintext` or a
    /// loopback host without `ca_cert`; `ca_cert` adds trusted roots to the built-in web roots.
    pub async fn for_server(
        server: &str,
        insecure_plaintext: bool,
        ca_cert: Option<&Path>,
    ) -> Result<Self, ClientError> {
        let has_ca = ca_cert.is_some();
        if !use_tls(server, insecure_plaintext, has_ca) {
            if !is_loopback_host(host_of(server)) {
                tracing::warn!(
                    server = %server,
                    "plaintext mode: token and tunneled traffic are NOT encrypted"
                );
            }
            return Ok(Self { tls: None });
        }
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = ca_cert {
            add_ca_file(&mut roots, path).await?;
        }
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let tls_cfg = TlsConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let host = host_of(server);
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| ClientError::InvalidServerName(host.to_owned()))?;
        Ok(Self {
            tls: Some((TlsConnector::from(Arc::new(tls_cfg)), name)),
        })
    }

    /// Secure a freshly connected socket (a no-op in plaintext mode).
    pub async fn wrap(&self, tcp: TcpStream) -> io::Result<BoxIo> {
        let Some((connector, name)) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let tls = timeout(HANDSHAKE_TIMEOUT, connector.connect(name.clone(), tcp))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(Box::new(tls))
    }
}

async fn add_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<(), ClientError> {
    let display = path.display().to_string();
    let pem = tokio::fs::read(path)
        .await
        .map_err(|source| ClientError::CaCert {
            path: display.clone(),
            source,
        })?;
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| ClientError::CaCert {
            path: display.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        })?;
        roots.add(cert)?;
        added += 1;
    }
    if added == 0 {
        return Err(ClientError::NoCaCerts(display));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_extraction() {
        assert_eq!(host_of("example.com:4321"), "example.com");
        assert_eq!(host_of("[::1]:4321"), "::1");
        assert_eq!(host_of("127.0.0.1:1"), "127.0.0.1");
        assert_eq!(host_of("example.com"), "example.com");
    }

    #[test]
    fn tls_unless_loopback_or_insecure() {
        assert!(use_tls("tunnel.example.com:4321", false, false));
        assert!(use_tls("10.0.0.5:4321", false, false));
        assert!(!use_tls("127.0.0.1:4321", false, false));
        assert!(!use_tls("localhost:4321", false, false));
        assert!(!use_tls("[::1]:4321", false, false));
        assert!(!use_tls("tunnel.example.com:4321", true, false));
        // A custom CA signals intent to use TLS even on loopback.
        assert!(use_tls("127.0.0.1:4321", false, true));
        assert!(!use_tls("127.0.0.1:4321", true, true));
    }
}
