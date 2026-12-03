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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

    fn self_signed() -> (String, rcgen::CertifiedKey) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        (ck.cert.pem(), ck)
    }

    #[tokio::test]
    async fn plaintext_dialer_passes_stream_through() {
        let d = Dialer::for_server("127.0.0.1:1", false, None)
            .await
            .unwrap();
        assert!(format!("{d:?}").contains("tls: false"));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut srv, _) = l.accept().await.unwrap();
        let mut wrapped = d.wrap(tcp).await.unwrap();
        wrapped.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        srv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[tokio::test]
    async fn remote_host_gets_tls_dialer_even_without_ca() {
        let d = Dialer::for_server("tunnel.example.com:4321", false, None)
            .await
            .unwrap();
        assert!(format!("{d:?}").contains("tls: true"));
    }

    #[tokio::test]
    async fn invalid_server_name_is_fatal() {
        let err = Dialer::for_server("bad host name:1", false, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ClientError::InvalidServerName(h) if h == "bad host name"),
            "{err:?}"
        );
        assert!(err.is_fatal());
    }

    #[tokio::test]
    async fn ca_file_missing_empty_and_garbage_are_fatal_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none.pem");
        let err = Dialer::for_server("127.0.0.1:1", false, Some(&missing))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ClientError::CaCert { source, .. } if source.kind() == io::ErrorKind::NotFound),
            "{err:?}"
        );
        assert!(err.to_string().contains("none.pem"));

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "no certificates in here\n").unwrap();
        let err = Dialer::for_server("127.0.0.1:1", false, Some(&empty))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::NoCaCerts(_)), "{err:?}");
        assert!(err.is_fatal());

        let bad = dir.path().join("bad.pem");
        std::fs::write(
            &bad,
            "-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = Dialer::for_server("127.0.0.1:1", false, Some(&bad))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ClientError::CaCert { source, .. } if source.kind() == io::ErrorKind::InvalidData),
            "{err:?}"
        );

        // Valid PEM but not a certificate the trust store accepts.
        let notcert = dir.path().join("junk.pem");
        std::fs::write(
            &notcert,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = Dialer::for_server("127.0.0.1:1", false, Some(&notcert))
            .await
            .unwrap_err();
        assert!(err.is_fatal(), "{err:?}");
    }

    #[tokio::test]
    async fn tls_dialer_handshakes_only_with_trusted_ca() {
        let (pem, ck) = self_signed();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, &pem).unwrap();

        let key =
            tokio_rustls::rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der())
                .unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let server_cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut t) = acceptor.accept(s).await {
                        let _ = t.write_all(b"ok").await;
                        let _ = t.shutdown().await;
                    }
                });
            }
        });
        let server = format!("localhost:{}", addr.port());

        // Trusted: handshake succeeds and bytes flow.
        let d = Dialer::for_server(&server, false, Some(&ca)).await.unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut t = d.wrap(tcp).await.unwrap();
        let mut got = String::new();
        t.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, "ok");

        // A different CA is not trusted for this server's certificate.
        let (other_pem, _) = self_signed();
        let other = dir.path().join("other.pem");
        std::fs::write(&other, other_pem).unwrap();
        let d = Dialer::for_server(&server, false, Some(&other))
            .await
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            d.wrap(tcp).await.is_err(),
            "untrusted cert must be rejected"
        );
    }

    #[tokio::test]
    async fn tls_wrap_fails_when_peer_is_not_tls() {
        let d = Dialer::for_server("tunnel.example.com:1", false, None)
            .await
            .unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut srv, _) = l.accept().await.unwrap();
        tokio::spawn(async move {
            let _ = srv.write_all(b"HTTP/1.1 400 nope\r\n\r\n").await;
            let _ = srv.shutdown().await;
        });
        assert!(d.wrap(tcp).await.is_err());
    }
}
