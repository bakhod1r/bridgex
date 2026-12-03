//! TLS termination for the public HTTPS listener and the control/data listeners.
//!
//! One certificate (normally a wildcard for `*.domain`) serves every tunnel host, so no SNI
//! dispatch is needed. The plaintext stream is handed to the same routing as plain HTTP.
//! The control and data listeners reuse the same certificate, so it must also cover the
//! hostname clients use to reach the control port.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{timeout, MissedTickBehavior};
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tokio_util::sync::CancellationToken;

/// Upper bound for a TLS handshake; silent peers are dropped after this.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Failures while loading certificate material.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("no certificate found in {0}")]
    NoCertificate(PathBuf),
    #[error("no private key found in {0}")]
    NoPrivateKey(PathBuf),
    #[error("invalid certificate or key: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Why a handshake did not complete.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("tls handshake timed out")]
    Timeout,
    #[error("tls handshake failed: {0}")]
    Failed(#[from] io::Error),
}

/// An accepted connection (public, control or data), plain or TLS-wrapped.
#[derive(Debug)]
pub enum PublicStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl PublicStream {
    /// Complete the TLS handshake on `sock` within [`HANDSHAKE_TIMEOUT`].
    pub async fn accept_tls(
        acceptor: &TlsAcceptor,
        sock: TcpStream,
    ) -> Result<Self, HandshakeError> {
        let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(sock))
            .await
            .map_err(|_| HandshakeError::Timeout)??;
        Ok(Self::Tls(Box::new(tls)))
    }
}

impl AsyncRead for PublicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PublicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

/// Serves the current certificate; swapped atomically on reload. Handshakes in flight keep the
/// key they already resolved, so a reload never disturbs established connections.
#[derive(Debug)]
struct ReloadableCert {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCert {
    fn replace(&self, key: CertifiedKey) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(key);
    }
}

impl ResolvesServerCert for ReloadableCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Short critical section, never held across an await point.
        Some(Arc::clone(
            &self.current.read().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

/// Re-reads the certificate and key files and swaps them into every acceptor built by
/// [`load_acceptors`]. A failed reload leaves the previous certificate in place.
#[derive(Clone)]
pub struct CertReloader {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    resolver: Arc<ReloadableCert>,
}

impl CertReloader {
    /// Load both files and swap the result in, or return why it was refused.
    pub async fn reload(&self) -> Result<(), TlsError> {
        let (cert_pem, key_pem) = read_pair(&self.cert, &self.key).await?;
        let key = certified_key(&self.provider, &cert_pem, &key_pem, &self.cert, &self.key)?;
        self.resolver.replace(key);
        Ok(())
    }

    /// Modification times of the certificate and key, `None` while either is unreadable.
    async fn stamp(&self) -> Option<(SystemTime, SystemTime)> {
        let mtime = |p: &Path| {
            let p = p.to_owned();
            async move { tokio::fs::metadata(p).await.ok()?.modified().ok() }
        };
        Some((mtime(&self.cert).await?, mtime(&self.key).await?))
    }

    /// Poll the files every `every` and reload when either changed, until `stop` fires.
    pub async fn watch(self, every: Duration, stop: CancellationToken) {
        let mut seen = self.stamp().await;
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                _ = tick.tick() => {}
            }
            let now = self.stamp().await;
            if now.is_none() || now == seen {
                continue;
            }
            // Recorded even on failure: a half-written pair is retried when the next file lands.
            seen = now;
            match self.reload().await {
                Ok(()) => tracing::info!("tls certificate reloaded (files changed)"),
                Err(e) => tracing::error!(
                    error = %e,
                    "tls certificate reload failed; keeping previous certificate"
                ),
            }
        }
    }
}

/// Acceptors built from one certificate.
#[derive(Clone)]
pub struct Acceptors {
    /// Public HTTPS: raw HTTP/1.1 is spliced, so only `http/1.1` is offered via ALPN.
    pub public: TlsAcceptor,
    /// Control and data connections: the bridgex protocol, no ALPN.
    pub internal: TlsAcceptor,
    /// Hot-swaps the certificate behind both acceptors.
    pub reloader: CertReloader,
}

async fn read_pair(cert: &Path, key: &Path) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    let read = |path: &Path| {
        let path = path.to_owned();
        async move {
            tokio::fs::read(&path)
                .await
                .map_err(|source| TlsError::Read { path, source })
        }
    };
    Ok((read(cert).await?, read(key).await?))
}

/// Build acceptors from PEM files (certificate chain, then private key).
pub async fn load_acceptors(cert: &Path, key: &Path) -> Result<Acceptors, TlsError> {
    let (cert_pem, key_pem) = read_pair(cert, key).await?;
    acceptors_from_pem(&cert_pem, &key_pem, cert, key)
}

fn certified_key(
    provider: &CryptoProvider,
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_path: &Path,
    key_path: &Path,
) -> Result<CertifiedKey, TlsError> {
    let read_err = |path: &Path, e: rustls::pki_types::pem::Error| TlsError::Read {
        path: path.to_owned(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
    };
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| read_err(cert_path, e))?;
    if chain.is_empty() {
        return Err(TlsError::NoCertificate(cert_path.to_owned()));
    }
    let key = match PrivateKeyDer::from_pem_slice(key_pem) {
        Ok(key) => key,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => {
            return Err(TlsError::NoPrivateKey(key_path.to_owned()));
        }
        Err(e) => return Err(read_err(key_path, e)),
    };
    let signing = provider.key_provider.load_private_key(key)?;
    let certified = CertifiedKey::new(chain, signing);
    certified.keys_match()?;
    Ok(certified)
}

fn acceptors_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_path: &Path,
    key_path: &Path,
) -> Result<Acceptors, TlsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = certified_key(&provider, cert_pem, key_pem, cert_path, key_path)?;
    let resolver = Arc::new(ReloadableCert {
        current: RwLock::new(Arc::new(key)),
    });
    let build = || -> Result<ServerConfig, rustls::Error> {
        Ok(ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>))
    };
    let internal = build()?;
    let mut public = build()?;
    // The tunnel splices raw HTTP/1.1; never negotiate h2.
    public.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Acceptors {
        public: TlsAcceptor::from(Arc::new(public)),
        internal: TlsAcceptor::from(Arc::new(internal)),
        reloader: CertReloader {
            cert: cert_path.to_owned(),
            key: key_path.to_owned(),
            provider,
            resolver,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_mismatched_material() {
        let (c, k) = (Path::new("c.pem"), Path::new("k.pem"));
        assert!(matches!(
            acceptors_from_pem(b"", b"", c, k),
            Err(TlsError::NoCertificate(_))
        ));
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        let pem = cert.cert.pem();
        assert!(matches!(
            acceptors_from_pem(pem.as_bytes(), b"", c, k),
            Err(TlsError::NoPrivateKey(_))
        ));
        let key = cert.key_pair.serialize_pem();
        assert!(acceptors_from_pem(pem.as_bytes(), key.as_bytes(), c, k).is_ok());
        let other = rcgen::generate_simple_self_signed(vec!["b.test".into()]).unwrap();
        assert!(matches!(
            acceptors_from_pem(
                pem.as_bytes(),
                other.key_pair.serialize_pem().as_bytes(),
                c,
                k
            ),
            Err(TlsError::Rustls(_))
        ));
    }

    #[test]
    fn malformed_pem_blocks_are_read_errors_naming_the_file() {
        let (c, k) = (Path::new("c.pem"), Path::new("k.pem"));
        let bad_cert = b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
        match acceptors_from_pem(bad_cert, b"", c, k) {
            Err(TlsError::Read { path, .. }) => assert_eq!(path, c),
            other => panic!("{:?}", other.err()),
        }
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        let bad_key = b"-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n";
        match acceptors_from_pem(cert.cert.pem().as_bytes(), bad_key, c, k) {
            Err(TlsError::Read { path, .. }) => assert_eq!(path, k),
            other => panic!("{:?}", other.err()),
        }
        // Well-formed PEM wrapper around bytes that are not a key.
        let junk_key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(acceptors_from_pem(cert.cert.pem().as_bytes(), junk_key, c, k).is_err());
    }

    #[tokio::test]
    async fn load_acceptors_reports_missing_files_with_their_path() {
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        match load_acceptors(&c, &k).await {
            Err(TlsError::Read { path, .. }) => assert_eq!(path, c),
            other => panic!("{:?}", other.err()),
        }
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        std::fs::write(&c, cert.cert.pem()).unwrap();
        match load_acceptors(&c, &k).await {
            Err(TlsError::Read { path, .. }) => assert_eq!(path, k),
            other => panic!("{:?}", other.err()),
        }
        std::fs::write(&k, cert.key_pair.serialize_pem()).unwrap();
        let acc = load_acceptors(&c, &k).await.unwrap();
        acc.reloader.reload().await.unwrap();
        std::fs::remove_file(&k).unwrap();
        assert!(acc.reloader.reload().await.is_err());
    }
}
