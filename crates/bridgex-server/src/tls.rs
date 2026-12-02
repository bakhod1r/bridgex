//! TLS termination for the public HTTPS listener and the control/data listeners.
//!
//! One certificate (normally a wildcard for `*.domain`) serves every tunnel host, so no SNI
//! dispatch is needed. The plaintext stream is handed to the same routing as plain HTTP.
//! The control and data listeners reuse the same certificate, so it must also cover the
//! hostname clients use to reach the control port.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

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

/// Acceptors built from one certificate.
#[derive(Clone)]
pub struct Acceptors {
    /// Public HTTPS: raw HTTP/1.1 is spliced, so only `http/1.1` is offered via ALPN.
    pub public: TlsAcceptor,
    /// Control and data connections: the bridgex protocol, no ALPN.
    pub internal: TlsAcceptor,
}

/// Build acceptors from PEM files (certificate chain, then private key).
pub async fn load_acceptors(cert: &Path, key: &Path) -> Result<Acceptors, TlsError> {
    let read = |path: &Path| {
        let path = path.to_owned();
        async move {
            tokio::fs::read(&path)
                .await
                .map_err(|source| TlsError::Read { path, source })
        }
    };
    let cert_pem = read(cert).await?;
    let key_pem = read(key).await?;
    acceptors_from_pem(&cert_pem, &key_pem, cert, key)
}

fn acceptors_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_path: &Path,
    key_path: &Path,
) -> Result<Acceptors, TlsError> {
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

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let build = |chain, key| -> Result<ServerConfig, rustls::Error> {
        ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)
    };
    let internal = build(chain.clone(), key.clone_key())?;
    let mut public = build(chain, key)?;
    // The tunnel splices raw HTTP/1.1; never negotiate h2.
    public.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Acceptors {
        public: TlsAcceptor::from(Arc::new(public)),
        internal: TlsAcceptor::from(Arc::new(internal)),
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
}
