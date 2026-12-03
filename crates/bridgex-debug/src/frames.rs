//! `frames`: speak just enough of the control protocol to print what a server sends.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use bridgex_client::Dialer;
use bridgex_proto::{
    write_frame, ClientMsg, FrameReader, ProtoError, Protocol, ServerMsg, PROTOCOL_VERSION,
};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// What to connect to and how.
pub struct Options {
    /// Server control address (`host:port`).
    pub addr: String,
    pub token: Option<String>,
    pub subdomain: Option<String>,
    pub duration: Duration,
    /// Extra trusted root certificates (PEM); also turns TLS on for loopback servers.
    pub ca_cert: Option<PathBuf>,
    /// Speak plaintext even to a non-loopback host.
    pub insecure_plaintext: bool,
}

/// Connect (TLS by default, same rules as the client), send `Hello` (and `OpenTunnel` when a
/// token is given), hand each decoded frame to `out` as one JSON line, answer pings, and stop
/// after `duration` or on close.
pub async fn run(opts: Options, mut out: impl FnMut(&str)) -> anyhow::Result<()> {
    let Options {
        addr,
        token,
        subdomain,
        duration,
        ca_cert,
        insecure_plaintext,
    } = opts;
    let dialer = Dialer::for_server(&addr, insecure_plaintext, ca_cert.as_deref()).await?;
    let tcp = timeout(Duration::from_secs(5), TcpStream::connect(addr.as_str()))
        .await
        .context("connect timed out")?
        .with_context(|| format!("connecting to {addr}"))?;
    let stream = dialer
        .wrap(tcp)
        .await
        .with_context(|| format!("TLS handshake with {addr}"))?;
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = FrameReader::new(rd);

    let hello = ClientMsg::Hello {
        version: PROTOCOL_VERSION,
        client: concat!("bridgex-debug/", env!("CARGO_PKG_VERSION")).to_owned(),
    };
    out(&frame_line("->", &hello)?);
    write_frame(&mut wr, &hello).await?;

    if let Some(token) = token {
        let open = ClientMsg::OpenTunnel {
            protocol: Protocol::Http,
            subdomain,
            cname: None,
            token,
        };
        // The token is deliberately not echoed.
        out("-> {\"type\":\"open_tunnel\",...}");
        write_frame(&mut wr, &open).await?;
    } else if subdomain.is_some() {
        bail!("--subdomain needs --token");
    }

    let deadline = tokio::time::sleep(duration);
    tokio::pin!(deadline);
    loop {
        let msg = tokio::select! {
            () = &mut deadline => return Ok(()),
            res = rd.read::<ServerMsg>() => match res {
                Ok(m) => m,
                Err(ProtoError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    out("(server closed the connection)");
                    return Ok(());
                }
                Err(e) => return Err(e).context("reading frame"),
            },
        };
        out(&frame_line("<-", &msg)?);
        if let ServerMsg::Ping { nonce } = msg {
            write_frame(&mut wr, &ClientMsg::Pong { nonce }).await?;
        }
    }
}

fn frame_line<T: serde::Serialize>(dir: &str, msg: &T) -> anyhow::Result<String> {
    Ok(format!("{dir} {}", serde_json::to_string(msg)?))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bridgex_proto::write_frame;
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// Minimal TLS "server": answers `Hello` with `Welcome`, then hangs up.
    async fn welcome_server(cert_pem: &str, key_pem: &str) -> std::net::SocketAddr {
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(sock).await.unwrap();
            let (rd, mut wr) = tokio::io::split(tls);
            let mut rd = FrameReader::new(rd);
            let _hello: ClientMsg = rd.read().await.unwrap();
            let welcome = ServerMsg::Welcome {
                version: PROTOCOL_VERSION,
                server: "test".into(),
                heartbeat_secs: 15,
            };
            write_frame(&mut wr, &welcome).await.unwrap();
            tokio::io::AsyncWriteExt::shutdown(&mut wr).await.unwrap();
        });
        addr
    }

    fn options(addr: String, ca_cert: Option<PathBuf>) -> Options {
        Options {
            addr,
            token: None,
            subdomain: None,
            duration: Duration::from_secs(5),
            ca_cert,
            insecure_plaintext: false,
        }
    }

    #[tokio::test]
    async fn frames_speaks_tls_with_ca_cert_and_prints_welcome() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (cert_pem, key_pem) = (ck.cert.pem(), ck.key_pair.serialize_pem());
        let addr = welcome_server(&cert_pem, &key_pem).await;
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, &cert_pem).unwrap();

        let mut lines = Vec::new();
        run(
            options(format!("localhost:{}", addr.port()), Some(ca)),
            |l| lines.push(l.to_owned()),
        )
        .await
        .unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("<- ") && l.contains("\"welcome\"")),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn frames_refuses_an_untrusted_tls_server() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let addr = welcome_server(&ck.cert.pem(), &ck.key_pair.serialize_pem()).await;
        // Trusting some other CA must not make this self-signed certificate acceptable.
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("other.pem");
        std::fs::write(&ca, other.cert.pem()).unwrap();
        let opts = options(format!("localhost:{}", addr.port()), Some(ca));
        assert!(run(opts, |_| {}).await.is_err());
    }

    fn plain(addr: std::net::SocketAddr, token: Option<&str>) -> Options {
        Options {
            addr: addr.to_string(),
            token: token.map(Into::into),
            subdomain: Some("abc".into()),
            duration: Duration::from_secs(5),
            ca_cert: None,
            insecure_plaintext: true,
        }
    }

    #[tokio::test]
    async fn token_opens_tunnel_without_echoing_it_and_pings_are_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = tokio::io::split(sock);
            let mut rd = FrameReader::new(rd);
            let hello: ClientMsg = rd.read().await.unwrap();
            let open: ClientMsg = rd.read().await.unwrap();
            write_frame(&mut wr, &ServerMsg::Ping { nonce: 77 })
                .await
                .unwrap();
            let pong: ClientMsg = rd.read().await.unwrap();
            (hello, open, pong)
        });
        let mut lines = Vec::new();
        run(plain(addr, Some("s3cret-token")), |l| {
            lines.push(l.to_owned())
        })
        .await
        .unwrap();
        let (hello, open, pong) = server.await.unwrap();
        assert!(matches!(hello, ClientMsg::Hello { .. }));
        assert!(
            matches!(&open, ClientMsg::OpenTunnel { token, subdomain: Some(s), .. } if token == "s3cret-token" && s == "abc"),
            "{open:?}"
        );
        assert!(matches!(pong, ClientMsg::Pong { nonce: 77 }));
        let all = lines.join("\n");
        assert!(!all.contains("s3cret-token"), "token leaked: {all}");
        assert!(all.contains("open_tunnel"), "{all}");
        assert!(all.contains("\"ping\""), "{all}");
        assert!(all.contains("(server closed the connection)"), "{all}");
    }

    #[tokio::test]
    async fn garbage_frame_is_a_read_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let _ =
                tokio::io::AsyncWriteExt::write_all(&mut sock, b"\xff\xff\xff\xff garbage").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let mut o = plain(addr, None);
        o.subdomain = None;
        let err = run(o, |_| {}).await.unwrap_err();
        assert!(format!("{err:#}").contains("reading frame"), "{err:#}");
    }

    #[tokio::test]
    async fn refused_connection_names_the_address() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let mut o = plain(addr, None);
        o.subdomain = None;
        let err = run(o, |_| {}).await.unwrap_err();
        assert!(format!("{err:#}").contains(&addr.to_string()), "{err:#}");
    }

    #[tokio::test]
    async fn stops_after_duration_when_server_stays_silent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut o = plain(addr, None);
        o.subdomain = None;
        o.duration = Duration::from_millis(200);
        let started = std::time::Instant::now();
        run(o, |_| {}).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
