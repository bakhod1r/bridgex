#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{
    write_frame, ClientMsg, ErrorCode, FrameReader, Pair, Protocol, ServerMsg, PROTOCOL_VERSION,
};
use bridgex_server::{Config, TokenFileAuth};
use sha2::{Digest, Sha256};
use tokio::io::{
    copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub const DOMAIN: &str = "test.local";
pub const TOKEN: &str = "test-token-not-secret";
pub const T: Duration = Duration::from_secs(10);

pub struct TestServer {
    pub control: SocketAddr,
    pub http: SocketAddr,
    pub https: Option<SocketAddr>,
    pub admin: SocketAddr,
    pub shutdown: CancellationToken,
    pub join: JoinHandle<()>,
    pub server: Arc<bridgex_server::RunningServer>,
}

pub async fn spawn_server(tweak: impl FnOnce(&mut Config)) -> TestServer {
    try_spawn_server(tweak).await.unwrap()
}

/// Like [`spawn_server`] but returns bind failures (e.g. rebinding a just-freed port).
pub async fn try_spawn_server(
    tweak: impl FnOnce(&mut Config),
) -> Result<TestServer, bridgex_server::ServerError> {
    let mut cfg = Config::new(DOMAIN, "unused.toml");
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.private_port_range = [0, 0];
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_tcp_port_range = [0, 0];
    cfg.admin_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.limits.shutdown_grace_secs = 5;
    tweak(&mut cfg);
    let hash = hex::encode(Sha256::digest(TOKEN.as_bytes()));
    let auth = TokenFileAuth::from_toml_str(&format!(
        "[[user]]\nid = \"alice\"\ntoken_sha256 = \"{hash}\"\n"
    ))
    .unwrap();
    let shutdown = CancellationToken::new();
    let server = bridgex_server::start(cfg, Arc::new(auth), shutdown.clone()).await?;
    let (control, http, https) = (server.control_addr, server.http_addr, server.https_addr);
    let admin = server.admin_addr.expect("admin enabled");
    let server = Arc::new(server);
    let s2 = Arc::clone(&server);
    let join = tokio::spawn(async move {
        s2.wait().await;
    });
    Ok(TestServer {
        control,
        http,
        https,
        admin,
        shutdown,
        join,
        server,
    })
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;
pub type Reader = ReadHalf<BoxIo>;
pub type Writer = WriteHalf<BoxIo>;

pub struct Client {
    pub reader: FrameReader<Reader>,
    pub writer: Writer,
    /// Also used for data connections (`forward_loop`).
    pub tls: Option<TlsConnector>,
}

/// Client-side TLS trusting only `pki`'s certificate.
pub fn connector(pki: &SelfSigned) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pki.cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

/// Dial `addr`, wrapping in TLS (SNI `localhost`) when a connector is given.
pub async fn dial(addr: impl tokio::net::ToSocketAddrs, tls: Option<&TlsConnector>) -> BoxIo {
    let tcp = TcpStream::connect(addr).await.unwrap();
    match tls {
        None => Box::new(tcp),
        Some(c) => Box::new(
            c.connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap(),
        ),
    }
}

#[derive(Clone, Debug)]
pub struct Opened {
    pub tunnel_id: String,
    pub hostname: String,
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub tls: bool,
}

pub async fn recv(reader: &mut FrameReader<Reader>) -> ServerMsg {
    timeout(T, reader.read())
        .await
        .expect("recv timeout")
        .expect("recv")
}

pub async fn send(w: &mut Writer, m: &ClientMsg) {
    write_frame(w, m).await.unwrap();
}

pub async fn connect(addr: SocketAddr) -> Client {
    connect_via(addr, None).await
}

pub async fn connect_via(addr: SocketAddr, tls: Option<&TlsConnector>) -> Client {
    let (r, mut w) = tokio::io::split(dial(addr, tls).await);
    let mut reader = FrameReader::new(r);
    send(
        &mut w,
        &ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            client: "test/0".into(),
        },
    )
    .await;
    assert!(matches!(recv(&mut reader).await, ServerMsg::Welcome { .. }));
    Client {
        reader,
        writer: w,
        tls: tls.cloned(),
    }
}

pub async fn open(
    addr: SocketAddr,
    subdomain: Option<&str>,
    token: &str,
) -> Result<(Client, Opened), (ErrorCode, String)> {
    open_with(addr, Protocol::Http, subdomain, token).await
}

pub async fn open_tcp(
    addr: SocketAddr,
    token: &str,
) -> Result<(Client, Opened), (ErrorCode, String)> {
    open_with(addr, Protocol::Tcp, None, token).await
}

pub async fn open_with(
    addr: SocketAddr,
    protocol: Protocol,
    subdomain: Option<&str>,
    token: &str,
) -> Result<(Client, Opened), (ErrorCode, String)> {
    open_via(addr, protocol, subdomain, token, None).await
}

pub async fn open_via(
    addr: SocketAddr,
    protocol: Protocol,
    subdomain: Option<&str>,
    token: &str,
    tls: Option<&TlsConnector>,
) -> Result<(Client, Opened), (ErrorCode, String)> {
    let mut c = connect_via(addr, tls).await;
    send(
        &mut c.writer,
        &ClientMsg::OpenTunnel {
            protocol,
            subdomain: subdomain.map(str::to_owned),
            cname: None,
            token: token.into(),
        },
    )
    .await;
    match recv(&mut c.reader).await {
        ServerMsg::TunnelOpened {
            tunnel_id,
            hostname,
            private_port,
            public_port,
            tls,
            ..
        } => Ok((
            c,
            Opened {
                tunnel_id,
                hostname,
                private_port,
                public_port,
                tls,
            },
        )),
        ServerMsg::Error { code, message } => Err((code, message)),
        other => panic!("unexpected {other:?}"),
    }
}

/// PEM certificate (also the trust root) and key files for `*.{DOMAIN}`, written into `dir`.
pub struct SelfSigned {
    pub cert_path: std::path::PathBuf,
    pub key_path: std::path::PathBuf,
    pub cert_pem: String,
}

pub fn self_signed(dir: &std::path::Path) -> SelfSigned {
    let ck = rcgen::generate_simple_self_signed(vec![
        format!("*.{DOMAIN}"),
        "localhost".into(),
        "127.0.0.1".into(),
    ])
    .unwrap();
    let cert_pem = ck.cert.pem();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, ck.key_pair.serialize_pem()).unwrap();
    SelfSigned {
        cert_path,
        key_path,
        cert_pem,
    }
}

/// Enable HTTPS on an ephemeral port using `pki`; control and data stay plaintext.
pub fn enable_tls(cfg: &mut Config, pki: &SelfSigned) {
    enable_control_tls(cfg, pki);
    cfg.https_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.control_tls = Some(false);
}

/// Load `pki` for the control and data listeners only (no HTTPS listener).
pub fn enable_control_tls(cfg: &mut Config, pki: &SelfSigned) {
    cfg.tls_cert = Some(pki.cert_path.clone());
    cfg.tls_key = Some(pki.key_path.clone());
}

/// TCP echo server on an ephemeral port.
pub async fn spawn_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Fake client: answers pings and forwards each connection to `local`.
pub fn forward_loop(mut c: Client, o: Opened, local: SocketAddr) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(msg) = c.reader.read::<ServerMsg>().await {
            match msg {
                ServerMsg::ConnectionReceived { conn_id, .. } => {
                    let (id, port, tls) = (o.tunnel_id.clone(), o.private_port, c.tls.clone());
                    tokio::spawn(async move {
                        let mut l = TcpStream::connect(local).await.unwrap();
                        let mut d = dial(("127.0.0.1", port), tls.as_ref()).await;
                        write_frame(
                            &mut d,
                            &Pair {
                                conn_id,
                                tunnel_id: id,
                            },
                        )
                        .await
                        .unwrap();
                        let _ = copy_bidirectional(&mut l, &mut d).await;
                    });
                }
                ServerMsg::Ping { nonce } => send(&mut c.writer, &ClientMsg::Pong { nonce }).await,
                _ => {}
            }
        }
    })
}

/// Minimal HTTP server: `hello from <path>`, closes after each response.
pub async fn spawn_http_hello() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&buf);
                let path = line.split_whitespace().nth(1).unwrap_or("?").to_owned();
                let body = format!("hello from {path}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// Send raw bytes in `parts` (pausing between them) and return the full response text.
pub async fn raw_request(addr: SocketAddr, parts: &[&[u8]]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    for p in parts {
        s.write_all(p).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let mut out = Vec::new();
    timeout(T, s.read_to_end(&mut out))
        .await
        .expect("response timeout")
        .ok();
    String::from_utf8_lossy(&out).into_owned()
}

pub async fn http_get(addr: SocketAddr, host: &str, path: &str) -> String {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    raw_request(addr, &[req.as_bytes()]).await
}

pub fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
