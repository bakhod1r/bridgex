//! End to end: real server + real client + local HTTP service, all in one process
//! (plus the compiled `bridgex` binary for CLI behaviour).

// Reuse the server crate's harness (server spawner, HTTP helpers, echo service).
#[path = "../../bridgex-server/tests/common/mod.rs"]
mod common;

use std::net::SocketAddr;
use std::process::Stdio;
use std::time::{Duration, Instant};

use bridgex_client::{ClientConfig, ClientError, TunnelSpec};
use bridgex_proto::{ErrorCode, Protocol};
use common::*;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

fn cfg(
    server: SocketAddr,
    token: &str,
    subdomain: Option<&str>,
    local: SocketAddr,
) -> ClientConfig {
    ClientConfig {
        server: server.to_string(),
        token: token.into(),
        spec: TunnelSpec {
            protocol: Protocol::Http,
            subdomain: subdomain.map(Into::into),
            cname: None,
            local_host: local.ip().to_string(),
            local_port: local.port(),
        },
        reconnect: true,
        insecure_plaintext: true,
        ca_cert: None,
    }
}

/// A loopback address where connecting is refused immediately. Port 1 is privileged, so the OS never
/// hands it out as an ephemeral port. The earlier bind-then-drop trick let a parallel test in this
/// process (or another process) re-bind the "dead" port, turning the expected 502 into a 200 now
/// and then. (A bound-but-not-listening socket is no substitute: macOS leaves the SYN hanging.)
fn refused_addr() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

#[tokio::test]
async fn single_and_concurrent_requests() {
    let srv = spawn_server(|c| c.limits.conns_per_ip_per_tunnel = 0).await;
    let local = spawn_http_hello().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("foo"), local),
        shutdown.clone(),
    );
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    assert_eq!(info.hostname, "foo.test.local");
    assert_eq!(info.public_url(), "http://foo.test.local");

    let resp = http_get(srv.http, "foo.test.local", "/x").await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert!(resp.ends_with("hello from /x"), "{resp}");

    let tasks: Vec<_> = (0..50)
        .map(|i| {
            let addr = srv.http;
            tokio::spawn(async move { http_get(addr, "foo.test.local", &format!("/{i}")).await })
        })
        .collect();
    for (i, t) in tasks.into_iter().enumerate() {
        let resp = t.await.unwrap();
        assert!(resp.ends_with(&format!("hello from /{i}")), "{resp}");
    }

    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn local_service_down_gives_fast_502() {
    let srv = spawn_server(|_| {}).await;
    let dead = refused_addr();
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("down"), dead),
        shutdown.clone(),
    );
    let info = timeout(T, client.opened()).await.unwrap().unwrap();

    let t0 = Instant::now();
    let resp = http_get(srv.http, &info.hostname, "/").await;
    assert_eq!(status(&resp), 502, "{resp}");
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "took {:?}",
        t0.elapsed()
    );

    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn bad_token_is_fatal_without_retry() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let client = bridgex_client::spawn(
        cfg(srv.control, "wrong", Some("foo"), local),
        CancellationToken::new(),
    );
    // Retrying would take >= 0.5 s; a fatal error returns immediately.
    let err = timeout(Duration::from_millis(400), client.wait())
        .await
        .expect("client must not retry")
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.is_fatal());
}

#[tokio::test]
async fn invalid_subdomain_is_fatal_taken_is_not_retried_on_first_connect() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let bad = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("www"), local),
        CancellationToken::new(),
    );
    let err = timeout(T, bad.wait()).await.unwrap().unwrap_err();
    assert!(err.is_fatal(), "{err:?}");

    let shutdown = CancellationToken::new();
    let mut first = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("dup"), local),
        shutdown.clone(),
    );
    timeout(T, first.opened()).await.unwrap().unwrap();
    let second = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("dup"), local),
        CancellationToken::new(),
    );
    let err = timeout(T, second.wait()).await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Rejected {
                code: ErrorCode::SubdomainTaken,
                ..
            }
        ),
        "{err:?}"
    );
    shutdown.cancel();
    first.wait().await.unwrap();
}

#[tokio::test]
async fn clean_shutdown_removes_tunnel() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(cfg(srv.control, TOKEN, None, local), shutdown.clone());
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    assert_eq!(srv.server.active_tunnels(), 1);

    shutdown.cancel();
    timeout(Duration::from_secs(2), client.wait())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..50 {
        if srv.server.active_tunnels() == 0 {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(srv.server.active_tunnels(), 0);
    assert_eq!(status(&http_get(srv.http, &info.hostname, "/").await), 404);
}

#[tokio::test]
async fn reconnects_after_server_restart_with_same_hostname() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let shutdown = CancellationToken::new();
    // No subdomain requested: the client must pin the random one it was given.
    let mut client = bridgex_client::spawn(cfg(srv.control, TOKEN, None, local), shutdown.clone());
    let first = timeout(T, client.opened()).await.unwrap().unwrap();

    let control = srv.control;
    srv.shutdown.cancel();
    timeout(T, srv.join).await.unwrap().unwrap();

    // The OS may hold the port briefly after the old listener closed; retry the rebind.
    let mut attempts = 0;
    let srv2 = loop {
        match try_spawn_server(move |c| c.control_addr = control).await {
            Ok(s) => break s,
            Err(e) if attempts < 40 => {
                attempts += 1;
                eprintln!("rebind failed ({e}); retrying");
                sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("cannot rebind control port: {e}"),
        }
    };
    let mut info = client.info();
    let second = timeout(Duration::from_secs(15), async {
        // Wait for the session to drop, then for the new one.
        info.wait_for(Option::is_none).await.ok();
        info.wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|i| i.clone())
    })
    .await
    .expect("reconnect timed out")
    .unwrap();
    assert_eq!(second.hostname, first.hostname);

    let resp = http_get(srv2.http, &second.hostname, "/again").await;
    assert!(resp.ends_with("hello from /again"), "{resp}");
    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

fn tcp_cfg(server: SocketAddr, local: SocketAddr) -> ClientConfig {
    let mut c = cfg(server, TOKEN, None, local);
    c.spec.protocol = Protocol::Tcp;
    c
}

async fn echo_once(addr: SocketAddr, payload: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(payload).await.unwrap();
    let mut back = vec![0u8; payload.len()];
    timeout(T, s.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, payload);
}

#[tokio::test]
async fn tcp_tunnel_through_real_client_and_port_released_on_stop() {
    let srv = spawn_server(|_| {}).await;
    let echo = spawn_echo().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(tcp_cfg(srv.control, echo), shutdown.clone());
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    let port = info.public_port.expect("tcp tunnel has a public port");
    assert_eq!(info.public_url(), format!("tcp://{DOMAIN}:{port}"));
    let public = SocketAddr::from(([127, 0, 0, 1], port));
    echo_once(public, b"hello over tcp").await;

    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
    timeout(T, async {
        while tokio::net::TcpStream::connect(public).await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("public port still open after client stopped");
}

#[tokio::test]
async fn tcp_tunnel_survives_server_restart_without_requesting_a_hostname() {
    let srv = spawn_server(|_| {}).await;
    let echo = spawn_echo().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(tcp_cfg(srv.control, echo), shutdown.clone());
    timeout(T, client.opened()).await.unwrap().unwrap();

    let control = srv.control;
    srv.shutdown.cancel();
    timeout(T, srv.join).await.unwrap().unwrap();
    let mut attempts = 0;
    let _srv2 = loop {
        match try_spawn_server(move |c| c.control_addr = control).await {
            Ok(s) => break s,
            Err(_) if attempts < 40 => {
                attempts += 1;
                sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("cannot rebind control port: {e}"),
        }
    };
    let mut info = client.info();
    let again = timeout(Duration::from_secs(15), async {
        info.wait_for(Option::is_none).await.ok();
        info.wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|i| i.clone())
    })
    .await
    .expect("tcp client did not reconnect")
    .unwrap();
    echo_once(
        SocketAddr::from(([127, 0, 0, 1], again.public_port.unwrap())),
        b"after restart",
    )
    .await;
    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_rejection_on_first_open_is_not_retried() {
    // A public range of exactly one port: the second tunnel is refused by the server. The
    // probed port can be grabbed by another test between probe and bind, so retry.
    let echo = spawn_echo().await;
    let shutdown = CancellationToken::new();
    let (srv, first) = 'setup: {
        for _ in 0..5 {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let srv = spawn_server(|c| c.public_tcp_port_range = [port, port]).await;
            let mut first = bridgex_client::spawn(tcp_cfg(srv.control, echo), shutdown.clone());
            if timeout(T, first.opened()).await.unwrap().is_some() {
                break 'setup (srv, first);
            }
        }
        panic!("could not claim a free public port");
    };
    let second = bridgex_client::spawn(tcp_cfg(srv.control, echo), CancellationToken::new());
    let started = Instant::now();
    let err = timeout(T, second.wait()).await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Rejected {
                code: ErrorCode::Internal,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "retried before giving up"
    );
    shutdown.cancel();
    timeout(T, first.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn https_is_reported_when_server_terminates_tls() {
    let dir = tempfile::tempdir().unwrap();
    let pki = self_signed(dir.path());
    let srv = spawn_server(|c| enable_tls(c, &pki)).await;
    let local = spawn_http_hello().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(
        cfg(srv.control, TOKEN, Some("sec"), local),
        shutdown.clone(),
    );
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    assert!(info.tls);
    assert_eq!(info.public_url(), "https://sec.test.local");
    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();

    // Without TLS the banner stays http.
    let plain = spawn_server(|_| {}).await;
    let mut client = bridgex_client::spawn(
        cfg(plain.control, TOKEN, Some("sec"), local),
        CancellationToken::new(),
    );
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    assert_eq!(info.public_url(), "http://sec.test.local");
}

#[cfg(unix)]
mod binary {
    use super::*;

    fn bridgex(config: &std::path::Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bridgex"));
        c.arg("--config").arg(config);
        for var in ["BRIDGEX_TOKEN", "BRIDGEX_SERVER", "BRIDGEX_CONFIG"] {
            c.env_remove(var);
        }
        c.kill_on_drop(true);
        c
    }

    #[tokio::test]
    async fn auth_then_http_reads_token_from_config_and_ctrl_c_exits_cleanly() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("bridgex/config.toml");

        let out = bridgex(&conf).args(["auth", TOKEN]).output().await.unwrap();
        assert!(out.status.success(), "{out:?}");
        let mode = std::fs::metadata(&conf).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let srv = spawn_server(|_| {}).await;
        let local = spawn_http_hello().await;
        let mut child = bridgex(&conf)
            .args(["--server", &srv.control.to_string(), "http"])
            .arg(local.port().to_string())
            .args(["-s", "cli"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let banner = timeout(T, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(banner.contains("http://cli.test.local"), "{banner}");
        assert!(
            banner.contains(&format!("127.0.0.1:{}", local.port())),
            "{banner}"
        );

        let resp = http_get(srv.http, "cli.test.local", "/cfg").await;
        assert!(resp.ends_with("hello from /cfg"), "{resp}");

        let pid = child.id().unwrap().to_string();
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .await
            .unwrap();
        let status = timeout(T, child.wait()).await.unwrap().unwrap();
        assert!(status.success(), "{status:?}");
    }

    #[tokio::test]
    async fn env_token_overrides_config_and_bad_token_exits_2() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("config.toml");
        let srv = spawn_server(|_| {}).await;
        let local = spawn_http_hello().await;
        // Config holds the good token; env supplies a bad one and must win.
        bridgex(&conf).args(["auth", TOKEN]).status().await.unwrap();
        let status = timeout(
            T,
            bridgex(&conf)
                .env("BRIDGEX_TOKEN", "wrong")
                .args(["--server", &srv.control.to_string(), "-q", "http"])
                .arg(local.port().to_string())
                .stderr(Stdio::null())
                .status(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status.code(), Some(2));

        // `--token` flag beats the env var.
        let mut child = bridgex(&conf)
            .env("BRIDGEX_TOKEN", "wrong")
            .args([
                "--token",
                TOKEN,
                "--server",
                &srv.control.to_string(),
                "http",
            ])
            .arg(local.port().to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let banner = timeout(T, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(banner.starts_with("bridgex  http"), "{banner}");
        child.kill().await.unwrap();
    }
}

/// Server with control+data TLS on a self-signed cert; client trusts it via `ca_cert`.
async fn tls_setup() -> (TestServer, SelfSigned, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pki = self_signed(dir.path());
    let srv = spawn_server(|c| enable_control_tls(c, &pki)).await;
    (srv, pki, dir)
}

fn tls_cfg(server: SocketAddr, local: SocketAddr, pki: &SelfSigned) -> ClientConfig {
    let mut c = cfg(server, TOKEN, Some("sec"), local);
    c.insecure_plaintext = false;
    c.ca_cert = Some(pki.cert_path.clone());
    c
}

#[tokio::test]
async fn tls_control_and_data_with_real_client() {
    let (srv, pki, _dir) = tls_setup().await;
    let local = spawn_http_hello().await;
    let shutdown = CancellationToken::new();
    let mut client = bridgex_client::spawn(tls_cfg(srv.control, local, &pki), shutdown.clone());
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    for i in 0..5 {
        let resp = http_get(srv.http, &info.hostname, &format!("/{i}")).await;
        assert!(resp.ends_with(&format!("hello from /{i}")), "{resp}");
    }
    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn tls_tcp_tunnel_with_real_client() {
    let (srv, pki, _dir) = tls_setup().await;
    let echo = spawn_echo().await;
    let shutdown = CancellationToken::new();
    let mut cfg = tls_cfg(srv.control, echo, &pki);
    cfg.spec.protocol = Protocol::Tcp;
    cfg.spec.subdomain = None;
    let mut client = bridgex_client::spawn(cfg, shutdown.clone());
    let info = timeout(T, client.opened()).await.unwrap().unwrap();
    let public = SocketAddr::from(([127, 0, 0, 1], info.public_port.unwrap()));
    echo_once(public, b"encrypted hop").await;
    shutdown.cancel();
    timeout(T, client.wait()).await.unwrap().unwrap();
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let (srv, _pki, _dir) = tls_setup().await;
    let other_dir = tempfile::tempdir().unwrap();
    let other = self_signed(other_dir.path());
    let local = spawn_http_hello().await;
    let mut c = tls_cfg(srv.control, local, &other);
    c.reconnect = false;
    let client = bridgex_client::spawn(c, CancellationToken::new());
    let err = timeout(T, client.wait()).await.unwrap().unwrap_err();
    assert!(matches!(err, ClientError::Connect { .. }), "{err:?}");
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn plaintext_client_cannot_use_tls_server() {
    let (srv, _pki, _dir) = tls_setup().await;
    let local = spawn_http_hello().await;
    let mut c = cfg(srv.control, TOKEN, Some("sec"), local);
    c.reconnect = false;
    let client = bridgex_client::spawn(c, CancellationToken::new());
    assert!(timeout(T, client.wait()).await.unwrap().is_err());
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn missing_ca_file_is_fatal() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let mut c = cfg(srv.control, TOKEN, None, local);
    c.insecure_plaintext = false;
    c.ca_cert = Some("/nonexistent/ca.pem".into());
    let client = bridgex_client::spawn(c, CancellationToken::new());
    let err = timeout(T, client.wait()).await.unwrap().unwrap_err();
    assert!(err.is_fatal(), "{err:?}");
}
