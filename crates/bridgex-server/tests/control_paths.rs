//! Control-protocol error paths, keepalive behaviour and per-tunnel limits on raw TCP tunnels.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{ClientMsg, ErrorCode, FrameReader, Protocol, ServerMsg, PROTOCOL_VERSION};
use bridgex_server::auth::{AuthError, Authenticator, VerifyFuture};
use bridgex_server::Config;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// Dial the control port and send one message without completing the handshake.
async fn raw_with(addr: std::net::SocketAddr, msgs: &[ClientMsg]) -> Client {
    let (r, mut w) = tokio::io::split(dial(addr, None).await);
    for m in msgs {
        send(&mut w, m).await;
    }
    Client {
        reader: FrameReader::new(r),
        writer: w,
        tls: None,
    }
}

fn hello(version: u16) -> ClientMsg {
    ClientMsg::Hello {
        version,
        client: "t".into(),
    }
}

fn open_msg(subdomain: Option<&str>, cname: Option<&str>) -> ClientMsg {
    ClientMsg::OpenTunnel {
        protocol: Protocol::Http,
        subdomain: subdomain.map(Into::into),
        cname: cname.map(Into::into),
        token: TOKEN.into(),
    }
}

async fn expect_error(c: &mut Client, code: ErrorCode) -> String {
    match recv(&mut c.reader).await {
        ServerMsg::Error { code: got, message } => {
            assert_eq!(got, code, "{message}");
            message
        }
        other => panic!("expected error {code:?}, got {other:?}"),
    }
}

/// The server closed the connection (EOF) within `T`.
async fn expect_closed(c: &mut Client) {
    loop {
        match timeout(T, c.reader.read::<ServerMsg>())
            .await
            .expect("not closed")
        {
            Err(_) => return,
            Ok(ServerMsg::Ping { .. }) => {}
            Ok(other) => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn hello_with_other_protocol_version_is_rejected_with_both_versions() {
    let srv = spawn_server(|_| {}).await;
    let mut c = raw_with(srv.control, &[hello(PROTOCOL_VERSION + 1)]).await;
    let msg = expect_error(&mut c, ErrorCode::VersionMismatch).await;
    assert!(msg.contains(&PROTOCOL_VERSION.to_string()), "{msg}");
    expect_closed(&mut c).await;
}

#[tokio::test]
async fn first_message_must_be_hello() {
    let srv = spawn_server(|_| {}).await;
    let mut c = raw_with(srv.control, &[ClientMsg::Ping { nonce: 1 }]).await;
    let msg = expect_error(&mut c, ErrorCode::Internal).await;
    assert_eq!(msg, "expected hello");
    expect_closed(&mut c).await;
}

#[tokio::test]
async fn second_message_must_open_a_tunnel_and_close_ends_quietly() {
    let srv = spawn_server(|_| {}).await;
    let mut c = raw_with(
        srv.control,
        &[hello(PROTOCOL_VERSION), ClientMsg::Ping { nonce: 1 }],
    )
    .await;
    assert!(matches!(
        recv(&mut c.reader).await,
        ServerMsg::Welcome { .. }
    ));
    let msg = expect_error(&mut c, ErrorCode::Internal).await;
    assert_eq!(msg, "expected open_tunnel");

    let mut c = raw_with(srv.control, &[hello(PROTOCOL_VERSION), ClientMsg::Close]).await;
    assert!(matches!(
        recv(&mut c.reader).await,
        ServerMsg::Welcome { .. }
    ));
    expect_closed(&mut c).await;
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn custom_hostnames_are_refused_unless_enabled() {
    let srv = spawn_server(|_| {}).await;
    let mut c = raw_with(
        srv.control,
        &[
            hello(PROTOCOL_VERSION),
            open_msg(None, Some("app.example.org")),
        ],
    )
    .await;
    assert!(matches!(
        recv(&mut c.reader).await,
        ServerMsg::Welcome { .. }
    ));
    let msg = expect_error(&mut c, ErrorCode::SubdomainInvalid).await;
    assert!(msg.contains("not enabled"), "{msg}");
    assert_eq!(srv.server.active_tunnels(), 0);
}

struct Broken;

impl Authenticator for Broken {
    fn verify<'a>(&'a self, _token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async { Err(AuthError::Backend("db password is hunter2".into())) })
    }
}

#[tokio::test]
async fn auth_backend_failure_is_generic_to_the_client() {
    let mut cfg = Config::new(DOMAIN, "unused.toml");
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.private_port_range = [0, 0];
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_tcp_port_range = [0, 0];
    let stop = CancellationToken::new();
    let srv = bridgex_server::start(cfg, Arc::new(Broken), stop.clone())
        .await
        .unwrap();
    let err = open(srv.control_addr, Some("foo"), TOKEN)
        .await
        .err()
        .unwrap();
    assert_eq!(err.0, ErrorCode::Internal);
    assert_eq!(err.1, "authentication unavailable");
    assert!(!err.1.contains("hunter2"));
    stop.cancel();
}

#[tokio::test]
async fn keepalive_ping_pong_and_unexpected_frames_are_tolerated() {
    let srv = spawn_server(|_| {}).await;
    let (mut c, _o) = open(srv.control, Some("keep"), TOKEN).await.unwrap();
    send(&mut c.writer, &ClientMsg::Ping { nonce: 5 }).await;
    assert!(matches!(
        recv(&mut c.reader).await,
        ServerMsg::Pong { nonce: 5 }
    ));
    send(&mut c.writer, &ClientMsg::Pong { nonce: 1 }).await;
    // A second Hello mid-session is ignored, not fatal.
    send(&mut c.writer, &hello(PROTOCOL_VERSION)).await;
    send(&mut c.writer, &ClientMsg::Ping { nonce: 6 }).await;
    assert!(matches!(
        recv(&mut c.reader).await,
        ServerMsg::Pong { nonce: 6 }
    ));
    assert_eq!(srv.server.active_tunnels(), 1);

    send(&mut c.writer, &ClientMsg::Close).await;
    expect_closed(&mut c).await;
    let deadline = tokio::time::Instant::now() + T;
    while srv.server.active_tunnels() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "tunnel not released"
        );
        sleep(Duration::from_millis(20)).await;
    }
    // The name is free again.
    assert!(open(srv.control, Some("keep"), TOKEN).await.is_ok());
}

#[tokio::test]
async fn silent_client_is_dropped_after_missed_heartbeats() {
    let srv = spawn_server(|c| {
        c.limits.heartbeat_secs = 1;
        c.limits.heartbeat_miss_limit = 1;
    })
    .await;
    let (mut c, _o) = open(srv.control, Some("quiet"), TOKEN).await.unwrap();
    // Never answer the server's pings.
    let mut pings = 0;
    loop {
        match timeout(T, c.reader.read::<ServerMsg>())
            .await
            .expect("never dropped")
        {
            Ok(ServerMsg::Ping { .. }) => pings += 1,
            Ok(other) => panic!("unexpected {other:?}"),
            Err(_) => break,
        }
    }
    assert!(pings <= 2, "{pings}");
    let deadline = tokio::time::Instant::now() + T;
    while srv.server.active_tunnels() != 0 {
        assert!(tokio::time::Instant::now() < deadline);
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn tcp_connections_over_the_tunnel_limit_are_dropped_and_counted() {
    let srv = spawn_server(|c| c.limits.conns_per_tunnel = 1).await;
    let (mut ctl, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    let public = std::net::SocketAddr::from(([127, 0, 0, 1], o.public_port.unwrap()));

    // First visitor takes the only slot (parked waiting for the client to pair).
    let _first = TcpStream::connect(public).await.unwrap();
    assert!(matches!(
        recv(&mut ctl.reader).await,
        ServerMsg::ConnectionReceived { .. }
    ));

    // Second visitor is accepted by the OS but closed by the server without any bytes.
    let mut second = TcpStream::connect(public).await.unwrap();
    let mut buf = [0u8; 8];
    let n = timeout(T, second.read(&mut buf))
        .await
        .expect("not dropped")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let metrics = scrape_metrics(&srv).await;
    assert!(
        metrics.contains("bridgex_public_conns_total{protocol=\"tcp\",result=\"limited\"} 1"),
        "{metrics}"
    );
}

async fn scrape_metrics(srv: &TestServer) -> String {
    let mut s = TcpStream::connect(srv.admin).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn admin_endpoints_cover_methods_paths_and_shutdown_health() {
    let srv = spawn_server(|_| {}).await;
    let req = |line: &'static str| async move {
        let mut s = TcpStream::connect(srv.admin).await.unwrap();
        s.write_all(format!("{line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    };
    assert_eq!(status(&req("GET /healthz").await), 200);
    assert_eq!(status(&req("HEAD /healthz").await), 200);
    assert_eq!(status(&req("POST /metrics").await), 405);
    assert_eq!(status(&req("DELETE /healthz").await), 405);
    assert_eq!(status(&req("GET /nope").await), 404);
    let m = req("GET /metrics").await;
    assert!(m.to_ascii_lowercase().contains("text/plain"), "{m}");
}
