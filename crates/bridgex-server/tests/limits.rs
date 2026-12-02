//! Limits, heartbeat, metrics, forwarded headers, idle timeout and graceful drain.

mod common;

use std::time::{Duration, Instant};

use bridgex_proto::{ErrorCode, FrameReader, ServerMsg};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

async fn scrape(srv: &TestServer, path: &str) -> String {
    http_get(srv.admin, "admin.local", path).await
}

#[tokio::test]
async fn control_rate_limit_is_per_ip() {
    let srv = spawn_server(|c| c.limits.control_conns_per_min = 3).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(connect(srv.control).await);
    }
    let sock = TcpStream::connect(srv.control).await.unwrap();
    let mut rd = FrameReader::new(sock);
    match timeout(T, rd.read::<ServerMsg>()).await.unwrap().unwrap() {
        ServerMsg::Error { code, .. } => assert_eq!(code, ErrorCode::RateLimited),
        other => panic!("unexpected {other:?}"),
    }
    assert!(scrape(&srv, "/metrics")
        .await
        .contains("bridgex_control_conns_total 3"));
}

#[tokio::test]
async fn muted_client_is_dropped_by_heartbeat_watchdog() {
    let srv = spawn_server(|c| {
        c.limits.heartbeat_secs = 1;
        c.limits.heartbeat_miss_limit = 2;
    })
    .await;
    // Never reads or answers pings.
    let (_c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let start = Instant::now();
    while srv.server.active_tunnels() > 0 {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "tunnel not dropped"
        );
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        status(&http_get(srv.http, "foo.test.local", "/").await),
        404
    );
}

#[tokio::test]
async fn forwarded_headers_reach_local_service_and_spoofed_ones_do_not() {
    let srv = spawn_server(|_| {}).await;
    let echo = spawn_echo().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, echo);
    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(
        b"GET /x HTTP/1.1\r\nHost: foo.test.local:8080\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    timeout(T, async {
        let mut chunk = [0u8; 512];
        while !got.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed early");
            got.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .unwrap();
    let text = String::from_utf8(got).unwrap();
    assert!(text.contains("X-Forwarded-For: 127.0.0.1\r\n"), "{text}");
    assert!(text.contains("X-Forwarded-Proto: http\r\n"), "{text}");
    assert!(
        text.contains("X-Forwarded-Host: foo.test.local:8080\r\n"),
        "{text}"
    );
    assert!(!text.contains("6.6.6.6"), "{text}");

    let srv2 = spawn_server(|c| c.forwarded_headers = false).await;
    let (c, o) = open(srv2.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, echo);
    let mut s = TcpStream::connect(srv2.http).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: foo.test.local\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("X-Forwarded"));
}

#[tokio::test]
async fn metrics_and_healthz_move_with_traffic() {
    let srv = spawn_server(|_| {}).await;
    let health = scrape(&srv, "/healthz").await;
    assert_eq!(status(&health), 200, "{health}");
    let hello = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, hello);
    assert!(http_get(srv.http, "foo.test.local", "/m")
        .await
        .ends_with("hello from /m"));
    assert_eq!(
        status(&http_get(srv.http, "nope.test.local", "/").await),
        404
    );
    let _ = open(srv.control, Some("bar"), "wrong").await;

    let m = scrape(&srv, "/metrics").await;
    for want in [
        "bridgex_tunnels_active{protocol=\"http\"} 1",
        "bridgex_public_conns_total{protocol=\"http\",result=\"paired\"} 1",
        "bridgex_public_conns_total{protocol=\"http\",result=\"not_found\"} 1",
        "bridgex_pair_latency_seconds_count 1",
        "bridgex_auth_failures_total 1",
        "bridgex_pending_conns 0",
    ] {
        assert!(m.contains(want), "missing {want}\n{m}");
    }
    for name in [
        "bridgex_bytes_total{direction=\"in\"}",
        "bridgex_bytes_total{direction=\"out\"}",
    ] {
        let line = m.lines().find(|l| l.starts_with(name)).expect(name);
        assert!(!line.ends_with(" 0"), "{line}");
    }
    assert_eq!(status(&scrape(&srv, "/nope").await), 404);
}

#[tokio::test]
async fn idle_splice_is_closed() {
    let srv = spawn_server(|c| c.limits.idle_timeout_secs = 1).await;
    let echo = spawn_echo().await;
    let (c, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    let port = o.public_port.unwrap();
    let _fwd = forward_loop(c, o, echo);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    timeout(T, s.read_exact(&mut b)).await.unwrap().unwrap();
    let start = Instant::now();
    let n = timeout(T, s.read(&mut b)).await.unwrap().unwrap_or(0);
    assert_eq!(n, 0, "expected close");
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn shutdown_drains_inflight_transfer_and_refuses_new_connections() {
    let srv = spawn_server(|_| {}).await;
    let echo = spawn_echo().await;
    let (c, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    let public = ("127.0.0.1", o.public_port.unwrap());
    let _fwd = forward_loop(c, o, echo);

    let payload: Vec<u8> = (0..1 << 20).map(|i: u32| (i % 251) as u8).collect();
    let mut s = TcpStream::connect(public).await.unwrap();
    let (first, second) = payload.split_at(payload.len() / 2);
    s.write_all(first).await.unwrap();
    let mut back = vec![0u8; first.len()];
    timeout(T, s.read_exact(&mut back)).await.unwrap().unwrap();

    srv.shutdown.cancel();
    sleep(Duration::from_millis(300)).await;
    assert!(
        TcpStream::connect(public).await.is_err(),
        "public port open"
    );
    assert!(TcpStream::connect(srv.http).await.is_err(), "http open");
    assert!(
        TcpStream::connect(srv.control).await.is_err(),
        "control open"
    );
    let health = scrape(&srv, "/healthz").await;
    assert_eq!(status(&health), 503, "{health}");

    s.write_all(second).await.unwrap();
    let mut rest = vec![0u8; second.len()];
    timeout(T, s.read_exact(&mut rest)).await.unwrap().unwrap();
    back.extend_from_slice(&rest);
    assert!(back == payload, "transfer corrupted");
    drop(s);

    let start = Instant::now();
    timeout(Duration::from_secs(10), srv.join)
        .await
        .expect("server exit")
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
}
