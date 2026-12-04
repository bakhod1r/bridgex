mod common;

use std::time::{Duration, Instant};

use bridgex_proto::{ErrorCode, ServerMsg};
use common::*;
use tokio::time::{sleep, timeout};

#[tokio::test]
async fn http_request_through_tunnel() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    assert_eq!(o.hostname, "foo.test.local");
    let _fwd = forward_loop(c, o, local);

    let resp = http_get(srv.http, "foo.test.local", "/x").await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert!(resp.ends_with("hello from /x"), "{resp}");

    // Host header: case and port are normalised.
    let resp = http_get(srv.http, "FOO.Test.Local:8080", "/y").await;
    assert!(resp.ends_with("hello from /y"), "{resp}");
}

#[tokio::test]
async fn fifty_concurrent_requests() {
    let srv = spawn_server(|c| c.limits.conns_per_ip_per_tunnel = 0).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, None, TOKEN).await.unwrap();
    let host = o.hostname.clone();
    let _fwd = forward_loop(c, o, local);
    let mut tasks = Vec::new();
    for i in 0..50 {
        let (addr, host) = (srv.http, host.clone());
        tasks.push(tokio::spawn(async move {
            http_get(addr, &host, &format!("/{i}")).await
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        let resp = t.await.unwrap();
        assert!(resp.ends_with(&format!("hello from /{i}")), "{resp}");
    }
}

#[tokio::test]
async fn unknown_host_is_404() {
    let srv = spawn_server(|_| {}).await;
    assert_eq!(
        status(&http_get(srv.http, "nobody.test.local", "/").await),
        404
    );
    let resp = raw_request(srv.http, &[b"GET / HTTP/1.1\r\n\r\n"]).await;
    assert_eq!(status(&resp), 400);
}

#[tokio::test]
async fn bad_token_unauthorized() {
    let srv = spawn_server(|_| {}).await;
    let err = open(srv.control, Some("foo"), "wrong").await.err().unwrap();
    assert_eq!(err.0, ErrorCode::Unauthorized);
}

#[tokio::test]
async fn duplicate_and_invalid_subdomain() {
    let srv = spawn_server(|_| {}).await;
    let _first = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let err = open(srv.control, Some("foo"), TOKEN).await.err().unwrap();
    assert_eq!(err.0, ErrorCode::SubdomainTaken);
    let err = open(srv.control, Some("www"), TOKEN).await.err().unwrap();
    assert_eq!(err.0, ErrorCode::SubdomainInvalid);
}

#[tokio::test]
async fn tunnel_limit_per_user() {
    let srv = spawn_server(|c| c.limits.tunnels_per_user = 2).await;
    let _a = open(srv.control, Some("aaa"), TOKEN).await.unwrap();
    let _b = open(srv.control, Some("bbb"), TOKEN).await.unwrap();
    let err = open(srv.control, Some("ccc"), TOKEN).await.err().unwrap();
    assert_eq!(err.0, ErrorCode::TunnelLimit);
    assert_eq!(srv.server.active_tunnels(), 2);
}

#[tokio::test]
async fn unpaired_connection_gets_504() {
    let srv = spawn_server(|c| c.limits.pending_timeout_secs = 1).await;
    // Client opens the tunnel but never pairs.
    let (_c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let start = Instant::now();
    let resp = http_get(srv.http, "foo.test.local", "/").await;
    assert_eq!(status(&resp), 504, "{resp}");
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn conn_limit_gives_429() {
    let srv = spawn_server(|c| {
        c.limits.conns_per_tunnel = 1;
        c.limits.pending_timeout_secs = 3;
    })
    .await;
    let (_c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let held = tokio::spawn({
        let addr = srv.http;
        async move { http_get(addr, "foo.test.local", "/").await }
    });
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        status(&http_get(srv.http, "foo.test.local", "/").await),
        429
    );
    assert_eq!(status(&held.await.unwrap()), 504);
}

#[tokio::test]
async fn head_split_across_three_reads() {
    let srv = spawn_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, local);
    let resp = raw_request(
        srv.http,
        &[
            b"GET /split HTTP/1.1\r\nHo",
            b"st: foo.test.",
            b"local\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;
    assert!(resp.ends_with("hello from /split"), "{resp}");
}

#[tokio::test]
async fn oversized_head_gets_431() {
    let srv = spawn_server(|_| {}).await;
    let mut req = b"GET / HTTP/1.1\r\nHost: foo.test.local\r\nX-Pad: ".to_vec();
    req.extend(std::iter::repeat(b'a').take(17 * 1024));
    req.extend_from_slice(b"\r\n\r\n");
    let resp = raw_request(srv.http, &[&req]).await;
    assert_eq!(status(&resp), 431, "{resp}");
}

#[tokio::test]
async fn dropping_control_removes_tunnel_and_returns_port() {
    // Single-port range: a second tunnel can only open once the port is back.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let srv = spawn_server(|c| c.private_port_range = [port, port]).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    assert_eq!(o.private_port, port);
    assert_eq!(srv.server.free_private_ports(), Some(0));
    let fwd = forward_loop(c, o, local);
    assert_eq!(
        status(&http_get(srv.http, "foo.test.local", "/").await),
        200
    );

    fwd.abort();
    let _ = fwd.await;
    let start = Instant::now();
    loop {
        if status(&http_get(srv.http, "foo.test.local", "/").await) == 404 {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "tunnel not removed in 1s"
        );
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(srv.server.active_tunnels(), 0);
    assert_eq!(srv.server.free_private_ports(), Some(1));
    let (_c2, o2) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    assert_eq!(o2.private_port, port);
}

#[tokio::test]
async fn graceful_shutdown_notifies_client_and_exits() {
    let srv = spawn_server(|_| {}).await;
    let (mut c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    srv.shutdown.cancel();
    loop {
        match recv(&mut c.reader).await {
            ServerMsg::Shutdown {
                retry_after_secs, ..
            } => {
                assert_eq!(retry_after_secs, 5);
                break;
            }
            ServerMsg::Ping { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    timeout(Duration::from_secs(10), srv.join)
        .await
        .expect("server exit")
        .unwrap();
    assert_eq!(srv.server.active_tunnels(), 0);
}
