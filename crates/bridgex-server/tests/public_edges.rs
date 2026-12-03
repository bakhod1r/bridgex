//! Malformed and boundary public HTTP requests, bind failures and metrics rendering.

mod common;

use std::time::Duration;

use bridgex_server::{Config, ServerError};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn invalid_host_headers_are_400_not_routed() {
    let srv = spawn_server(|_| {}).await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let local = spawn_http_hello().await;
    let _fwd = forward_loop(c, o, local);

    // Non-UTF-8 host bytes.
    let resp = raw_request(
        srv.http,
        &[b"GET / HTTP/1.1\r\nHost: foo.\xff\xfe.test.local\r\n\r\n"],
    )
    .await;
    assert_eq!(status(&resp), 400, "{resp}");
    // Unterminated IPv6 literal.
    let resp = raw_request(srv.http, &[b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n"]).await;
    assert_eq!(status(&resp), 400, "{resp}");
    // Garbage request line.
    let resp = raw_request(srv.http, &[b"NOT HTTP AT ALL\r\n\r\n"]).await;
    assert_eq!(status(&resp), 400, "{resp}");
    // Sanity: a proper request still reaches the tunnel afterwards.
    let resp = http_get(srv.http, "foo.test.local", "/ok").await;
    assert!(resp.ends_with("hello from /ok"), "{resp}");
}

#[tokio::test]
async fn too_many_headers_is_431() {
    let srv = spawn_server(|_| {}).await;
    let mut req = String::from("GET / HTTP/1.1\r\nHost: foo.test.local\r\n");
    for i in 0..80 {
        req.push_str(&format!("X-H{i}: v\r\n"));
    }
    req.push_str("\r\n");
    let resp = raw_request(srv.http, &[req.as_bytes()]).await;
    assert_eq!(status(&resp), 431, "{resp}");
}

#[tokio::test]
async fn silent_client_gets_408_after_head_timeout() {
    let srv = spawn_server(|c| c.limits.http_head_timeout_secs = 1).await;
    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: foo.te")
        .await
        .unwrap();
    let mut out = String::new();
    timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .expect("no timeout response")
        .unwrap();
    assert_eq!(status(&out), 408, "{out}");
}

#[tokio::test]
async fn client_that_hangs_up_mid_head_gets_no_response() {
    let srv = spawn_server(|_| {}).await;
    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: foo").await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    timeout(T, s.read_to_end(&mut out)).await.unwrap().unwrap();
    assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));
}

#[tokio::test]
async fn start_fails_with_bind_error_naming_the_listener() {
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = taken.local_addr().unwrap();
    let mut cfg = Config::new(DOMAIN, "unused.toml");
    cfg.control_addr = addr;
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    let auth = bridgex_server::TokenFileAuth::from_toml_str("").unwrap();
    let err = bridgex_server::start(cfg, std::sync::Arc::new(auth), CancellationToken::new())
        .await
        .err()
        .expect("bind must fail");
    assert!(
        matches!(&err, ServerError::Bind { addr: a, .. } if *a == addr),
        "{err:?}"
    );
    assert!(err.to_string().contains(&addr.to_string()), "{err}");
}

#[tokio::test]
async fn rendered_metrics_match_the_admin_endpoint_shape() {
    let srv = spawn_server(|_| {}).await;
    let text = String::from_utf8(srv.server.render_metrics()).unwrap();
    assert!(
        text.contains("# TYPE bridgex_tunnels_active gauge"),
        "{text}"
    );
    assert!(text.contains("bridgex_auth_failures_total 0"), "{text}");
    let _ = open(srv.control, Some("x"), "wrong").await;
    let text = String::from_utf8(srv.server.render_metrics()).unwrap();
    assert!(text.contains("bridgex_auth_failures_total 1"), "{text}");
}
