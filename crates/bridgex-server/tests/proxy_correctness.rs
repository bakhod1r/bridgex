//! v0.1.1 proxy fixes: HTTPS banner flag, visitor address behind a proxy, forced
//! `Connection: close` (no cross-tunnel reuse of a spliced connection).

mod common;

use std::net::{IpAddr, SocketAddr};

use bridgex_proto::ServerMsg;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

fn trust_loopback(cfg: &mut bridgex_server::Config) {
    cfg.trusted_proxies = vec![
        "127.0.0.1/32".parse().unwrap(),
        "10.0.0.0/8".parse().unwrap(),
    ];
}

#[tokio::test]
async fn tunnel_opened_reports_https_behind_a_tls_proxy() {
    let behind_proxy = spawn_server(|c| c.public_https = Some(true)).await;
    assert!(behind_proxy.https.is_none());
    let (_c, o) = open(behind_proxy.control, Some("foo"), TOKEN)
        .await
        .unwrap();
    assert!(o.tls, "public_https = true must reach the client");

    let plain = spawn_server(|_| {}).await;
    let (_c, o) = open(plain.control, Some("foo"), TOKEN).await.unwrap();
    assert!(!o.tls);

    let forced_off = spawn_server(|c| c.public_https = Some(false)).await;
    let (_c, o) = open(forced_off.control, Some("foo"), TOKEN).await.unwrap();
    assert!(!o.tls);
}

/// The `client_ip` of the first `ConnectionReceived` after sending `request` to the HTTP port.
async fn announced_client_ip(
    trust: impl FnOnce(&mut bridgex_server::Config),
    request: &'static str,
) -> IpAddr {
    let srv = spawn_server(trust).await;
    let (mut c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let http = srv.http;
    let _visitor = tokio::spawn(async move { raw_request(http, &[request.as_bytes()]).await });
    loop {
        if let ServerMsg::ConnectionReceived { client_ip, .. } = recv(&mut c.reader).await {
            return client_ip;
        }
    }
}

#[tokio::test]
async fn client_ip_comes_from_forwarded_for_via_trusted_proxy() {
    const REQ: &str = "GET / HTTP/1.1\r\nHost: foo.test.local\r\n\
        X-Forwarded-For: 198.51.100.4, 10.0.0.2\r\n\r\n";
    let ip = announced_client_ip(trust_loopback, REQ).await;
    assert_eq!(ip, "198.51.100.4".parse::<IpAddr>().unwrap());
}

#[tokio::test]
async fn spoofed_forwarded_for_from_untrusted_peer_is_ignored() {
    const REQ: &str = "GET / HTTP/1.1\r\nHost: foo.test.local\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n";
    let ip = announced_client_ip(|_| {}, REQ).await;
    assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
}

/// Keep-alive capable HTTP app: answers each head with `<name>|<head text>` and only closes
/// when the request says `Connection: close`.
async fn spawn_keepalive_app(name: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end + 4);
                        let body = format!("{name}|{head}");
                        let close = head.to_ascii_lowercase().contains("connection: close");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if s.write_all(resp.as_bytes()).await.is_err() || close {
                            return;
                        }
                    }
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn trusted_proxy_keepalive_is_rewritten_to_close_and_cannot_reach_another_tunnel() {
    let srv = spawn_server(trust_loopback).await;
    let (foo_app, bar_app) = (
        spawn_keepalive_app("foo-app").await,
        spawn_keepalive_app("bar-app").await,
    );
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _f1 = forward_loop(c, o, foo_app);
    let (c, o) = open(srv.control, Some("bar"), TOKEN).await.unwrap();
    let _f2 = forward_loop(c, o, bar_app);

    // One proxy connection, two pipelined requests for different tunnels.
    let both = "GET /a HTTP/1.1\r\nHost: foo.test.local\r\nConnection: keep-alive\r\n\r\n\
                GET /b HTTP/1.1\r\nHost: bar.test.local\r\nConnection: keep-alive\r\n\r\n";
    let resp = raw_request(srv.http, &[both.as_bytes()]).await;
    // `raw_request` only returns on EOF: the forced close ended the connection.
    assert!(resp.contains("foo-app|GET /a"), "{resp}");
    assert!(resp.contains("Connection: close"), "app saw: {resp}");
    assert!(!resp.contains("keep-alive"), "app saw: {resp}");
    assert!(
        !resp.contains("bar-app"),
        "second request leaked across tunnels: {resp}"
    );
}

#[tokio::test]
async fn websocket_upgrade_keeps_its_connection_header() {
    let srv = spawn_server(trust_loopback).await;
    let app = spawn_keepalive_app("app").await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _f = forward_loop(c, o, app);

    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: foo.test.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    // The app keeps the connection open, so read exactly one response.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !String::from_utf8_lossy(&buf).contains("app|") {
        let n = timeout(T, s.read(&mut chunk)).await.unwrap().unwrap();
        assert!(n > 0, "closed early");
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("Connection: Upgrade"), "{text}");
    assert!(!text.contains("Connection: close"), "{text}");
}

#[tokio::test]
async fn untrusted_peer_keepalive_is_rewritten_to_close() {
    let srv = spawn_server(|_| {}).await;
    let app = spawn_keepalive_app("app").await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _f = forward_loop(c, o, app);
    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: foo.test.local\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !String::from_utf8_lossy(&buf).contains("app|") {
        let n = timeout(T, s.read(&mut chunk)).await.unwrap().unwrap();
        assert!(n > 0, "closed early");
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("Connection: close"), "{text}");
    assert!(!text.contains("keep-alive"), "{text}");
}

#[tokio::test]
async fn untrusted_peer_gets_connection_close_and_lf_head_is_400() {
    // Default config: loopback is not a trusted proxy.
    let srv = spawn_server(|_| {}).await;
    let app = spawn_keepalive_app("app").await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _f = forward_loop(c, o, app);

    let req = "GET /a HTTP/1.1\r\nHost: foo.test.local\r\nConnection: keep-alive\r\n\r\n\
               GET /b HTTP/1.1\r\nHost: foo.test.local\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n";
    let resp = raw_request(srv.http, &[req.as_bytes()]).await;
    assert!(resp.contains("Connection: close"), "app saw: {resp}");
    assert!(!resp.contains("keep-alive"), "app saw: {resp}");
    assert!(!resp.contains("GET /b"), "pipelined request leaked: {resp}");

    let lf = "GET / HTTP/1.1\nHost: foo.test.local\nX-Forwarded-For: 127.0.0.1\n\n";
    let resp = raw_request(srv.http, &[lf.as_bytes()]).await;
    assert!(resp.starts_with("HTTP/1.1 400 "), "{resp}");
}
