//! TLS on the control and private data listeners, and `trusted_proxies`.

mod common;

use std::time::Duration;

use bridgex_proto::{write_frame, ClientMsg, FrameReader, Pair, ServerMsg, PROTOCOL_VERSION};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn tls_server() -> (TestServer, SelfSigned, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pki = self_signed(dir.path());
    let srv = spawn_server(|c| {
        enable_control_tls(c, &pki);
        c.limits.pending_timeout_secs = 1;
    })
    .await;
    (srv, pki, dir)
}

#[tokio::test]
async fn tunnel_works_over_tls_control_and_data() {
    let (srv, pki, _dir) = tls_server().await;
    let tls = connector(&pki);
    let local = spawn_http_hello().await;
    let (c, o) = open_via(
        srv.control,
        bridgex_proto::Protocol::Http,
        Some("foo"),
        TOKEN,
        Some(&tls),
    )
    .await
    .unwrap();
    let _fwd = forward_loop(c, o, local);
    for i in 0..3 {
        let resp = http_get(srv.http, "foo.test.local", &format!("/{i}")).await;
        assert!(resp.ends_with(&format!("hello from /{i}")), "{resp}");
    }
}

#[tokio::test]
async fn plaintext_control_client_never_gets_a_reply() {
    let (srv, _pki, _dir) = tls_server().await;
    let (r, mut w) = TcpStream::connect(srv.control).await.unwrap().into_split();
    let _ = write_frame(
        &mut w,
        &ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            client: "t".into(),
        },
    )
    .await;
    let mut rd = FrameReader::new(r);
    // The server answers a failed handshake with a TLS alert or a close, never a Welcome.
    if let Ok(msg) = timeout(T, rd.read::<ServerMsg>()).await.unwrap() {
        panic!("plaintext reply: {msg:?}");
    }
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn plaintext_data_connection_cannot_pair() {
    let (srv, pki, _dir) = tls_server().await;
    let tls = connector(&pki);
    let (mut c, o) = open_via(
        srv.control,
        bridgex_proto::Protocol::Http,
        Some("foo"),
        TOKEN,
        Some(&tls),
    )
    .await
    .unwrap();
    let public = tokio::spawn({
        let http = srv.http;
        async move { http_get(http, "foo.test.local", "/").await }
    });
    let conn_id = loop {
        match recv(&mut c.reader).await {
            ServerMsg::ConnectionReceived { conn_id, .. } => break conn_id,
            ServerMsg::Ping { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    };
    let mut d = TcpStream::connect(("127.0.0.1", o.private_port))
        .await
        .unwrap();
    let _ = write_frame(
        &mut d,
        &Pair {
            conn_id,
            tunnel_id: o.tunnel_id.clone(),
        },
    )
    .await;
    let mut buf = [0u8; 16];
    // Closed or alerted, but never spliced to the public request.
    let n = timeout(T, d.read(&mut buf)).await.unwrap().unwrap_or(0);
    assert!(!buf[..n].starts_with(b"HTTP/"));
    let resp = timeout(Duration::from_secs(5), public)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status(&resp), 504, "{resp}");
    let _ = d.shutdown().await;
}

async fn echo_head(srv: &TestServer, request: &[u8]) -> String {
    let echo = spawn_echo().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, echo);
    let mut s = TcpStream::connect(srv.http).await.unwrap();
    s.write_all(request).await.unwrap();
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
    String::from_utf8(got).unwrap()
}

const PROXIED: &[u8] = b"GET /x HTTP/1.1\r\nHost: foo.test.local\r\n\
    X-Forwarded-For: 198.51.100.4\r\nX-Forwarded-Proto: https\r\n\
    X-Forwarded-Host: foo.example.org\r\n\r\n";

#[tokio::test]
async fn trusted_proxy_headers_are_honored_and_appended() {
    let srv = spawn_server(|c| c.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()]).await;
    let text = echo_head(&srv, PROXIED).await;
    assert!(
        text.contains("X-Forwarded-For: 198.51.100.4, 127.0.0.1\r\n"),
        "{text}"
    );
    assert!(text.contains("X-Forwarded-Proto: https\r\n"), "{text}");
    assert!(
        text.contains("X-Forwarded-Host: foo.example.org\r\n"),
        "{text}"
    );
    assert_eq!(text.matches("X-Forwarded-For").count(), 1, "{text}");
}

#[tokio::test]
async fn untrusted_peer_headers_are_replaced() {
    let srv = spawn_server(|c| c.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()]).await;
    let text = echo_head(&srv, PROXIED).await;
    assert!(text.contains("X-Forwarded-For: 127.0.0.1\r\n"), "{text}");
    assert!(text.contains("X-Forwarded-Proto: http\r\n"), "{text}");
    assert!(
        text.contains("X-Forwarded-Host: foo.test.local\r\n"),
        "{text}"
    );
    assert!(
        !text.contains("198.51.100.4") && !text.contains("example.org"),
        "{text}"
    );
}

#[tokio::test]
async fn non_loopback_plaintext_control_refuses_without_opt_out() {
    let err = try_spawn_server(|c| c.control_addr = "0.0.0.0:0".parse().unwrap())
        .await
        .err()
        .expect("must refuse to start");
    assert!(err.to_string().contains("control_tls = false"), "{err}");
}

#[tokio::test]
async fn non_loopback_plaintext_control_starts_with_explicit_opt_out() {
    let srv = spawn_server(|c| {
        c.control_addr = "0.0.0.0:0".parse().unwrap();
        c.control_tls = Some(false);
    })
    .await;
    assert!(srv.control.port() != 0);
}
