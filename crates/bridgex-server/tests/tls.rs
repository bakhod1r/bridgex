mod common;

use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn tls_server(
    tweak: impl FnOnce(&mut bridgex_server::Config),
) -> (TestServer, SelfSigned, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pki = self_signed(dir.path());
    let srv = spawn_server(|c| {
        enable_tls(c, &pki);
        tweak(c);
    })
    .await;
    (srv, pki, dir)
}

fn client_for(pki: &SelfSigned, srv: &TestServer, host: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(pki.cert_pem.as_bytes()).unwrap())
        .resolve(host, srv.https.unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(T)
        .build()
        .unwrap()
}

#[tokio::test]
async fn https_request_through_tunnel() {
    let (srv, pki, _dir) = tls_server(|_| {}).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    assert!(o.tls, "server must announce TLS");
    let _fwd = forward_loop(c, o, local);

    let port = srv.https.unwrap().port();
    let http = client_for(&pki, &srv, "foo.test.local");
    let resp = http
        .get(format!("https://foo.test.local:{port}/secure"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "hello from /secure");

    // Plain HTTP keeps working next to HTTPS when redirect is off.
    let resp = http_get(srv.http, "foo.test.local", "/plain").await;
    assert!(resp.ends_with("hello from /plain"), "{resp}");
}

#[tokio::test]
async fn unknown_host_over_https_is_404() {
    let (srv, pki, _dir) = tls_server(|_| {}).await;
    let port = srv.https.unwrap().port();
    let resp = client_for(&pki, &srv, "nobody.test.local")
        .get(format!("https://nobody.test.local:{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn silent_peer_is_dropped_within_six_seconds() {
    let (srv, _pki, _dir) = tls_server(|_| {}).await;
    let mut s = TcpStream::connect(srv.https.unwrap()).await.unwrap();
    let start = Instant::now();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(6), s.read(&mut buf))
        .await
        .expect("handshake not timed out within 6 s")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(
        start.elapsed() >= Duration::from_secs(4),
        "closed suspiciously early"
    );
}

#[tokio::test]
async fn garbage_instead_of_handshake_is_dropped() {
    let (srv, _pki, _dir) = tls_server(|_| {}).await;
    let mut s = TcpStream::connect(srv.https.unwrap()).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: foo.test.local\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = timeout(T, s.read_to_end(&mut out))
        .await
        .expect("not closed");
    assert!(!String::from_utf8_lossy(&out).contains("HTTP/1.1 200"));
}

#[tokio::test]
async fn http_redirects_to_https_when_enabled() {
    let (srv, _pki, _dir) = tls_server(|c| c.http_redirect = true).await;
    let port = srv.https.unwrap().port();
    let resp = http_get(srv.http, "Foo.Test.Local:8080", "/a?b=1").await;
    assert_eq!(status(&resp), 308, "{resp}");
    assert!(
        resp.contains(&format!(
            "Location: https://foo.test.local:{port}/a?b=1\r\n"
        )),
        "{resp}"
    );
}

#[tokio::test]
async fn bad_certificate_files_fail_startup_without_binding() {
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.pem");
    std::fs::write(&junk, "not pem").unwrap();
    let mut pki = self_signed(dir.path());
    pki.cert_path = junk;
    let res = try_spawn_server(|c| enable_tls(c, &pki)).await;
    assert!(matches!(res, Err(bridgex_server::ServerError::Tls(_))));
    let res = try_spawn_server(|c| {
        enable_tls(c, &pki);
        c.tls_cert = Some(dir.path().join("missing.pem"));
    })
    .await;
    assert!(matches!(res, Err(bridgex_server::ServerError::Tls(_))));
}
