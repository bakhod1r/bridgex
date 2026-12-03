//! Hot certificate reload: new TLS connections see the new certificate, existing tunnels and
//! the server survive, and a bad replacement is refused.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bridgex_server::tls::TlsError;
use common::*;
use tokio::net::TcpStream;
use tokio::time::sleep;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};

/// A connector trusting every certificate in `pkis` (so tunnels keep working across a swap).
fn trusting(pkis: &[&SelfSigned]) -> tokio_rustls::TlsConnector {
    let all = SelfSigned {
        cert_path: Default::default(),
        key_path: Default::default(),
        cert_pem: pkis.iter().map(|p| p.cert_pem.as_str()).collect(),
    };
    connector(&all)
}

fn der(pki: &SelfSigned) -> Vec<u8> {
    CertificateDer::pem_slice_iter(pki.cert_pem.as_bytes())
        .next()
        .unwrap()
        .unwrap()
        .to_vec()
}

/// DER of the leaf certificate `addr` presents to a new connection.
///
/// A fresh connector per probe: a shared one would resume the old session and report the
/// certificate remembered from it.
async fn served(addr: SocketAddr, trust: &[&SelfSigned]) -> Vec<u8> {
    let tls = trusting(trust);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let s = tls
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("handshake");
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

/// Overwrite the live certificate and key with those of `from`.
fn install(from: &SelfSigned, live: &SelfSigned) {
    std::fs::copy(&from.cert_path, &live.cert_path).unwrap();
    std::fs::copy(&from.key_path, &live.key_path).unwrap();
}

struct Fixture {
    srv: TestServer,
    live: SelfSigned,
    a: SelfSigned,
    b: SelfSigned,
    _dirs: [tempfile::TempDir; 3],
}

async fn fixture(tweak: impl FnOnce(&mut bridgex_server::Config)) -> Fixture {
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let live = self_signed(dirs[0].path());
    let a = self_signed(dirs[1].path());
    let b = self_signed(dirs[2].path());
    install(&a, &live);
    let srv = spawn_server(|c| {
        enable_control_tls(c, &live);
        tweak(c);
    })
    .await;
    Fixture {
        srv,
        live,
        a,
        b,
        _dirs: dirs,
    }
}

#[tokio::test]
async fn reload_serves_new_cert_to_new_connections_and_keeps_tunnels() {
    let f = fixture(|_| {}).await;
    let tls = trusting(&[&f.a, &f.b]);
    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.a));

    let local = spawn_http_hello().await;
    let (c, o) = open_via(
        f.srv.control,
        bridgex_proto::Protocol::Http,
        Some("foo"),
        TOKEN,
        Some(&tls),
    )
    .await
    .unwrap();
    let _fwd = forward_loop(c, o, local);
    assert!(http_get(f.srv.http, "foo.test.local", "/1")
        .await
        .ends_with("hello from /1"));

    // Files changed but no reload yet: still certificate A.
    install(&f.b, &f.live);
    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.a));

    f.srv.server.reload_tls().await.unwrap();
    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.b));
    assert_eq!(f.srv.server.active_tunnels(), 1);
    // New data connections (fresh handshakes) use B and pair with the old control session.
    assert!(http_get(f.srv.http, "foo.test.local", "/2")
        .await
        .ends_with("hello from /2"));
}

#[tokio::test]
async fn corrupt_or_mismatched_replacement_keeps_the_old_cert() {
    let f = fixture(|_| {}).await;
    let tls = trusting(&[&f.a, &f.b]);
    let local = spawn_http_hello().await;
    let (c, o) = open_via(
        f.srv.control,
        bridgex_proto::Protocol::Http,
        Some("foo"),
        TOKEN,
        Some(&tls),
    )
    .await
    .unwrap();
    let _fwd = forward_loop(c, o, local);

    // Garbage certificate file.
    std::fs::write(&f.live.cert_path, "not a certificate").unwrap();
    assert!(matches!(
        f.srv.server.reload_tls().await,
        Err(TlsError::NoCertificate(_) | TlsError::Read { .. })
    ));
    // Certificate B with key A.
    std::fs::copy(&f.b.cert_path, &f.live.cert_path).unwrap();
    assert!(matches!(
        f.srv.server.reload_tls().await,
        Err(TlsError::Rustls(_))
    ));
    // Missing file.
    std::fs::write(&f.live.cert_path, "").unwrap();
    assert!(f.srv.server.reload_tls().await.is_err());

    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.a));
    assert!(http_get(f.srv.http, "foo.test.local", "/ok")
        .await
        .ends_with("hello from /ok"));
    assert_eq!(f.srv.server.active_tunnels(), 1);
}

#[tokio::test]
async fn reload_without_tls_is_a_noop() {
    let srv = spawn_server(|_| {}).await;
    srv.server.reload_tls().await.unwrap();
}

#[tokio::test]
async fn mtime_poll_picks_up_replaced_files() {
    let f = fixture(|c| c.tls_reload_secs = 1).await;
    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.a));
    // Let the watcher record the initial stamp before changing the files.
    sleep(Duration::from_millis(1200)).await;
    install(&f.b, &f.live);
    let start = Instant::now();
    loop {
        if served(f.srv.control, &[&f.a, &f.b]).await == der(&f.b) {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "poll never reloaded"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn poll_with_corrupt_files_keeps_old_cert_and_recovers_on_next_good_pair() {
    let f = fixture(|c| c.tls_reload_secs = 1).await;
    sleep(Duration::from_millis(1200)).await;
    // A half-written pair: garbage certificate. The watcher notices, fails, keeps A.
    std::fs::write(
        &f.live.cert_path,
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(served(f.srv.control, &[&f.a, &f.b]).await, der(&f.a));
    assert_eq!(f.srv.server.active_tunnels(), 0);

    // A good replacement afterwards is picked up (the failure did not wedge the watcher).
    install(&f.b, &f.live);
    let start = Instant::now();
    loop {
        if served(f.srv.control, &[&f.a, &f.b]).await == der(&f.b) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(8), "never recovered");
        sleep(Duration::from_millis(100)).await;
    }
}
