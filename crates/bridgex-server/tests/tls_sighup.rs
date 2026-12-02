//! Real `SIGHUP` reloads the certificate. Own test binary: it installs a process-wide handler.

#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use tokio::net::TcpStream;
use tokio::time::sleep;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};

#[tokio::test]
async fn sighup_reloads_the_certificate() {
    let (d_live, d_new) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let live = self_signed(d_live.path());
    let new = self_signed(d_new.path());
    let srv = spawn_server(|c| enable_control_tls(c, &live)).await;
    srv.server.spawn_sighup_tls_reload().unwrap();

    let both = SelfSigned {
        cert_path: Default::default(),
        key_path: Default::default(),
        cert_pem: format!("{}{}", live.cert_pem, new.cert_pem),
    };
    let leaf = |pem: &str| {
        CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec()
    };
    let served = || async {
        // Fresh connector each time: a shared one would resume and report the old cert.
        let tls = connector(&both);
        let tcp = TcpStream::connect(srv.control).await.unwrap();
        let s = tls
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    };
    assert_eq!(served().await, leaf(&live.cert_pem));

    std::fs::copy(&new.cert_path, &live.cert_path).unwrap();
    std::fs::copy(&new.key_path, &live.key_path).unwrap();
    let status = std::process::Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());

    let start = Instant::now();
    while served().await != leaf(&new.cert_pem) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "SIGHUP not applied"
        );
        sleep(Duration::from_millis(50)).await;
    }
}
