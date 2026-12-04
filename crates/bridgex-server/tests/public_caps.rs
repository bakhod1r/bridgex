//! Public-side per-IP-per-tunnel cap and global connection cap.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

#[tokio::test]
async fn per_ip_per_tunnel_cap_gives_429_and_releases() {
    let srv = spawn_server(|c| {
        c.limits.conns_per_ip_per_tunnel = 1;
        c.limits.pending_timeout_secs = 2;
    })
    .await;
    let (_c, _o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let held = tokio::spawn({
        let addr = srv.http;
        async move { http_get(addr, "foo.test.local", "/").await }
    });
    sleep(Duration::from_millis(300)).await;
    let resp = http_get(srv.http, "foo.test.local", "/").await;
    assert_eq!(status(&resp), 429, "{resp}");
    // First one times out (504), which frees the per-IP slot.
    assert_eq!(status(&held.await.unwrap()), 504);
    sleep(Duration::from_millis(200)).await;
    let resp = http_get(srv.http, "foo.test.local", "/").await;
    assert_eq!(status(&resp), 504, "slot released: {resp}");
}

#[tokio::test]
async fn global_cap_closes_excess_before_the_handshake() {
    let srv = spawn_server(|c| c.limits.max_public_conns = 1).await;
    // Holds the only slot: connected, silent.
    let _held = TcpStream::connect(srv.http).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let mut extra = TcpStream::connect(srv.http).await.unwrap();
    let mut b = [0u8; 1];
    let r = timeout(Duration::from_millis(500), extra.read(&mut b)).await;
    assert!(matches!(r, Ok(Ok(0) | Err(_))), "excess not closed: {r:?}");
}
