//! Unpaired data-socket cap, combined pairing deadline and the rejection metric.

mod common;

use std::time::{Duration, Instant};

use bridgex_proto::{write_frame, ClientMsg, Pair};
use common::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

async fn rejected(srv: &TestServer, reason: &str) -> u64 {
    let text = http_get(srv.admin, "admin.local", "/metrics").await;
    let key = format!("bridgex_data_conns_rejected_total{{reason=\"{reason}\"}} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&key))
        .unwrap_or_else(|| panic!("no {reason} series in {text}"))
        .trim()
        .parse()
        .unwrap()
}

async fn wait_rejected(srv: &TestServer, reason: &str, want: u64) {
    let start = Instant::now();
    while rejected(srv, reason).await != want {
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "{reason} != {want}"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

/// True when the server closed `s` (EOF or reset) within `within`.
async fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(timeout(within, s.read(&mut b)).await, Ok(Ok(0) | Err(_)))
}

#[tokio::test]
async fn sockets_over_the_unpaired_cap_are_closed_at_once_and_real_requests_still_pair() {
    const CAP: usize = 4;
    let srv = spawn_server(|c| c.limits.unpaired_data_conns_per_tunnel = Some(CAP)).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let port = o.private_port;
    let _fwd = forward_loop(c, o, local);

    // Fill the cap with silent sockets.
    let mut held = Vec::new();
    for _ in 0..CAP {
        held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    // Let the acceptor take every permit before probing.
    sleep(Duration::from_millis(100)).await;
    for i in 0..10 {
        let mut extra = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(
            closed_within(&mut extra, Duration::from_millis(100)).await,
            "extra socket {i} not closed in 100 ms"
        );
    }
    assert_eq!(rejected(&srv, "cap").await, 10);
    for s in &mut held {
        assert!(
            !closed_within(s, Duration::from_millis(50)).await,
            "sockets under the cap must stay open"
        );
    }

    // Dropping the silent sockets frees the slots; a real request pairs and succeeds.
    drop(held);
    wait_rejected(&srv, "bad_pair", CAP as u64).await;
    let resp = http_get(srv.http, "foo.test.local", "/real").await;
    assert!(resp.ends_with("hello from /real"), "{resp}");
}

#[tokio::test]
async fn paired_sockets_release_their_slot() {
    let srv = spawn_server(|c| c.limits.unpaired_data_conns_per_tunnel = Some(1)).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, local);
    for i in 0..5 {
        let resp = http_get(srv.http, "foo.test.local", &format!("/{i}")).await;
        assert!(resp.ends_with(&format!("hello from /{i}")), "{resp}");
    }
    assert_eq!(rejected(&srv, "cap").await, 0);
}

#[tokio::test]
async fn bad_pair_frames_are_counted() {
    let srv = spawn_server(|_| {}).await;
    let (_c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    // Wrong frame type, then a well-formed Pair that matches nothing.
    let mut s = TcpStream::connect(("127.0.0.1", o.private_port))
        .await
        .unwrap();
    write_frame(&mut s, &ClientMsg::Close).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(2)).await);
    let mut s = TcpStream::connect(("127.0.0.1", o.private_port))
        .await
        .unwrap();
    write_frame(
        &mut s,
        &Pair {
            conn_id: 42,
            tunnel_id: o.tunnel_id.clone(),
        },
    )
    .await
    .unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(2)).await);
    wait_rejected(&srv, "bad_pair", 2).await;
}

#[tokio::test]
async fn silent_data_socket_is_dropped_at_the_pair_deadline() {
    let srv = spawn_server(|_| {}).await;
    let (_c, o) = open(srv.control, Some("foo"), TOKEN).await.unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", o.private_port))
        .await
        .unwrap();
    let start = Instant::now();
    assert!(closed_within(&mut s, Duration::from_secs(8)).await);
    let waited = start.elapsed();
    assert!(
        (Duration::from_secs(4)..Duration::from_secs(7)).contains(&waited),
        "closed after {waited:?}"
    );
    wait_rejected(&srv, "timeout", 1).await;
}
