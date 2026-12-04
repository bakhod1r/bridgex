mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bridgex_proto::ErrorCode;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

fn public(o: &Opened) -> SocketAddr {
    SocketAddr::from((
        [127, 0, 0, 1],
        o.public_port.expect("tcp tunnel has public port"),
    ))
}

/// Write `data` and read the same number of bytes back, concurrently.
async fn echo_roundtrip(addr: SocketAddr, data: Vec<u8>) -> Vec<u8> {
    let (mut r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
    let len = data.len();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await.unwrap();
        w // keep the write half open until the reader is done
    });
    let mut back = vec![0u8; len];
    timeout(T, r.read_exact(&mut back))
        .await
        .expect("echo timeout")
        .unwrap();
    drop(writer.await.unwrap());
    back
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[tokio::test]
async fn one_mebibyte_echo_is_byte_identical() {
    let srv = spawn_server(|_| {}).await;
    let echo = spawn_echo().await;
    let (c, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    assert!(o.public_port.is_some());
    assert_eq!(o.hostname, DOMAIN);
    let addr = public(&o);
    let _fwd = forward_loop(c, o, echo);

    let data = pseudo_random(1 << 20, 0x9e37_79b9_7f4a_7c15);
    assert!(echo_roundtrip(addr, data.clone()).await == data);
}

#[tokio::test]
async fn twenty_concurrent_connections() {
    let srv = spawn_server(|c| c.limits.conns_per_ip_per_tunnel = 0).await;
    let echo = spawn_echo().await;
    let (c, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    let addr = public(&o);
    let _fwd = forward_loop(c, o, echo);

    let tasks: Vec<_> = (0..20u64)
        .map(|i| {
            tokio::spawn(async move {
                let data = pseudo_random(64 * 1024 + i as usize, i + 1);
                (echo_roundtrip(addr, data.clone()).await == data, i)
            })
        })
        .collect();
    for t in tasks {
        let (ok, i) = t.await.unwrap();
        assert!(ok, "connection {i} corrupted");
    }
}

#[tokio::test]
async fn port_is_released_when_control_closes() {
    let srv = spawn_server(|c| c.public_tcp_port_range = [0, 0]).await;
    let (c, o) = open_tcp(srv.control, TOKEN).await.unwrap();
    let addr = public(&o);
    assert!(TcpStream::connect(addr).await.is_ok());
    assert_eq!(srv.server.active_tunnels(), 1);

    drop(c);
    timeout(T, async {
        while TcpStream::connect(addr).await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("public port still accepting after control close");
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn allocator_range_is_reused_after_close() {
    // Reserve two adjacent-free ports by probing, then hand exactly one to the server.
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let srv = spawn_server(|c| c.public_tcp_port_range = [port, port]).await;
    assert_eq!(srv.server.free_public_ports(), Some(1));

    let (c1, o1) = open_tcp(srv.control, TOKEN).await.unwrap();
    assert_eq!(o1.public_port, Some(port));
    assert_eq!(srv.server.free_public_ports(), Some(0));
    let err = open_tcp(srv.control, TOKEN).await.err().unwrap();
    assert_eq!(err.0, ErrorCode::Internal);

    drop(c1);
    timeout(T, async {
        while srv.server.free_public_ports() != Some(1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("port not returned");
    // The old listener may linger for a moment; the allocator retries busy ports.
    let (_c2, o2) = timeout(T, async {
        loop {
            if let Ok(v) = open_tcp(srv.control, TOKEN).await {
                break v;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("port not reusable");
    assert_eq!(o2.public_port, Some(port));
}

#[tokio::test]
async fn tcp_tunnels_reject_hostnames_and_bad_tokens() {
    let srv = spawn_server(|_| {}).await;
    let err = open_with(
        srv.control,
        bridgex_proto::Protocol::Tcp,
        Some("foo"),
        TOKEN,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.0, ErrorCode::SubdomainInvalid);
    let err = open_tcp(srv.control, "wrong").await.err().unwrap();
    assert_eq!(err.0, ErrorCode::Unauthorized);
    assert_eq!(srv.server.active_tunnels(), 0);
}

#[tokio::test]
async fn unpaired_tcp_connection_is_closed_after_pending_timeout() {
    let srv = spawn_server(|c| c.limits.pending_timeout_secs = 1).await;
    let (_c, o) = open_tcp(srv.control, TOKEN).await.unwrap(); // never answers ConnectionReceived
    let mut s = TcpStream::connect(public(&o)).await.unwrap();
    let mut buf = [0u8; 1];
    let n = timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("connection not closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
}
