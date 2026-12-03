//! One forwarded connection: dial local service and server, pair, splice.

use std::net::SocketAddr;
use std::time::Duration;

use bridgex_proto::{write_frame, Pair, Protocol};
use tokio::io::{copy, copy_bidirectional, sink, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::transport::{BoxIo, Dialer};

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const PAIR_TIMEOUT: Duration = Duration::from_secs(5);
/// After an error response, how long to let the peer finish before closing.
const LINGER: Duration = Duration::from_secs(2);

/// Everything a forward needs, fixed for the life of a session.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub protocol: Protocol,
    pub local_host: String,
    pub local_port: u16,
    /// Server private (data) port address.
    pub data_addr: SocketAddr,
    pub tunnel_id: String,
    /// Secures data connections the same way as the control connection.
    pub dialer: Dialer,
}

fn bad_gateway() -> Vec<u8> {
    let body = "bridgex: local service is not reachable\n";
    format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn dial_local(t: &Target) -> std::io::Result<TcpStream> {
    let s = timeout(
        DIAL_TIMEOUT,
        TcpStream::connect((t.local_host.as_str(), t.local_port)),
    )
    .await
    .map_err(|_| std::io::ErrorKind::TimedOut)??;
    s.set_nodelay(true)?;
    Ok(s)
}

async fn dial_data(t: &Target) -> std::io::Result<BoxIo> {
    let s = timeout(DIAL_TIMEOUT, TcpStream::connect(t.data_addr))
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut)??;
    s.set_nodelay(true)?;
    t.dialer.wrap(s).await
}

/// Handle one `ConnectionReceived`. Never panics; failures are logged and the connection dropped.
pub(crate) async fn handle(t: &Target, conn_id: u64, cancel: CancellationToken) {
    tokio::select! {
        () = cancel.cancelled() => {}
        () = forward(t, conn_id) => {}
    }
}

async fn forward(t: &Target, conn_id: u64) {
    // Dial both sides in parallel; a dead local service must not stop us from pairing, or the
    // public side would wait for the server's pending timeout (504) instead of getting a 502.
    let (local, data) = tokio::join!(dial_local(t), dial_data(t));
    let mut data = match data {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(conn_id, error = %e, "cannot reach server data port");
            return;
        }
    };
    let pair = Pair {
        conn_id,
        tunnel_id: t.tunnel_id.clone(),
    };
    match timeout(PAIR_TIMEOUT, write_frame(&mut data, &pair)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return tracing::warn!(conn_id, error = %e, "pairing failed"),
        Err(_) => return tracing::warn!(conn_id, "pairing timed out"),
    }

    let mut local = match local {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(conn_id, error = %e, port = t.local_port, "local service unreachable");
            if t.protocol == Protocol::Http {
                reject(&mut data).await;
            }
            return;
        }
    };
    match copy_bidirectional(&mut local, &mut data).await {
        Ok((up, down)) => tracing::debug!(conn_id, up, down, "connection finished"),
        Err(e) => tracing::debug!(conn_id, error = %e, "connection ended with error"),
    }
}

/// Write a 502, then let the peer hang up so unread request bytes cannot turn the close into a
/// reset that destroys the response.
async fn reject(data: &mut BoxIo) {
    let finish = async {
        data.write_all(&bad_gateway()).await?;
        data.shutdown().await?;
        copy(data, &mut sink()).await.map(drop)
    };
    if let Ok(Err(e)) = timeout(LINGER, finish).await {
        tracing::debug!(error = %e, "502 delivery interrupted");
    }
}

#[cfg(test)]
mod tests {
    use bridgex_proto::FrameReader;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn target(protocol: Protocol, data_addr: SocketAddr, local_port: u16) -> Target {
        Target {
            protocol,
            local_host: "127.0.0.1".into(),
            local_port,
            data_addr,
            tunnel_id: "tid".into(),
            dialer: Dialer::for_server("127.0.0.1:1", true, None).await.unwrap(),
        }
    }

    async fn closed_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn bad_gateway_has_matching_content_length() {
        let raw = String::from_utf8(bad_gateway()).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 502 Bad Gateway"));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
    }

    #[tokio::test]
    async fn unreachable_data_port_drops_quietly() {
        let t = target(
            Protocol::Http,
            format!("127.0.0.1:{}", closed_port().await)
                .parse()
                .unwrap(),
            closed_port().await,
        )
        .await;
        tokio::time::timeout(
            Duration::from_secs(10),
            handle(&t, 1, CancellationToken::new()),
        )
        .await
        .expect("handle hung");
    }

    #[tokio::test]
    async fn tcp_tunnel_with_dead_local_service_pairs_then_closes_without_502() {
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = target(
            Protocol::Tcp,
            data.local_addr().unwrap(),
            closed_port().await,
        )
        .await;
        let fwd = tokio::spawn(async move { handle(&t, 5, CancellationToken::new()).await });
        let (sock, _) = data.accept().await.unwrap();
        let mut rd = FrameReader::new(sock);
        let pair = rd.read::<bridgex_proto::Pair>().await.unwrap();
        assert_eq!((pair.conn_id, pair.tunnel_id.as_str()), (5, "tid"));
        let (mut sock, buffered) = rd.into_parts();
        let mut rest = buffered.to_vec();
        sock.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "raw TCP must not get HTTP bytes: {rest:?}");
        fwd.await.unwrap();
    }

    #[tokio::test]
    async fn splices_both_directions_after_pairing() {
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = target(
            Protocol::Tcp,
            data.local_addr().unwrap(),
            local.local_addr().unwrap().port(),
        )
        .await;
        let fwd = tokio::spawn(async move { handle(&t, 6, CancellationToken::new()).await });
        let (mut svc, _) = local.accept().await.unwrap();
        let (sock, _) = data.accept().await.unwrap();
        let mut rd = FrameReader::new(sock);
        rd.read::<bridgex_proto::Pair>().await.unwrap();
        let (mut sock, buffered) = rd.into_parts();
        assert!(buffered.is_empty());
        sock.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        svc.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        svc.write_all(b"pong").await.unwrap();
        sock.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(svc);
        drop(sock);
        tokio::time::timeout(Duration::from_secs(5), fwd)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn pairing_stops_when_server_hangs_up_before_we_write() {
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = data.local_addr().unwrap();
        let t = target(Protocol::Http, addr, closed_port().await).await;
        // Accept and immediately close so the pair write or later steps see a dead peer.
        tokio::spawn(async move {
            let (s, _) = data.accept().await.unwrap();
            drop(s);
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            handle(&t, 7, CancellationToken::new()),
        )
        .await
        .expect("handle hung");
    }

    #[tokio::test]
    async fn cancel_aborts_a_stuck_forward() {
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = target(
            Protocol::Tcp,
            data.local_addr().unwrap(),
            local.local_addr().unwrap().port(),
        )
        .await;
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let fwd = tokio::spawn(async move { handle(&t, 8, c2).await });
        let (_svc, _) = local.accept().await.unwrap();
        let (_sock, _) = data.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!fwd.is_finished(), "idle splice should keep running");
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), fwd)
            .await
            .unwrap()
            .unwrap();
    }
}
