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
