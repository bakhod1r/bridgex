//! Public TCP listener of a tunnel: every accepted connection is parked for pairing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use crate::metrics::PublicResult;
use crate::pending::{self, PendingConn};
use crate::tls::PublicStream;
use crate::tunnel::Tunnel;
use crate::Shared;

/// Serve `listener` until the tunnel is cancelled. Dropping it on return frees the port.
pub(crate) async fn accept_loop(listener: TcpListener, tunnel: Arc<Tunnel>, sh: Arc<Shared>) {
    loop {
        tokio::select! {
            () = tunnel.cancel.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, peer)) => admit(sock, peer, &tunnel, &sh),
                Err(e) => {
                    tracing::warn!(error = %e, "tcp accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

/// Park one connection. Over the connection limit, or with the control queue full or closed,
/// the socket is simply dropped: raw TCP has no way to carry an error.
fn admit(sock: TcpStream, peer: SocketAddr, tunnel: &Arc<Tunnel>, sh: &Shared) {
    let Ok(permit) = Arc::clone(&tunnel.conn_limit).try_acquire_owned() else {
        tracing::debug!(tunnel = %tunnel.id, %peer, "tcp connection limit reached");
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Limited);
        return;
    };
    // Best effort: a failure here only costs latency.
    let _ = sock.set_nodelay(true);
    let conn = PendingConn::new(
        tunnel,
        PublicStream::Plain(sock),
        Bytes::new(),
        permit,
        None,
        &sh.metrics,
    );
    if pending::submit(sh, tunnel, peer, conn, sh.cfg.limits.pending_timeout()).is_err() {
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Rejected);
        tracing::debug!(tunnel = %tunnel.id, %peer, "control queue full; dropping tcp connection");
    }
}
