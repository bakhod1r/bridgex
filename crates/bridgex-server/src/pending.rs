//! Public connections waiting for the client to open the matching data connection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::ServerMsg;
use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{sleep, timeout, Instant};
use tokio_util::sync::CancellationToken;

use crate::metrics::{GaugeGuard, Metrics, PublicResult};
use crate::ratelimit::IpGuard;
use crate::reqlog::ReqLog;
use crate::tls::PublicStream;
use crate::tunnel::Tunnel;
use crate::Shared;

/// Everything a public connection holds until its splice ends.
pub struct ConnPermit {
    _tunnel: OwnedSemaphorePermit,
    _global: Option<OwnedSemaphorePermit>,
    _ip: Option<IpGuard>,
}

impl ConnPermit {
    pub fn new(
        tunnel: OwnedSemaphorePermit,
        global: Option<OwnedSemaphorePermit>,
        ip: Option<IpGuard>,
    ) -> Self {
        Self {
            _tunnel: tunnel,
            _global: global,
            _ip: ip,
        }
    }
}

pub struct PendingConn {
    pub socket: PublicStream,
    /// Bytes already read from the public socket (HTTP head and any body prefix).
    pub prefix: Bytes,
    /// Held until the spliced connection ends; bounds concurrent conns per tunnel.
    pub permit: ConnPermit,
    /// Cancelled when the conn is paired or removed, stopping its reaper.
    pub done: CancellationToken,
    /// Sent to the public side if nobody pairs in time.
    pub timeout_response: Option<Bytes>,
    /// When the public connection was parked; feeds the pairing-latency histogram.
    pub created: Instant,
    /// Keeps `bridgex_pending_conns` accurate on every exit path.
    pub gauge: GaugeGuard,
    /// Pending request-log row; `None` without `[state]`. Emits on drop if never finished.
    pub meta: Option<Box<ReqLog>>,
}

impl PendingConn {
    /// Wrap an accepted public connection; `done` is a child of the tunnel's `closed` token.
    pub fn new(
        tunnel: &Tunnel,
        socket: PublicStream,
        prefix: Bytes,
        permit: ConnPermit,
        timeout_response: Option<Bytes>,
        metrics: &Metrics,
    ) -> Self {
        Self {
            socket,
            prefix,
            permit,
            done: tunnel.closed.child_token(),
            timeout_response,
            created: Instant::now(),
            gauge: metrics.track_pending(),
            meta: None,
        }
    }
}

/// Park `conn`, start its reaper and announce it to the client. `visitor` is the real peer
/// address (behind a trusted proxy: the forwarded one).
///
/// If the control queue cannot take the announcement the connection is handed back (already
/// unregistered) so the caller can answer the public peer.
pub(crate) fn submit(
    sh: &Shared,
    tunnel: &Arc<Tunnel>,
    visitor: SocketAddr,
    conn: PendingConn,
    after: Duration,
) -> Result<(), Box<PendingConn>> {
    let done = conn.done.clone();
    let conn_id = tunnel.add_pending(conn);
    spawn_reaper(sh, Arc::clone(tunnel), conn_id, done, after);
    let msg = ServerMsg::ConnectionReceived {
        conn_id,
        client_ip: visitor.ip(),
        client_port: visitor.port(),
    };
    if tunnel.control_tx.try_send(msg).is_ok() {
        return Ok(());
    }
    match tunnel.pending.remove(&conn_id) {
        Some((_, p)) => {
            p.done.cancel();
            Err(Box::new(p))
        }
        // Already paired or reaped in the meantime: nothing left to answer.
        None => Ok(()),
    }
}

/// Remove and answer the connection if it is still pending after `after`.
fn spawn_reaper(
    sh: &Shared,
    tunnel: Arc<Tunnel>,
    id: u64,
    done: CancellationToken,
    after: Duration,
) {
    let metrics = Arc::clone(&sh.metrics);
    sh.tracker.spawn(async move {
        tokio::select! {
            () = done.cancelled() => {}
            () = sleep(after) => {
                if let Some((_, mut p)) = tunnel.pending.remove(&id) {
                    tracing::debug!(tunnel = %tunnel.id, conn_id = id, "pending connection timed out");
                    metrics.public_conn(tunnel.protocol, PublicResult::Timeout);
                    if let Some(m) = p.meta.take() {
                        m.reject("timeout", p.timeout_response.is_some().then_some(504));
                    }
                    if let Some(resp) = p.timeout_response.take() {
                        let _ = timeout(Duration::from_secs(2), async {
                            p.socket.write_all(&resp).await?;
                            p.socket.shutdown().await
                        })
                        .await;
                    }
                }
            }
        }
    });
}
