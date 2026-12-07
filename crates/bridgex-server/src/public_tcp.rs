//! Public TCP listener of a tunnel: every accepted connection is parked for pairing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use crate::metrics::PublicResult;
use crate::pending::{self, ConnPermit, PendingConn};
use crate::reqlog::ReqLog;
use crate::store::users::BlockScope;
use crate::store::writer::RequestKind;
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
    if sh.ip_blocked(peer.ip(), BlockScope::Public) {
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Rejected);
        if sh.events.is_some() {
            if let Some(l) = tcp_log(sh, tunnel, peer) {
                l.reject("blocked", None);
            }
        }
        return;
    }
    if tunnel.paused().is_some() {
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Rejected);
        if sh.events.is_some() {
            if let Some(l) = tcp_log(sh, tunnel, peer) {
                l.reject("paused", None);
            }
        }
        return;
    }
    if sh
        .access
        .as_ref()
        .is_some_and(|a| a.over_budget(tunnel.user.as_str()).is_some())
    {
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Limited);
        log_limited(sh, tunnel, peer);
        return;
    }
    // Global cap first: nothing is allocated for the excess.
    let global = match &sh.public_limit {
        Some(l) => match Arc::clone(l).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                sh.metrics
                    .public_conn(tunnel.protocol, PublicResult::Limited);
                log_limited(sh, tunnel, peer);
                return;
            }
        },
        None => None,
    };
    let Some(ip_guard) = tunnel.public_per_ip.try_acquire(peer.ip()) else {
        tracing::debug!(tunnel = %tunnel.id, %peer, "tcp per-ip connection limit reached");
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Limited);
        log_limited(sh, tunnel, peer);
        return;
    };
    let Ok(permit) = Arc::clone(&tunnel.conn_limit).try_acquire_owned() else {
        tracing::debug!(tunnel = %tunnel.id, %peer, "tcp connection limit reached");
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Limited);
        log_limited(sh, tunnel, peer);
        return;
    };
    let permit = ConnPermit::new(permit, global, ip_guard);
    // Best effort: a failure here only costs latency.
    let _ = sock.set_nodelay(true);
    let mut conn = PendingConn::new(
        tunnel,
        PublicStream::Plain(sock),
        Bytes::new(),
        permit,
        None,
        &sh.metrics,
    );
    conn.meta = tcp_log(sh, tunnel, peer);
    if pending::submit(sh, tunnel, peer, conn, sh.cfg.limits.pending_timeout()).is_err() {
        sh.metrics
            .public_conn(tunnel.protocol, PublicResult::Rejected);
        tracing::debug!(tunnel = %tunnel.id, %peer, "control queue full; dropping tcp connection");
    }
}

fn tcp_log(sh: &Shared, tunnel: &Tunnel, peer: SocketAddr) -> Option<Box<ReqLog>> {
    let host = format!("tcp:{}", tunnel.public_port.unwrap_or(0));
    ReqLog::new(sh, RequestKind::Tcp, &host, peer.ip(), Some(tunnel), None)
}

fn log_limited(sh: &Shared, tunnel: &Tunnel, peer: SocketAddr) {
    if sh.events.is_some() {
        if let Some(l) = tcp_log(sh, tunnel, peer) {
            l.reject("limited", None);
        }
    }
}
