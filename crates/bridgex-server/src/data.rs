//! Private-port acceptor: pairs client data connections with pending public ones.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{FrameReader, Pair, ProtoError};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use crate::metrics::{DataReject, PublicResult};
use crate::pending::PendingConn;
use crate::reqlog::ConnStats;
use crate::splice::{idle_watch, Metered};
use crate::tls::{HandshakeError, PublicStream};
use crate::tunnel::{DataSlot, Tunnel};
use crate::Shared;

/// How often a running splice is charged to its user's daily byte budget.
const QUOTA_TICK: Duration = Duration::from_secs(1);
/// One deadline for TLS handshake plus `Pair` frame.
const PAIR_TIMEOUT: Duration = Duration::from_secs(5);
/// Shorter deadline for sockets that are not from the control IP.
const FOREIGN_PAIR_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a data socket never became a splice.
#[derive(Debug, thiserror::Error)]
enum PairError {
    #[error("handshake and pair frame not done within {PAIR_TIMEOUT:?}")]
    Timeout,
    #[error("tls handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("bad pair frame: {0}")]
    Frame(#[from] ProtoError),
    #[error("pair frame names another tunnel")]
    WrongTunnel,
    #[error("no pending connection with that id")]
    UnknownConn,
}

impl PairError {
    fn reason(&self) -> DataReject {
        match self {
            Self::Timeout | Self::Handshake(HandshakeError::Timeout) => DataReject::Timeout,
            _ => DataReject::BadPair,
        }
    }
}

pub async fn accept_loop(listener: TcpListener, tunnel: Arc<Tunnel>, sh: Arc<Shared>) {
    loop {
        tokio::select! {
            // Stays up while draining so already-announced connections can still pair.
            () = tunnel.closed.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, peer)) => admit(sock, peer, &tunnel, &sh),
                Err(e) => {
                    tracing::warn!(error = %e, "data accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

/// Spawn the pairing task for `sock`, or close it at once when the tunnel already has too many
/// sockets that have not paired. The permit is taken before any handshake work.
fn admit(sock: TcpStream, peer: SocketAddr, tunnel: &Arc<Tunnel>, sh: &Arc<Shared>) {
    let Some(permit) = tunnel.admit_data(peer.ip()) else {
        sh.metrics.data_rejected(DataReject::Cap);
        tracing::debug!(tunnel = %tunnel.id, %peer, "unpaired data connection cap reached");
        return;
    };
    sh.tracker
        .spawn(pair(sock, permit, Arc::clone(tunnel), Arc::clone(sh)));
}

/// TLS handshake plus the `Pair` frame, under one shared deadline.
async fn handshake_and_read(
    sock: TcpStream,
    sh: &Shared,
    deadline: Duration,
) -> Result<(FrameReader<PublicStream>, Pair), PairError> {
    timeout(deadline, async {
        let _ = sock.set_nodelay(true);
        let sock = match &sh.internal_tls {
            Some(acceptor) => PublicStream::accept_tls(acceptor, sock).await?,
            None => PublicStream::Plain(sock),
        };
        let mut reader = FrameReader::new(sock);
        let pair = reader.read::<Pair>().await?;
        Ok((reader, pair))
    })
    .await
    .map_err(|_| PairError::Timeout)?
}

/// Claim the pending public connection `pair` refers to.
fn claim(tunnel: &Tunnel, pair: &Pair) -> Result<PendingConn, PairError> {
    if pair.tunnel_id != tunnel.id {
        return Err(PairError::WrongTunnel);
    }
    // Single use: removal is the claim. Unknown, late or forged ids find nothing.
    let (_, p) = tunnel
        .pending
        .remove(&pair.conn_id)
        .ok_or(PairError::UnknownConn)?;
    p.done.cancel();
    Ok(p)
}

async fn pair(sock: TcpStream, unpaired: DataSlot, tunnel: Arc<Tunnel>, sh: Arc<Shared>) {
    let deadline = if unpaired.foreign {
        FOREIGN_PAIR_TIMEOUT
    } else {
        PAIR_TIMEOUT
    };
    let (reader, pair) = match handshake_and_read(sock, &sh, deadline).await {
        Ok(v) => v,
        Err(e) => {
            sh.metrics.data_rejected(e.reason());
            return tracing::debug!(tunnel = %tunnel.id, error = %e, "data connection rejected");
        }
    };
    // Client may have sent payload right behind the Pair frame.
    let (mut data, early) = reader.into_parts();
    let p = match claim(&tunnel, &pair) {
        Ok(p) => p,
        Err(e) => {
            sh.metrics.data_rejected(e.reason());
            return tracing::debug!(tunnel = %tunnel.id, error = %e, "data connection rejected");
        }
    };
    // Paired: the socket no longer counts against the unpaired cap.
    drop(unpaired);
    let PendingConn {
        socket,
        prefix,
        permit: _permit,
        created,
        gauge,
        meta,
        ..
    } = p;
    drop(gauge);
    sh.metrics
        .observe_pair_latency(created.elapsed().as_secs_f64());
    sh.metrics
        .public_conn(tunnel.protocol, PublicResult::Paired);
    let activity = Arc::new(AtomicU64::new(0));
    tunnel
        .stats
        .conns
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut socket = Metered::new(
        socket,
        Arc::clone(&activity),
        sh.metrics.bytes_in(),
        sh.metrics.bytes_out(),
    );
    // Log counters exist only with `[state]`; otherwise nothing extra is allocated.
    let stats = meta.as_ref().map(|m| {
        let st = Arc::new(ConnStats::default());
        (st, m.is_http())
    });
    if let Some((st, http)) = &stats {
        socket = socket.with_stats(Arc::clone(st), *http);
    }
    let prefix_len = prefix.len() as u64;

    let bytes_in = sh.metrics.bytes_in();
    let spliced = async {
        data.write_all(&prefix).await?;
        // Head bytes were read before pairing, so they bypass the metered wrapper.
        bytes_in.inc_by(prefix.len() as u64);
        if !early.is_empty() {
            socket.write_all(&early).await?;
        }
        copy_bidirectional(&mut socket, &mut data).await
    };
    // Bytes already charged to the user's daily budget (the rest is charged at the end).
    let charged = AtomicU64::new(0);
    let quota_watch = async {
        let (Some(a), Some((st, _))) = (sh.access.as_ref(), stats.as_ref()) else {
            return std::future::pending::<()>().await;
        };
        let n = std::sync::atomic::Ordering::Relaxed;
        let mut tick = tokio::time::interval(QUOTA_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let total = st.bytes_in.load(n) + prefix_len + st.bytes_out.load(n);
            let delta = total.saturating_sub(charged.swap(total, n));
            a.charge(tunnel.user.as_str(), delta);
            if a.over_budget(tunnel.user.as_str()).is_some() {
                return;
            }
        }
    };
    tokio::select! {
        biased;
        () = tunnel.closed.cancelled() => {}
        () = quota_watch => {
            tracing::debug!(tunnel = %tunnel.id, "splice closed: daily byte quota exceeded");
        }
        () = idle_watch(&activity, sh.cfg.limits.idle_timeout()) => {
            tracing::debug!(tunnel = %tunnel.id, "splice closed after idle timeout");
        }
        res = spliced => if let Err(e) = res {
            tracing::debug!(tunnel = %tunnel.id, error = %e, "splice ended with error");
        },
    }
    // Every exit path of the splice lands here, so exactly one row is emitted.
    if let (Some(m), Some((st, _))) = (meta, stats) {
        tunnel.stats.bytes_in.fetch_add(
            st.bytes_in.load(std::sync::atomic::Ordering::Relaxed) + prefix_len,
            std::sync::atomic::Ordering::Relaxed,
        );
        tunnel.stats.bytes_out.fetch_add(
            st.bytes_out.load(std::sync::atomic::Ordering::Relaxed),
            std::sync::atomic::Ordering::Relaxed,
        );
        if let Some(a) = &sh.access {
            let n = std::sync::atomic::Ordering::Relaxed;
            let total = st.bytes_in.load(n) + prefix_len + st.bytes_out.load(n);
            a.charge(tunnel.user.as_str(), total.saturating_sub(charged.load(n)));
        }
        m.paired(&st, prefix_len);
    }
}
