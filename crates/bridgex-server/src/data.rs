//! Private-port acceptor: pairs client data connections with pending public ones.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{FrameReader, Pair, ProtoError};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{sleep, timeout};

use crate::metrics::{DataReject, PublicResult};
use crate::pending::PendingConn;
use crate::splice::{idle_watch, Metered};
use crate::tls::{HandshakeError, PublicStream};
use crate::tunnel::Tunnel;
use crate::Shared;

/// One deadline for TLS handshake plus `Pair` frame.
const PAIR_TIMEOUT: Duration = Duration::from_secs(5);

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
    let Ok(permit) = Arc::clone(&tunnel.unpaired_limit).try_acquire_owned() else {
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
) -> Result<(FrameReader<PublicStream>, Pair), PairError> {
    timeout(PAIR_TIMEOUT, async {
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

async fn pair(
    sock: TcpStream,
    unpaired: OwnedSemaphorePermit,
    tunnel: Arc<Tunnel>,
    sh: Arc<Shared>,
) {
    let (reader, pair) = match handshake_and_read(sock, &sh).await {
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
        ..
    } = p;
    drop(gauge);
    sh.metrics
        .observe_pair_latency(created.elapsed().as_secs_f64());
    sh.metrics
        .public_conn(tunnel.protocol, PublicResult::Paired);
    let activity = Arc::new(AtomicU64::new(0));
    let mut socket = Metered::new(
        socket,
        Arc::clone(&activity),
        sh.metrics.bytes_in(),
        sh.metrics.bytes_out(),
    );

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
    tokio::select! {
        biased;
        () = tunnel.closed.cancelled() => {}
        () = idle_watch(&activity, sh.cfg.limits.idle_timeout()) => {
            tracing::debug!(tunnel = %tunnel.id, "splice closed after idle timeout");
        }
        res = spliced => if let Err(e) = res {
            tracing::debug!(tunnel = %tunnel.id, error = %e, "splice ended with error");
        },
    }
}
