//! Private-port acceptor: pairs client data connections with pending public ones.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{FrameReader, Pair};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use crate::metrics::PublicResult;
use crate::pending::PendingConn;
use crate::splice::{idle_watch, Metered};
use crate::tls::PublicStream;
use crate::tunnel::Tunnel;
use crate::Shared;

const PAIR_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn accept_loop(listener: TcpListener, tunnel: Arc<Tunnel>, sh: Arc<Shared>) {
    loop {
        tokio::select! {
            // Stays up while draining so already-announced connections can still pair.
            () = tunnel.closed.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, _)) => {
                    sh.tracker.spawn(pair(sock, Arc::clone(&tunnel), Arc::clone(&sh)));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "data accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn pair(sock: TcpStream, tunnel: Arc<Tunnel>, sh: Arc<Shared>) {
    let _ = sock.set_nodelay(true);
    let sock = match &sh.internal_tls {
        Some(acceptor) => match PublicStream::accept_tls(acceptor, sock).await {
            Ok(s) => s,
            Err(e) => return tracing::debug!(error = %e, "data handshake failed"),
        },
        None => PublicStream::Plain(sock),
    };
    let mut reader = FrameReader::new(sock);
    let Ok(Ok(pair)) = timeout(PAIR_TIMEOUT, reader.read::<Pair>()).await else {
        return;
    };
    // Client may have sent payload right behind the Pair frame.
    let (mut data, early) = reader.into_parts();
    if pair.tunnel_id != tunnel.id {
        return;
    }
    // Single use: removal is the claim. Unknown, late or forged ids find nothing.
    let Some((_, p)) = tunnel.pending.remove(&pair.conn_id) else {
        return;
    };
    p.done.cancel();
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
