//! Control connection: handshake, tunnel registration, heartbeat, shutdown notice.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{
    write_frame, ClientMsg, ErrorCode, FrameReader, ProtoError, Protocol, ServerMsg,
    PROTOCOL_VERSION,
};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{interval_at, timeout, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::auth::AuthError;
use crate::registry::{HostRequest, Listeners, Registration, RegistryError, TunnelGuard};
use crate::reqlog::persisted_ip;
use crate::store::writer::{Event, TunnelClosedEvent, TunnelOpenedEvent};
use crate::tls::PublicStream;
use crate::{data, public_tcp, Shared};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_QUEUE: usize = 256;

type Rd = ReadHalf<PublicStream>;
type Wr = WriteHalf<PublicStream>;

#[derive(Debug, thiserror::Error)]
enum ControlError {
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("rejected ({code:?}): {message}")]
    Rejected { code: ErrorCode, message: String },
    #[error("peer closed")]
    Closed,
    #[error("heartbeat timeout")]
    HeartbeatTimeout,
    #[error("control queue overflow")]
    QueueFull,
}

impl ControlError {
    fn rejected(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Rejected {
            code,
            message: message.into(),
        }
    }
}

impl From<RegistryError> for ControlError {
    fn from(e: RegistryError) -> Self {
        let message = match &e {
            // Don't leak OS details to the peer.
            RegistryError::Io(_) | RegistryError::NoPorts => "server cannot allocate tunnel".into(),
            other => other.to_string(),
        };
        Self::rejected(e.code(), message)
    }
}

/// How the tunnel loop ended, for logging.
enum Exit {
    Kicked,
    Closed,
    Shutdown,
    Dead,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn emit_last_seen(sh: &Shared, tunnel: &crate::tunnel::Tunnel) {
    if let Some(ev) = &sh.events {
        ev.emit(Event::LastSeen {
            user_key: Arc::from(tunnel.user.as_str()),
            ts: now_ms(),
        });
    }
}

/// Tell an over-limit peer why, best effort, then hang up.
pub async fn refuse_rate_limited(mut stream: TcpStream) {
    let msg = ServerMsg::Error {
        code: ErrorCode::RateLimited,
        message: "too many connections from this address".into(),
    };
    let _ = timeout(FLUSH_TIMEOUT * 2, async {
        write_frame(&mut stream, &msg).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut stream)
            .await
            .map_err(ProtoError::from)
    })
    .await;
}

pub async fn serve(stream: TcpStream, peer: SocketAddr, sh: Arc<Shared>) {
    let _ = stream.set_nodelay(true);
    let stream = match &sh.internal_tls {
        Some(acceptor) => match PublicStream::accept_tls(acceptor, stream).await {
            Ok(s) => s,
            Err(e) => return tracing::debug!(%peer, error = %e, "control handshake failed"),
        },
        None => PublicStream::Plain(stream),
    };
    match run(stream, peer, &sh).await {
        Ok(()) => tracing::debug!(%peer, "control connection ended"),
        Err(e) => tracing::debug!(%peer, error = %e, "control connection ended"),
    }
}

async fn read_msg(rd: &mut FrameReader<Rd>, what: &'static str) -> Result<ClientMsg, ControlError> {
    timeout(HANDSHAKE_TIMEOUT, rd.read())
        .await
        .map_err(|_| ControlError::Timeout(what))?
        .map_err(ControlError::from)
}

async fn send(wr: &mut Wr, msg: &ServerMsg) -> Result<(), ControlError> {
    timeout(WRITE_TIMEOUT, write_frame(wr, msg))
        .await
        .map_err(|_| ControlError::Timeout("control write"))?
        .map_err(Into::into)
}

async fn run(stream: PublicStream, peer: SocketAddr, sh: &Arc<Shared>) -> Result<(), ControlError> {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = FrameReader::new(rd);
    let (tx, rx) = mpsc::channel::<ServerMsg>(CONTROL_QUEUE);

    let negotiated = tokio::select! {
        () = sh.shutdown.cancelled() => return Ok(()),
        r = negotiate(&mut rd, &mut wr, sh, tx.clone(), peer.ip()) => r,
    };
    let (guard, listeners) = match negotiated {
        Ok(v) => v,
        Err(e) => {
            if let ControlError::Rejected { code, message } = &e {
                let _ = send(
                    &mut wr,
                    &ServerMsg::Error {
                        code: *code,
                        message: message.clone(),
                    },
                )
                .await;
            }
            return Err(e);
        }
    };
    let tunnel = Arc::clone(guard.tunnel());
    let _active = sh.metrics.track_tunnel(tunnel.protocol);

    // Written directly (not via the queue) so it always precedes any `ConnectionReceived`.
    send(
        &mut wr,
        &ServerMsg::TunnelOpened {
            tunnel_id: tunnel.id.clone(),
            hostname: tunnel.hostname.clone(),
            protocol: tunnel.protocol,
            public_port: tunnel.public_port,
            private_port: tunnel.private_port,
            tls: sh.cfg.public_https_enabled() && tunnel.protocol == Protocol::Http,
        },
    )
    .await?;
    tracing::info!(%peer, user = %tunnel.user, host = %tunnel.hostname, "tunnel opened");
    sh.console.tunnel("opened", &tunnel, String::new());
    if let Some(ev) = &sh.events {
        ev.emit(Event::TunnelOpened(TunnelOpenedEvent {
            tunnel_id: tunnel.id.clone(),
            user_key: tunnel.user.to_string(),
            hostname: tunnel.hostname.clone(),
            protocol: match tunnel.protocol {
                Protocol::Http => "http",
                Protocol::Tcp => "tcp",
            }
            .to_owned(),
            client_ip: persisted_ip(sh, tunnel.control_ip),
            opened_at: tunnel.opened_at,
        }));
        emit_last_seen(sh, &tunnel);
    }

    let Listeners {
        data: data_listener,
        public,
    } = listeners;
    sh.tracker.spawn(data::accept_loop(
        data_listener,
        Arc::clone(&tunnel),
        Arc::clone(sh),
    ));
    if let Some(public) = public {
        sh.tracker.spawn(public_tcp::accept_loop(
            public,
            Arc::clone(&tunnel),
            Arc::clone(sh),
        ));
    }
    let writer = sh.tracker.spawn(writer(wr, rx, tunnel.closed.clone()));

    let (exit, result) = tunnel_loop(&mut rd, &tx, guard.tunnel(), sh).await;
    match &exit {
        Exit::Shutdown => tracing::info!(host = %tunnel.hostname, "tunnel closed by shutdown"),
        Exit::Closed | Exit::Dead | Exit::Kicked => {
            tracing::info!(host = %tunnel.hostname, "tunnel closed");
        }
    }
    // Registry entries, port, user slot and splices go away here, on every exit path.
    drop(guard);
    let _ = timeout(FLUSH_TIMEOUT * 3, writer).await;
    sh.console.tunnel(
        "closed",
        &tunnel,
        match exit {
            Exit::Closed => "client",
            Exit::Shutdown => "shutdown",
            Exit::Dead => "dead",
            Exit::Kicked => "kicked",
        }
        .to_owned(),
    );
    if let Some(ev) = &sh.events {
        let n = std::sync::atomic::Ordering::Relaxed;
        ev.emit(Event::TunnelClosed(TunnelClosedEvent {
            tunnel_id: tunnel.id.clone(),
            closed_at: now_ms(),
            reason: match exit {
                Exit::Closed => "client",
                Exit::Shutdown => "shutdown",
                Exit::Dead => "dead",
                Exit::Kicked => "kicked",
            }
            .to_owned(),
            conns: tunnel.stats.conns.load(n),
            bytes_in: tunnel.stats.bytes_in.load(n),
            bytes_out: tunnel.stats.bytes_out.load(n),
        }));
        emit_last_seen(sh, &tunnel);
    }
    result
}

async fn negotiate(
    rd: &mut FrameReader<Rd>,
    wr: &mut Wr,
    sh: &Arc<Shared>,
    control_tx: mpsc::Sender<ServerMsg>,
    control_ip: std::net::IpAddr,
) -> Result<(TunnelGuard, Listeners), ControlError> {
    match read_msg(rd, "hello").await? {
        ClientMsg::Hello { version, .. } if version == PROTOCOL_VERSION => {}
        ClientMsg::Hello { version, .. } => {
            return Err(ControlError::rejected(
                ErrorCode::VersionMismatch,
                format!("server speaks protocol {PROTOCOL_VERSION}, client sent {version}"),
            ))
        }
        _ => {
            return Err(ControlError::rejected(
                ErrorCode::Internal,
                "expected hello",
            ))
        }
    }
    send(
        wr,
        &ServerMsg::Welcome {
            version: PROTOCOL_VERSION,
            server: sh.server_name.clone(),
            heartbeat_secs: sh.cfg.limits.heartbeat_secs,
        },
    )
    .await?;

    let (protocol, subdomain, cname, token) = match read_msg(rd, "open_tunnel").await? {
        ClientMsg::OpenTunnel {
            protocol,
            subdomain,
            cname,
            token,
        } => (protocol, subdomain, cname, token),
        ClientMsg::Close => return Err(ControlError::Closed),
        _ => {
            return Err(ControlError::rejected(
                ErrorCode::Internal,
                "expected open_tunnel",
            ))
        }
    };

    let verdict = crate::gate::PEER_IP
        .scope(control_ip, sh.auth.verify(&token))
        .await;
    let user = verdict.map_err(|e| match e {
        AuthError::InvalidToken => {
            sh.metrics.auth_failure();
            ControlError::rejected(ErrorCode::Unauthorized, "invalid token")
        }
        AuthError::Denied(m) => {
            sh.metrics.auth_failure();
            ControlError::rejected(ErrorCode::Unauthorized, m)
        }
        AuthError::Backend(m) => {
            tracing::error!(error = %m, "auth backend failure");
            ControlError::rejected(ErrorCode::Internal, "authentication unavailable")
        }
    })?;

    let host = match (cname, subdomain) {
        (Some(_), _) if !sh.cfg.allow_unverified_cname => {
            return Err(ControlError::rejected(
                ErrorCode::SubdomainInvalid,
                "custom hostnames are not enabled",
            ))
        }
        (Some(c), _) => HostRequest::Custom(c),
        (None, Some(s)) => HostRequest::Subdomain(s),
        (None, None) => HostRequest::Random,
    };
    let limits = sh
        .access
        .as_ref()
        .map(|a| a.limits_for(&user))
        .unwrap_or_default();
    Ok(sh.registry.register(Registration {
        user,
        limits,
        protocol,
        host,
        control_tx,
        control_ip,
        parent: &sh.shutdown,
    })?)
}

/// Sole owner of the control socket's write half.
async fn writer(mut wr: Wr, mut rx: mpsc::Receiver<ServerMsg>, closed: CancellationToken) {
    loop {
        tokio::select! {
            biased;
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                if send(&mut wr, &msg).await.is_err() {
                    closed.cancel();
                    return;
                }
            }
            () = closed.cancelled() => break,
        }
    }
    // Flush whatever was queued before the tunnel ended (e.g. `Shutdown`).
    let _ = timeout(FLUSH_TIMEOUT, async {
        while let Ok(msg) = rx.try_recv() {
            if send(&mut wr, &msg).await.is_err() {
                return;
            }
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut wr).await;
    })
    .await;
}

async fn tunnel_loop(
    rd: &mut FrameReader<Rd>,
    tx: &mpsc::Sender<ServerMsg>,
    tunnel: &Arc<crate::tunnel::Tunnel>,
    sh: &Arc<Shared>,
) -> (Exit, Result<(), ControlError>) {
    let limits = &sh.cfg.limits;
    let period = limits.heartbeat_interval();
    let mut ticker = interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let deadline = limits.heartbeat_deadline();
    let mut last_seen = Instant::now();
    let mut nonce = 0u64;

    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => {
                let _ = tx.try_send(ServerMsg::Shutdown {
                    reason: "server shutting down".into(),
                    retry_after_secs: 5,
                });
                drain(tunnel, limits.shutdown_grace(), limits.conns_per_tunnel).await;
                return (Exit::Shutdown, Ok(()));
            }
            () = tunnel.closed.cancelled() => {
                let exit = if tunnel.kick_reason.get().is_some() { Exit::Kicked } else { Exit::Dead };
                return (exit, Err(ControlError::Closed));
            }
            _ = ticker.tick() => {
                if last_seen.elapsed() > deadline {
                    return (Exit::Dead, Err(ControlError::HeartbeatTimeout));
                }
                emit_last_seen(sh, tunnel);
                nonce += 1;
                if tx.try_send(ServerMsg::Ping { nonce }).is_err() {
                    return (Exit::Dead, Err(ControlError::QueueFull));
                }
            }
            msg = rd.read::<ClientMsg>() => {
                last_seen = Instant::now();
                match msg {
                    Ok(ClientMsg::Ping { nonce }) => {
                        if tx.try_send(ServerMsg::Pong { nonce }).is_err() {
                            return (Exit::Dead, Err(ControlError::QueueFull));
                        }
                    }
                    Ok(ClientMsg::Pong { .. }) => {}
                    Ok(ClientMsg::Close) => return (Exit::Closed, Ok(())),
                    Ok(_) => tracing::debug!("ignoring unexpected control message"),
                    Err(e) => return (Exit::Dead, Err(e.into())),
                }
            }
        }
    }
}

/// Wait (bounded by `grace`) until every connection permit is back, i.e. no splice is running.
async fn drain(tunnel: &crate::tunnel::Tunnel, grace: Duration, total: usize) {
    let Ok(total) = u32::try_from(total) else {
        return;
    };
    let _ = timeout(grace, tunnel.conn_limit.acquire_many(total)).await;
}
