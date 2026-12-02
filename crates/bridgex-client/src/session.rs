//! One control-connection session: handshake, open tunnel, serve until it ends.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bridgex_proto::{write_frame, ClientMsg, FrameReader, Protocol, ServerMsg, PROTOCOL_VERSION};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep_until, timeout, Instant};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::error::ClientError;
use crate::forward::{self, Target};
use crate::transport::{BoxIo, Dialer};
use crate::{ClientConfig, TunnelInfo};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long in-flight forwards may finish after Ctrl-C or a server `Shutdown`.
const DRAIN_GRACE: Duration = Duration::from_secs(5);
/// Silence tolerated, in heartbeat periods.
const MISS_LIMIT: u32 = 3;

/// State that outlives a single session.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// Subdomain assigned on first open; re-requested on reconnect so the URL stays stable.
    pinned_subdomain: Option<String>,
    /// A tunnel has been opened at least once.
    pub ever_opened: bool,
}

/// Why a session ended without error.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// Local shutdown requested.
    Cancelled,
    /// Server asked us to come back later.
    Shutdown { retry_after: Duration },
}

type Rd = ReadHalf<BoxIo>;
type Wr = WriteHalf<BoxIo>;

struct Opened {
    rd: FrameReader<Rd>,
    wr: Wr,
    dialer: Dialer,
    info: TunnelInfo,
    server_ip: SocketAddr,
    heartbeat: Duration,
}

/// Run one session. Resolves when the session ends; forwards are drained or cancelled first.
pub(crate) async fn run(
    cfg: &ClientConfig,
    state: &mut State,
    shutdown: &CancellationToken,
    info_tx: &watch::Sender<Option<TunnelInfo>>,
) -> Result<SessionEnd, ClientError> {
    let opened = tokio::select! {
        () = shutdown.cancelled() => return Ok(SessionEnd::Cancelled),
        r = open(cfg, state) => r?,
    };
    let Opened {
        mut rd,
        mut wr,
        dialer,
        info,
        server_ip,
        heartbeat,
    } = opened;

    state.ever_opened = true;
    // Only HTTP tunnels have a hostname worth pinning; TCP tunnels reject hostname requests.
    if cfg.spec.protocol == Protocol::Http
        && cfg.spec.subdomain.is_none()
        && cfg.spec.cname.is_none()
    {
        state.pinned_subdomain = info.hostname.split('.').next().map(str::to_owned);
    }
    tracing::info!(host = %info.hostname, "tunnel open");
    info_tx.send_replace(Some(info.clone()));

    let target = Arc::new(Target {
        protocol: cfg.spec.protocol,
        local_host: cfg.spec.local_host.clone(),
        local_port: cfg.spec.local_port,
        data_addr: SocketAddr::new(server_ip.ip(), info.private_port),
        tunnel_id: info.tunnel_id.clone(),
        dialer,
    });
    let forwards = TaskTracker::new();
    let cancel_forwards = CancellationToken::new();
    // Any exit path, including `?`, aborts forwards still running.
    let _abort = cancel_forwards.clone().drop_guard();

    let silence_limit = heartbeat * MISS_LIMIT;
    let mut deadline = Instant::now() + silence_limit;

    let end = loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                // Best effort: tell the server we are leaving.
                let _ = send(&mut wr, &ClientMsg::Close).await;
                break SessionEnd::Cancelled;
            }
            () = sleep_until(deadline) => return Err(ClientError::HeartbeatTimeout(silence_limit)),
            msg = rd.read::<ServerMsg>() => {
                deadline = Instant::now() + silence_limit;
                match msg? {
                    ServerMsg::ConnectionReceived { conn_id, .. } => {
                        let (t, c) = (Arc::clone(&target), cancel_forwards.clone());
                        forwards.spawn(async move { forward::handle(&t, conn_id, c).await });
                    }
                    ServerMsg::Ping { nonce } => send(&mut wr, &ClientMsg::Pong { nonce }).await?,
                    ServerMsg::Pong { .. } | ServerMsg::Welcome { .. } | ServerMsg::TunnelOpened { .. } => {}
                    ServerMsg::Error { code, message } => {
                        return Err(ClientError::Rejected { code, message })
                    }
                    ServerMsg::Shutdown { reason, retry_after_secs } => {
                        tracing::info!(%reason, "server shutdown notice");
                        break SessionEnd::Shutdown {
                            retry_after: Duration::from_secs(u64::from(retry_after_secs)),
                        };
                    }
                }
            }
        }
    };

    // Let in-flight transfers finish for a bounded time; the drop guard then cancels the rest.
    forwards.close();
    if timeout(DRAIN_GRACE, forwards.wait()).await.is_err() {
        tracing::warn!("forwards still running after grace; aborting them");
    }
    Ok(end)
}

async fn send(wr: &mut Wr, msg: &ClientMsg) -> Result<(), ClientError> {
    timeout(WRITE_TIMEOUT, write_frame(wr, msg))
        .await
        .map_err(|_| ClientError::Timeout("control write"))?
        .map_err(Into::into)
}

async fn read_handshake(
    rd: &mut FrameReader<Rd>,
    what: &'static str,
) -> Result<ServerMsg, ClientError> {
    let msg = timeout(HANDSHAKE_TIMEOUT, rd.read::<ServerMsg>())
        .await
        .map_err(|_| ClientError::Timeout(what))??;
    match msg {
        ServerMsg::Error { code, message } => Err(ClientError::Rejected { code, message }),
        other => Ok(other),
    }
}

/// Connect, say hello, open the tunnel.
async fn open(cfg: &ClientConfig, state: &State) -> Result<Opened, ClientError> {
    let dialer = Dialer::new(cfg).await?;
    let connect_err = |source| ClientError::Connect {
        addr: cfg.server.clone(),
        source,
    };
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(cfg.server.as_str()))
        .await
        .map_err(|_| ClientError::Timeout("control connect"))?
        .map_err(connect_err)?;
    let server_ip = tcp.peer_addr().map_err(connect_err)?;
    tcp.set_nodelay(true).ok();
    let stream = dialer.wrap(tcp).await.map_err(connect_err)?;
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = FrameReader::new(rd);

    send(
        &mut wr,
        &ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            client: format!("bridgex-client/{}", env!("CARGO_PKG_VERSION")),
        },
    )
    .await?;
    let heartbeat = match read_handshake(&mut rd, "welcome").await? {
        ServerMsg::Welcome {
            version,
            heartbeat_secs,
            ..
        } => {
            if version != PROTOCOL_VERSION {
                return Err(ClientError::VersionMismatch {
                    server: version,
                    client: PROTOCOL_VERSION,
                });
            }
            Duration::from_secs(u64::from(heartbeat_secs.max(1)))
        }
        _ => return Err(ClientError::Unexpected("welcome")),
    };

    send(
        &mut wr,
        &ClientMsg::OpenTunnel {
            protocol: cfg.spec.protocol,
            subdomain: cfg
                .spec
                .subdomain
                .clone()
                .or_else(|| state.pinned_subdomain.clone()),
            cname: cfg.spec.cname.clone(),
            token: cfg.token.clone(),
        },
    )
    .await?;
    match read_handshake(&mut rd, "tunnel_opened").await? {
        ServerMsg::TunnelOpened {
            tunnel_id,
            hostname,
            protocol,
            public_port,
            private_port,
            tls,
        } => Ok(Opened {
            rd,
            wr,
            dialer,
            info: TunnelInfo {
                tunnel_id,
                hostname,
                protocol,
                public_port,
                private_port,
                tls,
            },
            server_ip,
            heartbeat,
        }),
        _ => Err(ClientError::Unexpected("tunnel_opened")),
    }
}
