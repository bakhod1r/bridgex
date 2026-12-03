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

#[cfg(test)]
mod tests {
    use bridgex_proto::ErrorCode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::testutil::*;

    async fn run_once(
        cfg: &ClientConfig,
        state: &mut State,
        stop: &CancellationToken,
    ) -> Result<SessionEnd, ClientError> {
        let (tx, _rx) = watch::channel(None);
        timeout(Duration::from_secs(15), run(cfg, state, stop, &tx))
            .await
            .expect("session hung")
    }

    #[tokio::test]
    async fn answers_ping_then_follows_server_shutdown() {
        let (addr, srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(&mut wr, &opened("a.test", Protocol::Http, 1))
                .await
                .unwrap();
            write_frame(&mut wr, &ServerMsg::Ping { nonce: 42 })
                .await
                .unwrap();
            let pong = rd.read::<ClientMsg>().await.unwrap();
            write_frame(
                &mut wr,
                &ServerMsg::Shutdown {
                    reason: "deploy".into(),
                    retry_after_secs: 7,
                },
            )
            .await
            .unwrap();
            pong
        })
        .await;
        let mut state = State::default();
        let end = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut state,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            end,
            SessionEnd::Shutdown {
                retry_after: Duration::from_secs(7)
            }
        );
        assert!(matches!(srv.await.unwrap(), ClientMsg::Pong { nonce: 42 }));
        assert!(state.ever_opened);
    }

    #[tokio::test]
    async fn mid_session_error_frame_is_rejected_error() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(&mut wr, &opened("a.test", Protocol::Http, 1))
                .await
                .unwrap();
            write_frame(
                &mut wr,
                &ServerMsg::Error {
                    code: ErrorCode::Internal,
                    message: "boom".into(),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, ClientError::Rejected { code: ErrorCode::Internal, message } if message == "boom"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn silent_server_trips_heartbeat_timeout() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 1).await;
            write_frame(&mut wr, &opened("a.test", Protocol::Http, 1))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(8)).await;
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ClientError::HeartbeatTimeout(d) if d == Duration::from_secs(3)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn welcome_with_other_version_is_fatal_mismatch() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            rd.read::<ClientMsg>().await.unwrap();
            write_frame(&mut wr, &welcome(PROTOCOL_VERSION + 1, 5))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ClientError::VersionMismatch { server, client }
                if server == PROTOCOL_VERSION + 1 && client == PROTOCOL_VERSION),
            "{err:?}"
        );
        assert!(err.is_fatal());
    }

    #[tokio::test]
    async fn wrong_first_frame_is_unexpected_welcome() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            rd.read::<ClientMsg>().await.unwrap();
            write_frame(&mut wr, &ServerMsg::Pong { nonce: 1 })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ClientError::Unexpected("welcome")), "{err:?}");
    }

    #[tokio::test]
    async fn wrong_second_frame_is_unexpected_tunnel_opened() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 5).await;
            write_frame(&mut wr, &ServerMsg::Ping { nonce: 1 })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
        .await;
        let mut state = State::default();
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut state,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ClientError::Unexpected("tunnel_opened")),
            "{err:?}"
        );
        assert!(!state.ever_opened);
    }

    #[tokio::test]
    async fn error_during_handshake_is_rejection() {
        let (addr, _srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 5).await;
            write_frame(
                &mut wr,
                &ServerMsg::Error {
                    code: ErrorCode::SubdomainTaken,
                    message: "taken".into(),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                ClientError::Rejected {
                    code: ErrorCode::SubdomainTaken,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn silent_server_during_handshake_times_out_closed_server_errors() {
        // Server hangs up straight after Hello: the welcome read fails with a protocol error.
        let (addr, _srv) = fake_server(|mut rd, wr| async move {
            rd.read::<ClientMsg>().await.unwrap();
            drop(wr);
        })
        .await;
        let err = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ClientError::Proto(_)), "{err:?}");
        assert!(!err.is_fatal());
    }

    #[tokio::test]
    async fn local_cancel_sends_close_and_ends_cancelled() {
        let stop = CancellationToken::new();
        let (addr, srv) = fake_server(|mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(&mut wr, &opened("a.test", Protocol::Http, 1))
                .await
                .unwrap();
            rd.read::<ClientMsg>().await.unwrap()
        })
        .await;
        let trigger = stop.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            trigger.cancel();
        });
        let end = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(end, SessionEnd::Cancelled);
        assert!(matches!(srv.await.unwrap(), ClientMsg::Close));
    }

    #[tokio::test]
    async fn cancelled_before_connect_never_dials() {
        let stop = CancellationToken::new();
        stop.cancel();
        // Nothing listens here; a dial attempt would fail with Connect instead.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let end = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut State::default(),
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(end, SessionEnd::Cancelled);
    }

    #[tokio::test]
    async fn http_subdomain_is_pinned_for_reconnect_but_tcp_is_not() {
        for (protocol, expect) in [(Protocol::Http, Some("abc")), (Protocol::Tcp, None)] {
            let (addr, _srv) = fake_server(move |mut rd, mut wr| async move {
                accept_hello(&mut rd, &mut wr, 30).await;
                write_frame(&mut wr, &opened("abc.test.local", protocol, 1))
                    .await
                    .unwrap();
                write_frame(
                    &mut wr,
                    &ServerMsg::Shutdown {
                        reason: "x".into(),
                        retry_after_secs: 0,
                    },
                )
                .await
                .unwrap();
            })
            .await;
            let mut state = State::default();
            let cfg = client_cfg(addr, protocol, true);
            run_once(&cfg, &mut state, &CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(state.pinned_subdomain.as_deref(), expect, "{protocol:?}");
        }
        // A pinned name is requested on the next open; an explicit one is never overridden.
        let (addr, srv) = fake_server(|mut rd, mut wr| async move {
            let open = accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(
                &mut wr,
                &ServerMsg::Error {
                    code: ErrorCode::Internal,
                    message: String::new(),
                },
            )
            .await
            .unwrap();
            open
        })
        .await;
        let mut state = State {
            pinned_subdomain: Some("abc".into()),
            ever_opened: true,
        };
        let _ = run_once(
            &client_cfg(addr, Protocol::Http, true),
            &mut state,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(srv.await.unwrap(), ClientMsg::OpenTunnel { subdomain: Some(s), token, .. } if s == "abc" && token == "tok")
        );
    }

    #[tokio::test]
    async fn connection_received_pairs_on_data_port_and_gets_502_when_local_is_down() {
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_port = data.local_addr().unwrap().port();
        let stop = CancellationToken::new();
        let (addr, _srv) = fake_server(move |mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(&mut wr, &opened("a.test", Protocol::Http, data_port))
                .await
                .unwrap();
            write_frame(
                &mut wr,
                &ServerMsg::ConnectionReceived {
                    conn_id: 9,
                    client_ip: "127.0.0.1".parse().unwrap(),
                    client_port: 1,
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        })
        .await;
        let mut cfg = client_cfg(addr, Protocol::Http, true);
        // Port 1 on loopback refuses connections.
        cfg.spec.local_port = 1;
        let trigger = stop.clone();
        let session =
            tokio::spawn(async move { run_once(&cfg, &mut State::default(), &trigger).await });
        let (sock, _) = timeout(Duration::from_secs(5), data.accept())
            .await
            .unwrap()
            .unwrap();
        let (rd, mut wr) = tokio::io::split(sock);
        let mut rd = FrameReader::new(rd);
        let pair = rd.read::<bridgex_proto::Pair>().await.unwrap();
        assert_eq!((pair.conn_id, pair.tunnel_id.as_str()), (9, "tid"));
        let mut resp = String::new();
        let (mut inner, buffered) = rd.into_parts();
        // Bytes the frame reader had already pulled in belong to the response.
        resp.push_str(&String::from_utf8_lossy(&buffered));
        wr.shutdown().await.ok();
        timeout(Duration::from_secs(5), inner.read_to_string(&mut resp))
            .await
            .unwrap()
            .ok();
        assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
        assert!(resp.contains("local service is not reachable"));
        stop.cancel();
        assert_eq!(session.await.unwrap().unwrap(), SessionEnd::Cancelled);
    }
}
