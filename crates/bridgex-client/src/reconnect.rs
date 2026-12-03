//! Reconnect supervision: exponential backoff with jitter and the retry policy.

use std::time::Duration;

use bridgex_proto::ErrorCode;
use rand::Rng;
use tokio::sync::watch;
use tokio::time::{sleep, Instant};
use tokio_util::sync::CancellationToken;

use crate::error::ClientError;
use crate::session::{self, SessionEnd, State};
use crate::{ClientConfig, TunnelInfo};

const BASE: Duration = Duration::from_millis(500);
const CAP: Duration = Duration::from_secs(30);
/// A session this long counts as healthy and resets the backoff.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
/// How long `SubdomainTaken` is retried on reconnect while the server reaps the old tunnel.
const TAKEN_RETRY_WINDOW: Duration = Duration::from_secs(30);

/// Exponential backoff: 0.5 s doubling to a 30 s cap, with equal jitter.
#[derive(Debug)]
pub(crate) struct Backoff {
    current: Duration,
}

impl Backoff {
    pub(crate) fn new() -> Self {
        Self { current: BASE }
    }

    /// Next delay. `jitter` in `[0, 1)` scales the window to `[current/2, current)`.
    pub(crate) fn next_delay(&mut self, jitter: f64) -> Duration {
        let delay = self.current.mul_f64(0.5 + 0.5 * jitter.clamp(0.0, 1.0));
        self.current = (self.current * 2).min(CAP);
        delay
    }

    pub(crate) fn reset(&mut self) {
        self.current = BASE;
    }
}

fn is_taken(e: &ClientError) -> bool {
    matches!(
        e,
        ClientError::Rejected {
            code: ErrorCode::SubdomainTaken,
            ..
        }
    )
}

pub(crate) async fn supervise(
    cfg: &ClientConfig,
    shutdown: &CancellationToken,
    info: &watch::Sender<Option<TunnelInfo>>,
) -> Result<(), ClientError> {
    let mut state = State::default();
    let mut backoff = Backoff::new();
    let mut taken_since: Option<Instant> = None;

    loop {
        let started = Instant::now();
        let result = session::run(cfg, &mut state, shutdown, info).await;
        info.send_replace(None);
        if started.elapsed() >= HEALTHY_AFTER {
            backoff.reset();
        }

        let delay = match result {
            Ok(SessionEnd::Cancelled) => return Ok(()),
            Ok(SessionEnd::Shutdown { retry_after }) => {
                if !cfg.reconnect {
                    return Ok(());
                }
                tracing::info!(?retry_after, "server is shutting down; will reconnect");
                taken_since = None;
                retry_after
            }
            Err(e) => {
                // A server that refuses the very first open (unsupported protocol, no free
                // ports, name taken, limit hit...) will keep refusing; only a tunnel that
                // was once up is worth retrying for.
                let refused_first_open =
                    matches!(e, ClientError::Rejected { .. }) && !state.ever_opened;
                if e.is_fatal() || refused_first_open || !cfg.reconnect {
                    return Err(e);
                }
                if is_taken(&e) {
                    // On reconnect "taken" is our own stale tunnel, which the server drops
                    // once it notices.
                    let since = *taken_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= TAKEN_RETRY_WINDOW {
                        return Err(e);
                    }
                } else {
                    taken_since = None;
                }
                let delay = backoff.next_delay(rand::thread_rng().gen());
                tracing::warn!(error = %e, retry_in = ?delay, "session lost");
                delay
            }
        };

        tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            () = sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_then_caps() {
        let mut b = Backoff::new();
        let secs: Vec<f64> = (0..9).map(|_| b.next_delay(1.0).as_secs_f64()).collect();
        assert_eq!(secs, [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]);
    }

    #[test]
    fn jitter_stays_in_window_and_reset_works() {
        let mut b = Backoff::new();
        b.next_delay(0.0);
        assert_eq!(b.next_delay(0.0), Duration::from_millis(500)); // 1 s window, min half
        b.reset();
        assert_eq!(b.next_delay(0.0), Duration::from_millis(250));
    }

    #[test]
    fn fatal_classification() {
        let rej = |code| ClientError::Rejected {
            code,
            message: String::new(),
        };
        assert!(rej(ErrorCode::Unauthorized).is_fatal());
        assert!(rej(ErrorCode::SubdomainInvalid).is_fatal());
        assert!(rej(ErrorCode::VersionMismatch).is_fatal());
        assert!(ClientError::VersionMismatch {
            server: 2,
            client: 1
        }
        .is_fatal());
        assert!(!rej(ErrorCode::SubdomainTaken).is_fatal());
        assert!(!rej(ErrorCode::TunnelLimit).is_fatal());
        assert!(!ClientError::ServerClosed.is_fatal());
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use bridgex_proto::{write_frame, ClientMsg, Protocol, ServerMsg};

    use crate::testutil::*;

    async fn supervise_with(
        cfg: &ClientConfig,
        stop: &CancellationToken,
    ) -> Result<(), ClientError> {
        let (tx, _rx) = watch::channel(None);
        tokio::time::timeout(Duration::from_secs(20), supervise(cfg, stop, &tx))
            .await
            .expect("supervise hung")
    }

    #[test]
    fn only_subdomain_taken_counts_as_taken() {
        let rej = |code| ClientError::Rejected {
            code,
            message: String::new(),
        };
        assert!(is_taken(&rej(ErrorCode::SubdomainTaken)));
        assert!(!is_taken(&rej(ErrorCode::TunnelLimit)));
        assert!(!is_taken(&ClientError::ServerClosed));
    }

    #[tokio::test]
    async fn first_open_refusal_is_final_even_with_reconnect() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&attempts);
        let addr = fake_server_loop(move |_, mut rd, mut wr| {
            let seen = Arc::clone(&seen);
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                accept_hello(&mut rd, &mut wr, 30).await;
                write_frame(
                    &mut wr,
                    &ServerMsg::Error {
                        code: ErrorCode::TunnelLimit,
                        message: "full".into(),
                    },
                )
                .await
                .unwrap();
            }
        })
        .await;
        let err = supervise_with(
            &client_cfg(addr, Protocol::Http, true),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                ClientError::Rejected {
                    code: ErrorCode::TunnelLimit,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "must not retry");
    }

    #[tokio::test]
    async fn lost_session_reconnects_and_reuses_assigned_subdomain() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let addr = fake_server_loop(move |n, mut rd, mut wr| {
            let tx = tx.clone();
            async move {
                let open = accept_hello(&mut rd, &mut wr, 30).await;
                let ClientMsg::OpenTunnel { subdomain, .. } = open else {
                    panic!("expected open_tunnel");
                };
                tx.send((n, subdomain)).unwrap();
                write_frame(&mut wr, &opened("abc.test.local", Protocol::Http, 1))
                    .await
                    .unwrap();
                if n == 0 {
                    return; // drop: session lost after the tunnel was up
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        })
        .await;
        let stop = CancellationToken::new();
        let cfg = client_cfg(addr, Protocol::Http, true);
        let (cfg2, stop2) = (cfg.clone(), stop.clone());
        let task = tokio::spawn(async move { supervise_with(&cfg2, &stop2).await });
        assert_eq!(rx.recv().await.unwrap(), (0, None));
        assert_eq!(rx.recv().await.unwrap(), (1, Some("abc".to_owned())));
        stop.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn lost_session_without_reconnect_returns_error() {
        let addr = fake_server_loop(|_, mut rd, mut wr| async move {
            accept_hello(&mut rd, &mut wr, 30).await;
            write_frame(&mut wr, &opened("abc.test.local", Protocol::Http, 1))
                .await
                .unwrap();
        })
        .await;
        let err = supervise_with(
            &client_cfg(addr, Protocol::Http, false),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(!err.is_fatal(), "{err:?}");
    }

    #[tokio::test]
    async fn server_shutdown_ends_ok_without_reconnect_and_retries_with_it() {
        let conns = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&conns);
        let addr = fake_server_loop(move |_, mut rd, mut wr| {
            let c = Arc::clone(&c);
            async move {
                accept_hello(&mut rd, &mut wr, 30).await;
                write_frame(&mut wr, &opened("abc.test.local", Protocol::Http, 1))
                    .await
                    .unwrap();
                write_frame(
                    &mut wr,
                    &ServerMsg::Shutdown {
                        reason: "deploy".into(),
                        retry_after_secs: 0,
                    },
                )
                .await
                .unwrap();
                c.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
        .await;
        supervise_with(
            &client_cfg(addr, Protocol::Http, false),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(conns.load(Ordering::SeqCst), 1);

        let stop = CancellationToken::new();
        let cfg = client_cfg(addr, Protocol::Http, true);
        let (cfg2, stop2) = (cfg.clone(), stop.clone());
        let task = tokio::spawn(async move { supervise_with(&cfg2, &stop2).await });
        tokio::time::timeout(Duration::from_secs(10), async {
            while conns.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("client did not reconnect after shutdown notice");
        stop.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn taken_on_reconnect_keeps_retrying_until_cancelled() {
        let conns = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&conns);
        let addr = fake_server_loop(move |n, mut rd, mut wr| {
            let c = Arc::clone(&c);
            async move {
                accept_hello(&mut rd, &mut wr, 30).await;
                if n == 0 {
                    write_frame(&mut wr, &opened("abc.test.local", Protocol::Http, 1))
                        .await
                        .unwrap();
                } else {
                    write_frame(
                        &mut wr,
                        &ServerMsg::Error {
                            code: ErrorCode::SubdomainTaken,
                            message: "mine".into(),
                        },
                    )
                    .await
                    .unwrap();
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        })
        .await;
        let stop = CancellationToken::new();
        let cfg = client_cfg(addr, Protocol::Http, true);
        let (cfg2, stop2) = (cfg.clone(), stop.clone());
        let task = tokio::spawn(async move { supervise_with(&cfg2, &stop2).await });
        tokio::time::timeout(Duration::from_secs(15), async {
            while conns.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("taken was not retried");
        stop.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn cancel_during_backoff_returns_ok() {
        // Nothing listens: every attempt fails with Connect and the loop sleeps in backoff.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let stop = CancellationToken::new();
        let trigger = stop.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.cancel();
        });
        supervise_with(&client_cfg(addr, Protocol::Tcp, true), &stop)
            .await
            .unwrap();
    }
}
