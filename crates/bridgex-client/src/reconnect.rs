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
}
