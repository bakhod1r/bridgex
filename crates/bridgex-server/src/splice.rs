//! Byte accounting and idle detection for spliced connections.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use prometheus::IntCounter;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::sleep;

use crate::reqlog::{ConnStats, StatusTap};

/// Wraps the public side of a splice: counts bytes in both directions into the global
/// counters and bumps a per-connection activity counter read by [`idle_watch`].
pub struct Metered<S> {
    inner: S,
    activity: Arc<AtomicU64>,
    bytes_in: IntCounter,
    bytes_out: IntCounter,
    /// Per-connection log counters; `None` (the default) without `[state]`.
    stats: Option<(Arc<ConnStats>, Option<StatusTap>)>,
}

impl<S> Metered<S> {
    /// Also feed `stats` (bytes, first write, and with `tap_status` the response status).
    #[must_use]
    pub fn with_stats(mut self, stats: Arc<ConnStats>, tap_status: bool) -> Self {
        self.stats = Some((stats, tap_status.then(StatusTap::default)));
        self
    }

    pub fn new(
        inner: S,
        activity: Arc<AtomicU64>,
        bytes_in: IntCounter,
        bytes_out: IntCounter,
    ) -> Self {
        Self {
            inner,
            activity,
            bytes_in,
            bytes_out,
            stats: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.bytes_in.inc_by(n);
                self.activity.fetch_add(n, Ordering::Relaxed);
                if let Some((st, _)) = &self.stats {
                    st.bytes_in.fetch_add(n, Ordering::Relaxed);
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.bytes_out.inc_by(*n as u64);
                self.activity.fetch_add(*n as u64, Ordering::Relaxed);
                if let Some((st, tap)) = &mut self.stats {
                    st.bytes_out.fetch_add(*n as u64, Ordering::Relaxed);
                    let _ = st.first_write.get_or_init(std::time::Instant::now);
                    if let Some(code) = tap.as_mut().and_then(|t| t.feed(&data[..*n])) {
                        st.status.store(code, Ordering::Relaxed);
                    }
                }
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Completes once `activity` has not moved for a full `idle` period. Cancel-safe: all state
/// is local, so dropping the future simply stops watching.
pub async fn idle_watch(activity: &AtomicU64, idle: Duration) {
    let mut last = activity.load(Ordering::Relaxed);
    loop {
        sleep(idle).await;
        let now = activity.load(Ordering::Relaxed);
        if now == last {
            return;
        }
        last = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_watch_fires_only_after_silence() {
        let activity = Arc::new(AtomicU64::new(0));
        let a2 = Arc::clone(&activity);
        let ticker = tokio::spawn(async move {
            for _ in 0..3 {
                sleep(Duration::from_secs(8)).await;
                a2.fetch_add(1, Ordering::Relaxed);
            }
        });
        let start = tokio::time::Instant::now();
        idle_watch(&activity, Duration::from_secs(10)).await;
        ticker.await.unwrap();
        // Traffic at 8/16/24 s keeps it alive; it fires one full period after the last tick.
        assert!(start.elapsed() >= Duration::from_secs(30));
    }
}
