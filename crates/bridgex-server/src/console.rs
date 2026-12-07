//! In-process fan-out for the console's live stream: tunnel lifecycle events, the writer's
//! per-batch ticks and the stream-client count. Publishing never blocks and never fails; with
//! no subscriber an event is simply dropped.

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::store::writer::LiveTick;

/// A tunnel lifecycle change. Carries metadata only (no tokens, no addresses).
#[derive(Debug, Clone)]
pub struct TunnelEvent {
    /// `opened`, `closed`, `kicked`, `paused` or `resumed`.
    pub kind: &'static str,
    pub id: String,
    pub host: String,
    pub owner: String,
    /// Close reason, kick reason, or pause end (unix ms) as text; empty when not applicable.
    pub detail: String,
}

/// An abuse rule that fired and acted. Carries a subject (user key or address prefix), no
/// secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleHit {
    pub rule: String,
    pub metric: &'static str,
    /// User key, or the stored address prefix for per-address metrics.
    pub subject: String,
    pub value: f64,
    pub threshold: f64,
    pub action: &'static str,
    /// What was done: `flagged`, `suspended` or `blocked`.
    pub outcome: &'static str,
    pub at: i64,
}

impl RuleHit {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "rule": self.rule, "metric": self.metric, "subject": self.subject,
            "value": self.value, "threshold": self.threshold, "action": self.action,
            "outcome": self.outcome, "at": self.at,
        })
    }
}

pub struct Console {
    pub tunnels: broadcast::Sender<TunnelEvent>,
    /// Abuse rule hits, for the stream's `rule` event.
    pub rules: broadcast::Sender<RuleHit>,
    /// Per-batch ticks of the event writer; `None` without `[state]`.
    pub live: Option<broadcast::Sender<LiveTick>>,
    pub started: Instant,
    /// Open `/admin/api/stream` connections.
    pub sse_clients: AtomicUsize,
    /// Short-lived results of the heavier read queries, so dashboards cannot hammer the
    /// database. One lock: concurrent identical requests wait for the first computation.
    cache: tokio::sync::Mutex<HashMap<String, (Instant, Arc<serde_json::Value>)>>,
}

/// How long a cached statistics result is served.
pub const CACHE_TTL: Duration = Duration::from_secs(5);

impl Console {
    pub fn new(live: Option<broadcast::Sender<LiveTick>>) -> Self {
        Self {
            tunnels: broadcast::channel(256).0,
            rules: broadcast::channel(64).0,
            live,
            started: Instant::now(),
            sse_clients: AtomicUsize::new(0),
            cache: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// `f`'s result for `key`, reusing one computed less than [`CACHE_TTL`] ago. Errors are
    /// not cached.
    pub async fn cached<E, F, Fut>(&self, key: String, f: F) -> Result<Arc<serde_json::Value>, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<serde_json::Value, E>>,
    {
        let mut m = self.cache.lock().await;
        if let Some((at, v)) = m.get(&key) {
            if at.elapsed() < CACHE_TTL {
                return Ok(Arc::clone(v));
            }
        }
        let v = Arc::new(f().await?);
        m.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        m.insert(key, (Instant::now(), Arc::clone(&v)));
        Ok(v)
    }

    pub fn tunnel(&self, kind: &'static str, t: &crate::tunnel::Tunnel, detail: String) {
        // No receiver is not an error.
        let _ = self.tunnels.send(TunnelEvent {
            kind,
            id: t.id.clone(),
            host: t.hostname.clone(),
            owner: t.user.to_string(),
            detail,
        });
    }
}
