//! Bounded event queue and the dedicated writer thread. Producers call [`EventSink::emit`]
//! from async code: it never blocks or awaits; a full queue drops the event and counts it.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use prometheus::IntCounter;
use rusqlite::{params, Connection};
use tokio::sync::broadcast;

use super::audit::{self, AuditEntry, AuditKey};
use super::retention;
use super::rollup::{self, Hist, Rollups, BUCKETS};
use super::{Store, StoreError};
use crate::config::{IpMode, RequestLogConfig, RetentionConfig, StateConfig};

/// Milliseconds since the Unix epoch; injectable for tests.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Wall clock.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    })
}

/// Kind of a logged public connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Http,
    Ws,
    Tcp,
}

impl RequestKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Ws => "ws",
            Self::Tcp => "tcp",
        }
    }
}

/// Metadata of one public connection. Never carries bodies, credentials or query strings.
#[derive(Debug, Clone)]
pub struct RequestEvent {
    pub ts_ms: i64,
    pub kind: RequestKind,
    pub user_key: Option<String>,
    pub tunnel_id: Option<String>,
    pub host: String,
    pub client_ip: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub outcome: &'static str,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub ttfb_ms: Option<u32>,
    pub duration_ms: u32,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TunnelOpenedEvent {
    pub tunnel_id: String,
    pub user_key: String,
    pub hostname: String,
    pub protocol: String,
    pub client_ip: Option<String>,
    pub opened_at: i64,
}

#[derive(Debug, Clone)]
pub struct TunnelClosedEvent {
    pub tunnel_id: String,
    pub closed_at: i64,
    pub reason: String,
    pub conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Everything the writer persists.
#[derive(Debug, Clone)]
pub enum Event {
    Request(Box<RequestEvent>),
    TunnelOpened(TunnelOpenedEvent),
    TunnelClosed(TunnelClosedEvent),
    LastSeen {
        user_key: Arc<str>,
        ts: i64,
    },
    Register {
        user_key: Arc<str>,
        display: Option<String>,
        auto_approve: bool,
        ip: IpAddr,
        ts: i64,
    },
    /// A `system` audit row raised by the data path (quota exceeded, pause expired).
    Audit {
        ts: i64,
        action: &'static str,
        target: String,
        details: serde_json::Value,
    },
}

/// Producer handle: bounded, lock-free from the caller's view, never blocks.
#[derive(Clone)]
pub struct EventSink {
    tx: SyncSender<Event>,
    dropped: IntCounter,
    depth: Arc<AtomicUsize>,
    capacity: usize,
}

impl EventSink {
    /// Queues `e`, or drops it and bumps the drop counter when the queue is full or closed.
    pub fn emit(&self, e: Event) {
        // Counted before the send so the writer's decrement can never run first.
        self.depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(e).is_err() {
            self.depth.fetch_sub(1, Ordering::Relaxed);
            self.dropped.inc();
        }
    }

    /// Events queued and not yet committed (approximate).
    pub fn queue_depth(&self) -> usize {
        self.depth.load(Ordering::Relaxed)
    }

    /// Queue capacity (`state.event_queue`).
    pub fn queue_capacity(&self) -> usize {
        self.capacity
    }

    /// Events dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped.get()
    }
}

/// Aggregated view of one writer batch, for SSE subscribers.
#[derive(Debug, Clone, Default)]
pub struct LiveTick {
    pub at: i64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub lat_hist_delta: Hist,
    pub active_tunnels: u64,
    /// Up to [`RECENT_MAX`] most recent request summaries of the batch.
    pub recent: Vec<RecentRequest>,
}

/// Request summary shown in the live activity feed.
#[derive(Debug, Clone)]
pub struct RecentRequest {
    pub ts_ms: i64,
    pub user_key: Option<String>,
    pub host: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub duration_ms: u32,
}

const RECENT_MAX: usize = 50;
const ROLLUP_KEY_CAP: usize = 10_000;
const BROADCAST_CAP: usize = 64;

/// Writer tuning.
#[derive(Debug, Clone)]
pub struct WriterConfig {
    pub queue: usize,
    pub batch: usize,
    pub flush: Duration,
    /// Longest the shutdown drain may take.
    pub drain: Duration,
    /// How often pending rollups are upserted.
    pub rollup_flush: Duration,
    pub retention_every: Duration,
    pub retention: RetentionConfig,
    /// Rows per retention `DELETE`.
    pub prune_chunk: u32,
    pub rollup_key_cap: usize,
    /// Audit chain HMAC key; `None` keeps the unkeyed chain.
    pub audit_key: Option<AuditKey>,
    /// `request_log.enabled`: false keeps rollups only.
    pub log_rows: bool,
    /// `request_log.sample_rate`: fraction of requests that get a row (never affects rollups).
    pub sample_rate: f64,
    /// Applied to addresses the writer itself persists.
    pub ip_mode: IpMode,
}

/// Deterministic row sampler: an error accumulator, so rate 0 and 1 are exact and 0.25 keeps
/// exactly every fourth request.
#[derive(Debug)]
pub struct RowSampler {
    enabled: bool,
    rate: f64,
    acc: f64,
}

impl RowSampler {
    pub fn new(enabled: bool, rate: f64) -> Self {
        Self {
            enabled,
            rate,
            acc: 0.0,
        }
    }

    /// Whether the next request gets a `request_log` row.
    pub fn take(&mut self) -> bool {
        if !self.enabled || self.rate <= 0.0 {
            return false;
        }
        if self.rate >= 1.0 {
            return true;
        }
        self.acc += self.rate;
        if self.acc >= 1.0 - 1e-9 {
            self.acc -= 1.0;
            return true;
        }
        false
    }
}

impl WriterConfig {
    pub fn new(state: &StateConfig, retention: &RetentionConfig) -> Self {
        Self {
            queue: state.event_queue,
            batch: state.writer_batch,
            flush: Duration::from_millis(state.writer_flush_ms),
            drain: Duration::from_secs(3),
            rollup_flush: Duration::from_secs(10),
            retention_every: Duration::from_secs(600),
            retention: retention.clone(),
            prune_chunk: 5000,
            rollup_key_cap: ROLLUP_KEY_CAP,
            audit_key: None,
            log_rows: true,
            sample_rate: 1.0,
            ip_mode: IpMode::Truncated,
        }
    }

    /// Applies `[request_log]` (row logging, sampling, address mode).
    #[must_use]
    pub fn with_request_log(mut self, rl: &RequestLogConfig) -> Self {
        self.log_rows = rl.enabled;
        self.sample_rate = rl.sample_rate;
        self.ip_mode = rl.ip_mode;
        self
    }

    /// Sets the audit chain key (see [`AuditKey::from_config`]).
    #[must_use]
    pub fn with_audit_key(mut self, key: Option<AuditKey>) -> Self {
        self.audit_key = key;
        self
    }
}

/// Counters exposed for tests and the system page.
#[derive(Debug, Default)]
pub struct WriterStats {
    /// Committed transactions carrying events or rollups.
    pub transactions: AtomicU64,
    /// Events applied.
    pub events: AtomicU64,
    /// Retention runs completed.
    pub prunes: AtomicU64,
}

/// Owner of the writer thread.
pub struct WriterHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    stats: Arc<WriterStats>,
    live: broadcast::Sender<LiveTick>,
}

impl WriterHandle {
    pub fn stats(&self) -> &WriterStats {
        &self.stats
    }

    /// Subscribes to per-batch live ticks.
    pub fn subscribe(&self) -> broadcast::Receiver<LiveTick> {
        self.live.subscribe()
    }

    /// Sender side of the live ticks, so the console can subscribe per stream.
    pub fn live_sender(&self) -> broadcast::Sender<LiveTick> {
        self.live.clone()
    }

    /// Stops the writer: drains (bounded), flushes rollups, checkpoints and joins. Blocking;
    /// call from `spawn_blocking` inside async code.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            if j.join().is_err() {
                tracing::error!("store writer thread panicked");
            }
        }
    }
}

/// Starts the writer thread. `dropped` is the drop metric counter.
pub fn spawn(
    store: &Store,
    cfg: WriterConfig,
    dropped: IntCounter,
    clock: Clock,
) -> Result<(EventSink, WriterHandle), StoreError> {
    let conn = store.writer_connection()?;
    audit::introduce_key(&conn, cfg.audit_key.as_ref())?;
    let last_anchor = audit::read_anchor(&conn)?.map_or(0, |(id, _)| id);
    let (tx, rx) = mpsc::sync_channel(cfg.queue.max(1));
    let (live, _) = broadcast::channel(BROADCAST_CAP);
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(WriterStats::default());
    let sampler = RowSampler::new(cfg.log_rows, cfg.sample_rate);
    let depth = Arc::new(AtomicUsize::new(0));
    let capacity = cfg.queue.max(1);
    let mut w = Writer {
        depth: Arc::clone(&depth),
        conn,
        rollups: Rollups::new(cfg.rollup_key_cap),
        cfg,
        clock,
        stats: Arc::clone(&stats),
        live: live.clone(),
        active: 0,
        last_rollup_flush: Instant::now(),
        last_prune: Instant::now(),
        last_anchor,
        sampler,
    };
    let thread_stop = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("bridgex-store-writer".into())
        .spawn(move || w.run(&rx, &thread_stop))
        .map_err(|source| StoreError::Io {
            path: store.path().to_owned(),
            source,
        })?;
    Ok((
        EventSink {
            tx,
            dropped,
            depth,
            capacity,
        },
        WriterHandle {
            stop,
            join: Some(join),
            stats,
            live,
        },
    ))
}

struct Writer {
    depth: Arc<AtomicUsize>,
    conn: Connection,
    rollups: Rollups,
    cfg: WriterConfig,
    clock: Clock,
    stats: Arc<WriterStats>,
    live: broadcast::Sender<LiveTick>,
    active: u64,
    last_rollup_flush: Instant,
    last_prune: Instant,
    /// Audit anchor id last written to the log.
    last_anchor: i64,
    sampler: RowSampler,
}

const POLL: Duration = Duration::from_millis(50);

impl Writer {
    fn run(&mut self, rx: &mpsc::Receiver<Event>, stop: &AtomicBool) {
        let mut disconnected = false;
        while !stop.load(Ordering::SeqCst) && !disconnected {
            let mut batch = Vec::new();
            match rx.recv_timeout(self.cfg.flush.min(POLL)) {
                Ok(e) => {
                    batch.push(e);
                    let deadline = Instant::now() + self.cfg.flush;
                    while batch.len() < self.cfg.batch && !stop.load(Ordering::SeqCst) {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            break;
                        }
                        match rx.recv_timeout(left.min(POLL)) {
                            Ok(e) => batch.push(e),
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => disconnected = true,
            }
            self.commit(batch, false);
            self.maybe_prune();
        }
        self.drain(rx);
        self.commit(Vec::new(), true);
        if let Err(e) = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)") {
            tracing::warn!(error = %e, "store: wal checkpoint failed");
        }
    }

    /// Bounded shutdown drain of whatever is still queued.
    fn drain(&mut self, rx: &mpsc::Receiver<Event>) {
        let deadline = Instant::now() + self.cfg.drain;
        loop {
            let mut batch = Vec::new();
            while batch.len() < self.cfg.batch {
                match rx.try_recv() {
                    Ok(e) => batch.push(e),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                }
            }
            if batch.is_empty() {
                return;
            }
            self.commit(batch, false);
            if Instant::now() >= deadline {
                return;
            }
        }
    }

    fn maybe_prune(&mut self) {
        if self.last_prune.elapsed() < self.cfg.retention_every {
            return;
        }
        self.last_prune = Instant::now();
        let now = (self.clock)();
        match retention::prune(&self.conn, &self.cfg.retention, now, self.cfg.prune_chunk) {
            Ok(r) => {
                self.stats.prunes.fetch_add(1, Ordering::Relaxed);
                self.set_meta("last_retention_at", now);
                tracing::debug!(?r, "store: retention pass");
            }
            Err(e) => tracing::warn!(error = %e, "store: retention failed"),
        }
    }

    fn set_meta(&self, key: &str, ts: i64) {
        if let Err(e) = self.conn.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![key, ts.to_string()],
        ) {
            tracing::warn!(error = %e, key, "store: meta write failed");
        }
    }

    /// Logs the audit chain head when it moved, for shipping to an external log.
    fn log_anchor(&mut self) {
        match audit::read_anchor(&self.conn) {
            Ok(Some((id, hash))) if id != self.last_anchor => {
                self.last_anchor = id;
                tracing::info!(target: "audit_anchor", "{}", audit::anchor_log_line(id, &hash));
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "store: audit anchor read failed"),
        }
    }

    /// Applies `batch` (and due rollups) in one transaction. Errors are logged, never fatal.
    fn commit(&mut self, batch: Vec<Event>, force_rollups: bool) {
        let rollups_due = !self.rollups.is_empty()
            && (force_rollups || self.last_rollup_flush.elapsed() >= self.cfg.rollup_flush);
        if batch.is_empty() && !rollups_due {
            return;
        }
        let mut tick = LiveTick {
            at: (self.clock)(),
            ..LiveTick::default()
        };
        let n = batch.len() as u64;
        // Every queued event was counted by `emit` first, so this cannot underflow.
        self.depth.fetch_sub(batch.len(), Ordering::Relaxed);
        let result = (|| -> Result<(), StoreError> {
            let tx = self
                .conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for e in batch {
                if let Err(err) = apply(
                    &tx,
                    (self.cfg.audit_key.as_ref(), self.cfg.ip_mode),
                    &mut self.sampler,
                    &mut self.rollups,
                    &mut self.active,
                    &mut tick,
                    e,
                ) {
                    tracing::warn!(error = %err, "store: event dropped");
                }
            }
            if rollups_due {
                self.rollups.flush(&tx)?;
            }
            tx.commit()?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.stats.transactions.fetch_add(1, Ordering::Relaxed);
                self.stats.events.fetch_add(n, Ordering::Relaxed);
                if rollups_due {
                    self.last_rollup_flush = Instant::now();
                    self.set_meta("last_rollup_at", tick.at);
                }
                self.log_anchor();
                if n > 0 {
                    tick.active_tunnels = self.active;
                    // No subscribers is not an error.
                    let _ = self.live.send(tick);
                }
            }
            Err(e) => tracing::error!(error = %e, "store: batch failed, events lost"),
        }
    }
}

fn split_user_key(key: &str) -> (&str, &str) {
    key.split_once(':').unwrap_or(("file", key))
}

fn apply(
    conn: &Connection,
    (audit_key, ip_mode): (Option<&AuditKey>, IpMode),
    sampler: &mut RowSampler,
    rollups: &mut Rollups,
    active: &mut u64,
    tick: &mut LiveTick,
    e: Event,
) -> Result<(), StoreError> {
    match e {
        Event::Request(r) => {
            if sampler.take() {
                conn.prepare_cached(
                "INSERT INTO request_log (ts, kind, user_key, tunnel_id, host, client_ip, method, \
                 path, status, outcome, bytes_in, bytes_out, ttfb_ms, duration_ms, user_agent) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            )?
            .execute(params![
                r.ts_ms,
                r.kind.as_str(),
                r.user_key,
                r.tunnel_id,
                r.host,
                r.client_ip,
                r.method,
                r.path,
                r.status,
                r.outcome,
                r.bytes_in as i64,
                r.bytes_out as i64,
                r.ttfb_ms,
                r.duration_ms,
                r.user_agent,
            ])?;
            }
            let latency = r.ttfb_ms.unwrap_or(r.duration_ms);
            rollups.record(
                r.ts_ms,
                r.user_key.as_deref().unwrap_or(""),
                &r.host,
                r.status,
                (r.bytes_in, r.bytes_out),
                latency,
            );
            tick.requests += 1;
            tick.bytes_in += r.bytes_in;
            tick.bytes_out += r.bytes_out;
            match r.status {
                Some(400..=499) => tick.s4xx += 1,
                Some(500..=599) => tick.s5xx += 1,
                _ => {}
            }
            let b = rollup::bucket_for(latency);
            debug_assert!(b < BUCKETS);
            tick.lat_hist_delta[b] += 1;
            if tick.recent.len() == RECENT_MAX {
                tick.recent.remove(0);
            }
            tick.recent.push(RecentRequest {
                ts_ms: r.ts_ms,
                user_key: r.user_key,
                host: r.host,
                method: r.method,
                path: r.path,
                status: r.status,
                duration_ms: r.duration_ms,
            });
        }
        Event::TunnelOpened(t) => {
            conn.prepare_cached(
                "INSERT OR REPLACE INTO tunnel_sessions \
                 (tunnel_id, user_key, hostname, protocol, client_ip, opened_at) \
                 VALUES (?1,?2,?3,?4,?5,?6)",
            )?
            .execute(params![
                t.tunnel_id,
                t.user_key,
                t.hostname,
                t.protocol,
                t.client_ip,
                t.opened_at
            ])?;
            *active += 1;
        }
        Event::TunnelClosed(t) => {
            conn.prepare_cached(
                "UPDATE tunnel_sessions SET closed_at = ?2, close_reason = ?3, conns = ?4, \
                 bytes_in = ?5, bytes_out = ?6 WHERE tunnel_id = ?1",
            )?
            .execute(params![
                t.tunnel_id,
                t.closed_at,
                t.reason,
                t.conns as i64,
                t.bytes_in as i64,
                t.bytes_out as i64
            ])?;
            *active = active.saturating_sub(1);
        }
        Event::Audit {
            ts,
            action,
            target,
            details,
        } => {
            audit::append(
                conn,
                audit_key,
                ts,
                &AuditEntry {
                    actor: "system",
                    action,
                    target: Some(&target),
                    details: &details,
                    ip: None,
                },
            )?;
        }
        Event::LastSeen { user_key, ts } => {
            conn.prepare_cached("UPDATE users SET last_seen_at = ?2 WHERE user_key = ?1")?
                .execute(params![&*user_key, ts])?;
        }
        Event::Register {
            user_key,
            display,
            auto_approve,
            ip,
            ts,
        } => {
            let (provider, subject) = split_user_key(&user_key);
            let source = if provider == "file" { "file" } else { "db" };
            let (status, approved_at, approved_by) = if auto_approve {
                ("active", Some(ts), Some("system:auto"))
            } else {
                ("pending", None, None)
            };
            let inserted = conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO users (user_key, provider, subject, display_name, \
                     source, status, created_at, approved_at, approved_by) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                )?
                .execute(params![
                    &*user_key,
                    provider,
                    subject,
                    display,
                    source,
                    status,
                    ts,
                    approved_at,
                    approved_by
                ])?;
            if inserted == 1 {
                let target = format!("user:{user_key}");
                let ip = super::truncate_ip(ip, ip_mode);
                let action = if auto_approve {
                    "registration.auto_approved"
                } else {
                    "registration.pending"
                };
                audit::append(
                    conn,
                    audit_key,
                    ts,
                    &AuditEntry {
                        actor: "system",
                        action,
                        target: Some(&target),
                        details: &serde_json::json!({}),
                        ip: ip.as_deref(),
                    },
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::audit::verify_chain;

    fn cfg() -> WriterConfig {
        WriterConfig {
            queue: 20_000,
            batch: 500,
            flush: Duration::from_millis(200),
            drain: Duration::from_secs(3),
            rollup_flush: Duration::from_secs(3600),
            retention_every: Duration::from_secs(3600),
            retention: RetentionConfig::default(),
            prune_chunk: 5000,
            rollup_key_cap: 100,
            audit_key: None,
            log_rows: true,
            sample_rate: 1.0,
            ip_mode: IpMode::Full,
        }
    }

    fn counter() -> IntCounter {
        IntCounter::new("t_dropped", "t").unwrap()
    }

    fn req(i: u64) -> Event {
        Event::Request(Box::new(RequestEvent {
            ts_ms: 1_700_000_000_000 + i64::try_from(i % 3).unwrap() * 60_000,
            kind: RequestKind::Http,
            user_key: Some(format!("u{}", i % 2)),
            tunnel_id: Some("t1".into()),
            host: "a.example.com".into(),
            client_ip: "1.2.3.0".into(),
            method: Some("GET".into()),
            path: Some("/x".into()),
            status: Some(match i % 4 {
                0 => 200,
                1 => 302,
                2 => 404,
                _ => 503,
            }),
            outcome: "paired",
            bytes_in: 10,
            bytes_out: 100,
            ttfb_ms: Some(u32::try_from(1 + i % 1000).unwrap()),
            duration_ms: 5,
            user_agent: None,
        }))
    }

    fn one(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn batches_ten_thousand_events_with_exact_rollups() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (sink, handle) = spawn(&store, cfg(), counter(), system_clock()).unwrap();
        let mut rx = handle.subscribe();
        for i in 0..10_000 {
            sink.emit(req(i));
        }
        let stats = Arc::clone(&handle.stats);
        handle.shutdown();
        assert_eq!(sink.dropped(), 0);
        assert_eq!(stats.events.load(Ordering::Relaxed), 10_000);
        let tx = stats.transactions.load(Ordering::Relaxed);
        assert!(tx <= 25, "{tx} transactions");
        let conn = store.writer_connection().unwrap();
        assert_eq!(one(&conn, "SELECT COUNT(*) FROM request_log"), 10_000);
        assert_eq!(one(&conn, "SELECT SUM(requests) FROM usage_minute"), 10_000);
        assert_eq!(one(&conn, "SELECT SUM(requests) FROM usage_hour"), 10_000);
        assert_eq!(one(&conn, "SELECT SUM(s2xx) FROM usage_minute"), 2500);
        assert_eq!(one(&conn, "SELECT SUM(s3xx) FROM usage_minute"), 2500);
        assert_eq!(one(&conn, "SELECT SUM(s4xx) FROM usage_minute"), 2500);
        assert_eq!(one(&conn, "SELECT SUM(s5xx) FROM usage_minute"), 2500);
        assert_eq!(
            one(&conn, "SELECT SUM(bytes_out) FROM usage_minute"),
            1_000_000
        );
        // Histogram: p95 of ttfb values 1..=1000 (uniform) within one bucket of exact.
        let mut hist = [0u32; BUCKETS];
        let mut st = conn.prepare("SELECT lat_hist FROM usage_minute").unwrap();
        for b in st.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
            rollup::merge(&mut hist, &rollup::decode(&b.unwrap()).unwrap());
        }
        assert_eq!(hist.iter().map(|&c| u64::from(c)).sum::<u64>(), 10_000);
        let got = rollup::percentile(&hist, 0.95).unwrap();
        let exact = 950.0;
        let (eb, gb) = (
            rollup::bucket_for(exact as u32),
            rollup::bucket_for(got as u32),
        );
        assert!(eb.abs_diff(gb) <= 1, "exact bucket {eb}, got bucket {gb}");
        // Live ticks were broadcast.
        let mut seen = 0;
        while let Ok(t) = rx.try_recv() {
            seen += t.requests;
        }
        assert!(seen > 0);
    }

    #[test]
    fn tunnel_lifecycle_register_and_last_seen() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (sink, handle) = spawn(&store, cfg(), counter(), system_clock()).unwrap();
        let mut rx = handle.subscribe();
        sink.emit(Event::TunnelOpened(TunnelOpenedEvent {
            tunnel_id: "t1".into(),
            user_key: "github:octo".into(),
            hostname: "a.example.com".into(),
            protocol: "http".into(),
            client_ip: None,
            opened_at: 5,
        }));
        sink.emit(Event::TunnelClosed(TunnelClosedEvent {
            tunnel_id: "t1".into(),
            closed_at: 9,
            reason: "kicked".into(),
            conns: 3,
            bytes_in: 4,
            bytes_out: 5,
        }));
        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        for (key, auto) in [
            ("github:octo", false),
            ("github:octo", true),
            ("alice", true),
            ("github:bob", true),
        ] {
            sink.emit(Event::Register {
                user_key: key.into(),
                display: Some("D".into()),
                auto_approve: auto,
                ip,
                ts: 7,
            });
        }
        sink.emit(Event::LastSeen {
            user_key: "alice".into(),
            ts: 42,
        });
        handle.shutdown();
        let conn = store.writer_connection().unwrap();
        let row: (i64, String, i64) = conn
            .query_row(
                "SELECT closed_at, close_reason, bytes_out FROM tunnel_sessions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(row, (9, "kicked".to_owned(), 5));
        assert_eq!(one(&conn, "SELECT COUNT(*) FROM users"), 3);
        let st: String = conn
            .query_row(
                "SELECT status FROM users WHERE user_key='github:octo'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(st, "pending", "second register of existing user ignored");
        let (src, seen): (String, i64) = conn
            .query_row(
                "SELECT source, last_seen_at FROM users WHERE user_key='alice'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((src.as_str(), seen), ("file", 42));
        assert_eq!(one(&conn, "SELECT COUNT(*) FROM audit_log"), 3);
        assert!(verify_chain(&conn, None).unwrap().ok());
        let mut last = 99;
        while let Ok(t) = rx.try_recv() {
            last = t.active_tunnels;
        }
        assert_eq!(last, 0);
    }

    #[test]
    fn rollup_key_cap_folds_into_other() {
        let mut r = Rollups::new(2);
        for h in ["a", "b", "c", "d"] {
            r.record(0, "u", h, Some(200), (1, 1), 1);
        }
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        r.flush(&conn).unwrap();
        assert!(r.is_empty());
        let other: i64 = conn
            .query_row(
                "SELECT requests FROM usage_minute WHERE host = '_other'",
                [],
                |x| x.get(0),
            )
            .unwrap();
        assert_eq!(other, 2);
        // Flushing again merges additively, including histograms.
        r.record(0, "u", "a", Some(200), (1, 1), 1);
        r.flush(&conn).unwrap();
        let (n, h): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT requests, lat_hist FROM usage_minute WHERE host = 'a'",
                [],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(rollup::decode(&h).unwrap()[0], 2);
    }

    #[test]
    fn emit_never_blocks_when_queue_full_and_writer_stalled() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        // Hold the write lock so the writer stalls on its first batch.
        let blocker = store.writer_connection().unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut c = cfg();
        c.queue = 1;
        c.batch = 1;
        let (sink, handle) = spawn(&store, c, counter(), system_clock()).unwrap();
        let t = Instant::now();
        for i in 0..10_000 {
            sink.emit(req(i));
        }
        assert!(t.elapsed() < Duration::from_secs(2), "emit blocked");
        assert!(sink.dropped() >= 9_998, "dropped {}", sink.dropped());
        blocker.execute_batch("ROLLBACK").unwrap();
        handle.shutdown();
    }

    #[test]
    fn emit_after_writer_gone_counts_drop() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (sink, handle) = spawn(&store, cfg(), counter(), system_clock()).unwrap();
        handle.shutdown();
        sink.emit(req(1));
        assert_eq!(sink.dropped(), 1);
    }

    #[test]
    fn retention_runs_on_schedule_with_injected_clock() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let conn = store.writer_connection().unwrap();
        conn.execute(
            "INSERT INTO request_log (ts, kind, host, client_ip, outcome, bytes_in, bytes_out, \
             duration_ms) VALUES (1,'http','h','i','paired',0,0,1)",
            [],
        )
        .unwrap();
        let mut c = cfg();
        c.retention_every = Duration::ZERO;
        let clock: Clock = Arc::new(|| 100 * 86_400_000);
        let (_sink, handle) = spawn(&store, c, counter(), clock).unwrap();
        let t = Instant::now();
        while handle.stats().prunes.load(Ordering::Relaxed) == 0 {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        handle.shutdown();
        assert_eq!(one(&conn, "SELECT COUNT(*) FROM request_log"), 0);
    }

    #[test]
    fn config_from_state() {
        let st: StateConfig = toml::from_str("dir = \"/x\"").unwrap();
        let c = WriterConfig::new(&st, &RetentionConfig::default());
        assert_eq!((c.queue, c.batch), (8192, 500));
        assert_eq!(c.flush, Duration::from_millis(1000));
    }

    #[test]
    fn row_sampler_is_exact_and_deterministic() {
        let count = |enabled, rate| {
            let mut s = RowSampler::new(enabled, rate);
            (0..1000).filter(|_| s.take()).count()
        };
        assert_eq!(count(true, 0.0), 0);
        assert_eq!(count(true, 1.0), 1000);
        assert_eq!(count(true, 0.25), 250);
        assert_eq!(count(true, 0.1), 100);
        assert_eq!(count(false, 1.0), 0);
    }

    #[test]
    fn clock_and_kinds() {
        assert!(system_clock()() > 1_600_000_000_000);
        assert_eq!(RequestKind::Ws.as_str(), "ws");
        assert_eq!(RequestKind::Tcp.as_str(), "tcp");
    }

    #[test]
    fn histogram_helpers() {
        assert_eq!(rollup::bucket_for(0), 0);
        assert_eq!(rollup::bucket_for(1), 0);
        assert_eq!(rollup::bucket_for(2), 2);
        assert_eq!(rollup::bucket_for(u32::MAX), BUCKETS - 1);
        assert_eq!(rollup::percentile(&[0; BUCKETS], 0.5), None);
        let mut h = [0u32; BUCKETS];
        h[BUCKETS - 1] = 1;
        assert!(rollup::percentile(&h, 1.0).unwrap().is_finite());
        assert!(rollup::decode(&[1, 2, 3]).is_none());
        let mut a = [u32::MAX; BUCKETS];
        rollup::merge(&mut a, &[1; BUCKETS]);
        assert_eq!(a[0], u32::MAX);
        assert_eq!(rollup::decode(&rollup::encode(&h)).unwrap(), h);
    }
}
