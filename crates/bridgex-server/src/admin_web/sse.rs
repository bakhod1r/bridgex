//! `GET /admin/api/stream`: the console's live feed (ADMIN_PLAN section 9a).
//!
//! One task per client owns the connection's state and pushes rendered events through a small
//! bounded channel into the response body. Properties worth keeping:
//!
//! - the session is re-validated on every tick (without refreshing its idle timer), so a
//!   logout, expiry, removed identity or role change takes effect within one tick;
//! - topics map to permissions (`stats` = `view_dashboard`, `tunnels` = `view_tunnels`,
//!   `activity` = `view_activity`) and are re-evaluated on every tick, so no event is rendered
//!   for a topic the role cannot see;
//! - a client that does not drain the channel is dropped (never buffered without bound) and
//!   counted in `bridgex_console_events_dropped_total`;
//! - the task ends on shutdown, so the stream never delays a graceful stop.

use std::collections::HashSet;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Frame;
use hyper::header::{HeaderMap, HeaderValue, CACHE_CONTROL, CONNECTION, CONTENT_TYPE};
use hyper::{Request, Response, StatusCode};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};

use super::auth::{api_error, denied_response, AdminAuth, Authed};
use super::perm::Permission;
use super::Visitor;
use crate::Shared;

/// Response body of the console: fixed JSON/static bytes or a live stream.
pub(crate) type Body = BoxBody<Bytes, Infallible>;

pub(crate) fn full(r: Response<Full<Bytes>>) -> Response<Body> {
    r.map(BodyExt::boxed)
}

/// Rendered events waiting for the socket; a client this far behind is dropped.
const CHANNEL_CAP: usize = 64;
const PING_EVERY: Duration = Duration::from_secs(15);
/// Activity events per second per client; the rest are folded into `{"dropped":N}`.
const REQUESTS_PER_SEC: u32 = 20;

struct ChannelBody(mpsc::Receiver<Bytes>);

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Topic {
    Stats,
    Tunnels,
    Activity,
}

impl Topic {
    const ALL: [Topic; 3] = [Self::Stats, Self::Tunnels, Self::Activity];

    fn name(self) -> &'static str {
        match self {
            Self::Stats => "stats",
            Self::Tunnels => "tunnels",
            Self::Activity => "activity",
        }
    }

    fn perm(self) -> Permission {
        match self {
            Self::Stats => Permission::ViewDashboard,
            Self::Tunnels => Permission::ViewTunnels,
            Self::Activity => Permission::ViewActivity,
        }
    }
}

/// Decrements the client count however the stream ends.
struct ClientSlot(Arc<Shared>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.console.sse_clients.fetch_sub(1, Relaxed);
    }
}

fn frame(event: &str, data: &Value) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}

/// Why a stream ended (only used for the log).
enum Stop {
    Shutdown,
    Gone,
    Session,
    Slow,
}

struct Client {
    tx: mpsc::Sender<Bytes>,
    dropped: prometheus::IntCounter,
}

impl Client {
    fn send(&self, b: Bytes) -> Result<(), Stop> {
        match self.tx.try_send(b) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(Stop::Gone),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.inc();
                Err(Stop::Slow)
            }
        }
    }
}

/// Per-second budget for activity events.
struct RequestBudget {
    window: Instant,
    sent: u32,
    folded: u64,
}

impl RequestBudget {
    fn take(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.sent = 0;
        }
        if self.sent < REQUESTS_PER_SEC {
            self.sent += 1;
            true
        } else {
            self.folded += 1;
            false
        }
    }
}

impl AdminAuth {
    /// Opens a stream, or answers with the usual API error.
    pub(super) async fn stream<B>(
        &self,
        sh: &Arc<Shared>,
        v: &Visitor,
        req: &Request<B>,
    ) -> Response<Body> {
        let a = match self.authenticate_headers(v, req.headers(), true).await {
            Ok(a) => a,
            Err(d) => return full(denied_response(d)),
        };
        if a.must_change {
            return full(api_error(
                StatusCode::FORBIDDEN,
                "password_change_required",
                "change your password first",
            ));
        }
        if sh.access.is_none() {
            return full(api_error(
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
                "needs [state]",
            ));
        }
        let topics = match requested_topics(req.uri().query(), &a) {
            Ok(t) => t,
            Err(r) => return full(r),
        };
        let max = sh.cfg.admin.sse_max_clients;
        if sh.console.sse_clients.fetch_add(1, Relaxed) >= max {
            sh.console.sse_clients.fetch_sub(1, Relaxed);
            let mut r = api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "too_many_streams",
                "too many open streams",
            );
            r.headers_mut()
                .insert("retry-after", HeaderValue::from_static("5"));
            return full(r);
        }
        let slot = ClientSlot(Arc::clone(sh));
        let (tx, rx) = mpsc::channel(CHANNEL_CAP);
        let task = run(
            Arc::clone(sh),
            Client {
                tx,
                dropped: sh.metrics.events_dropped(),
            },
            v.clone(),
            req.headers().clone(),
            topics,
            slot,
        );
        sh.tracker.spawn(task);
        let mut r = Response::new(ChannelBody(rx).boxed());
        let h = r.headers_mut();
        h.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        h.insert("x-accel-buffering", HeaderValue::from_static("no"));
        r
    }
}

/// `?topics=a,b` (default: every topic the session may see). Asking for a topic the role
/// lacks is a 403; an unknown topic or any other parameter is a 400.
fn requested_topics(q: Option<&str>, a: &Authed) -> Result<HashSet<Topic>, Response<Full<Bytes>>> {
    let bad = |m: &str| api_error(StatusCode::BAD_REQUEST, "validation", m);
    let mut asked: Option<HashSet<Topic>> = None;
    for p in q.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let Some(("topics", list)) = p.split_once('=') else {
            return Err(bad("unknown query parameter"));
        };
        if asked.is_some() || list.len() > 64 {
            return Err(bad("invalid topics"));
        }
        let mut set = HashSet::new();
        for t in list.split(',').filter(|t| !t.is_empty()) {
            match Topic::ALL.into_iter().find(|x| x.name() == t) {
                Some(x) => set.insert(x),
                None => return Err(bad("unknown topic")),
            };
        }
        asked = Some(set);
    }
    let allowed: HashSet<Topic> = Topic::ALL.into_iter().filter(|t| a.can(t.perm())).collect();
    let topics = match asked {
        Some(s) if s.is_empty() => return Err(bad("topics must not be empty")),
        Some(s) if s.iter().any(|t| !allowed.contains(t)) => return Err(super::auth::forbidden()),
        Some(s) => s,
        None => allowed,
    };
    if topics.is_empty() {
        return Err(super::auth::forbidden());
    }
    Ok(topics)
}

fn stats_payload(sh: &Shared, now: i64) -> Value {
    use std::sync::atomic::Ordering::Relaxed as R;
    let live = sh.registry.list();
    let (mut conns, mut bin, mut bout) = (0u64, 0u64, 0u64);
    for t in &live {
        conns += t.stats.conns.load(R);
        bin += t.stats.bytes_in.load(R);
        bout += t.stats.bytes_out.load(R);
    }
    json!({
        "at": now,
        "tunnels": live.len(),
        "paused": live.iter().filter(|t| t.paused().is_some()).count(),
        "conns": conns,
        "bytes_in": bin,
        "bytes_out": bout,
        "dropped_events": sh.events.as_ref().map_or(0, |e| e.dropped()),
        "queue_depth": sh.events.as_ref().map_or(0, |e| e.queue_depth()),
    })
}

async fn run(
    sh: Arc<Shared>,
    client: Client,
    v: Visitor,
    headers: HeaderMap,
    mut topics: HashSet<Topic>,
    _slot: ClientSlot,
) {
    let why = drive(&sh, &client, &v, &headers, &mut topics).await;
    let reason = match &why {
        Stop::Shutdown => "shutdown",
        Stop::Session => "session",
        Stop::Gone => "gone",
        Stop::Slow => "slow",
    };
    // Best effort: a dropped or gone client simply never sees it.
    if matches!(why, Stop::Shutdown | Stop::Session) {
        let _ = client
            .tx
            .try_send(frame("bye", &json!({ "reason": reason })));
    }
    tracing::debug!(reason, "console stream closed");
}

async fn drive(
    sh: &Arc<Shared>,
    c: &Client,
    v: &Visitor,
    headers: &HeaderMap,
    topics: &mut HashSet<Topic>,
) -> Stop {
    let Some(auth) = sh.admin_auth.clone() else {
        return Stop::Session;
    };
    let mut tunnels = sh.console.tunnels.subscribe();
    let mut rules = sh.console.rules.subscribe();
    let mut live = sh.console.live.as_ref().map(broadcast::Sender::subscribe);
    let tick_every = Duration::from_secs(u64::from(sh.cfg.admin.sse_tick_secs));
    let mut tick = tokio::time::interval(tick_every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seen: HashSet<String> = HashSet::new();
    let mut budget = RequestBudget {
        window: Instant::now(),
        sent: 0,
        folded: 0,
    };
    let mut names: Vec<_> = topics.iter().map(|t| t.name()).collect();
    names.sort_unstable();
    if let Err(s) = c.send(Bytes::from_static(b": connected\nretry: 3000\n\n")) {
        return s;
    }
    if let Err(s) = c.send(frame(
        "hello",
        &json!({ "topics": names, "tick_secs": sh.cfg.admin.sse_tick_secs }),
    )) {
        return s;
    }
    loop {
        let step: Result<(), Stop> = tokio::select! {
            biased;
            () = sh.shutdown.cancelled() => return Stop::Shutdown,
            () = c.tx.closed() => return Stop::Gone,
            _ = tick.tick() => {
                match auth.authenticate_headers(v, headers, false).await {
                    Err(_) => return Stop::Session,
                    Ok(a) if a.must_change => return Stop::Session,
                    Ok(a) => {
                        topics.retain(|t| a.can(t.perm()));
                        if topics.is_empty() {
                            return Stop::Session;
                        }
                    }
                }
                on_tick(sh, &auth, c, topics, &mut seen).await
            }
            _ = ping.tick() => c.send(Bytes::from_static(b": ping\n\n")),
            ev = tunnels.recv() => match ev {
                Ok(e) if topics.contains(&Topic::Tunnels) => c.send(frame(
                    "tunnel",
                    &json!({ "kind": e.kind, "id": e.id, "host": e.host, "owner": e.owner, "detail": e.detail }),
                )),
                Ok(_) => Ok(()),
                Err(broadcast::error::RecvError::Lagged(_)) => c.send(frame("resync", &json!({ "topic": "tunnels" }))),
                Err(broadcast::error::RecvError::Closed) => Ok(()),
            },
            ev = rules.recv() => match ev {
                Ok(h) if topics.contains(&Topic::Stats) => c.send(frame("rule", &h.to_json())),
                Ok(_) => Ok(()),
                Err(broadcast::error::RecvError::Lagged(_)) => c.send(frame("resync", &json!({ "topic": "stats" }))),
                Err(broadcast::error::RecvError::Closed) => Ok(()),
            },
            ev = recv_live(&mut live) => match ev {
                Ok(t) if topics.contains(&Topic::Activity) => send_requests(c, &mut budget, &t.recent),
                Ok(_) => Ok(()),
                Err(broadcast::error::RecvError::Lagged(_)) => c.send(frame("resync", &json!({ "topic": "activity" }))),
                Err(broadcast::error::RecvError::Closed) => { live = None; Ok(()) }
            },
        };
        if let Err(s) = step {
            return s;
        }
    }
}

/// Waits for the next live tick; pends forever without a writer.
async fn recv_live(
    rx: &mut Option<broadcast::Receiver<crate::store::writer::LiveTick>>,
) -> Result<crate::store::writer::LiveTick, broadcast::error::RecvError> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn send_requests(
    c: &Client,
    budget: &mut RequestBudget,
    recent: &[crate::store::writer::RecentRequest],
) -> Result<(), Stop> {
    for r in recent {
        if budget.take() {
            c.send(frame(
                "request",
                &json!({
                    "ts": r.ts_ms, "user": r.user_key, "host": r.host, "method": r.method,
                    "path": r.path, "status": r.status, "duration_ms": r.duration_ms,
                }),
            ))?;
        }
    }
    if budget.folded > 0 {
        let n = std::mem::take(&mut budget.folded);
        c.send(frame("request", &json!({ "dropped": n })))?;
    }
    Ok(())
}

async fn on_tick(
    sh: &Arc<Shared>,
    auth: &Arc<AdminAuth>,
    c: &Client,
    topics: &HashSet<Topic>,
    seen: &mut HashSet<String>,
) -> Result<(), Stop> {
    if !topics.contains(&Topic::Stats) {
        return Ok(());
    }
    c.send(frame("stats", &stats_payload(sh, (auth.clock)())))?;
    // Findings come from the shared 5 s cache, so a tick never costs a query per client.
    if let Ok(list) = auth.findings(sh).await {
        let items = list.as_array().cloned().unwrap_or_default();
        let now: HashSet<String> = items
            .iter()
            .filter_map(|f| f["key"].as_str().map(str::to_owned))
            .collect();
        for f in &items {
            if f["key"].as_str().is_some_and(|k| !seen.contains(k)) {
                c.send(frame("anomaly", f))?;
            }
        }
        *seen = now;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_that_does_not_drain_is_dropped_and_counted() {
        let (tx, mut rx) = mpsc::channel(2);
        let dropped = prometheus::IntCounter::new("t_sse_dropped", "t").unwrap();
        let c = Client {
            tx,
            dropped: dropped.clone(),
        };
        assert!(c.send(Bytes::from_static(b"a")).is_ok());
        assert!(c.send(Bytes::from_static(b"b")).is_ok());
        assert!(matches!(c.send(Bytes::from_static(b"c")), Err(Stop::Slow)));
        assert_eq!(dropped.get(), 1);
        // Draining makes room again; a closed receiver is "gone", not "slow".
        rx.try_recv().unwrap();
        assert!(c.send(Bytes::from_static(b"d")).is_ok());
        drop(rx);
        assert!(matches!(c.send(Bytes::from_static(b"e")), Err(Stop::Gone)));
        assert_eq!(dropped.get(), 1);
    }

    #[test]
    fn activity_events_are_capped_per_second_and_folded() {
        let mut b = RequestBudget {
            window: Instant::now(),
            sent: 0,
            folded: 0,
        };
        let sent = (0..50).filter(|_| b.take()).count();
        assert_eq!(sent, REQUESTS_PER_SEC as usize);
        assert_eq!(b.folded, 30);
    }

    #[test]
    fn frames_are_well_formed_events() {
        let f = frame("tunnel", &json!({"a": 1}));
        assert_eq!(&f[..], b"event: tunnel\ndata: {\"a\":1}\n\n");
    }
}
