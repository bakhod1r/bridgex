//! Per-connection request-log plumbing. Everything here exists only when `[state]` is set:
//! without it `sh.events` is `None`, no [`ReqLog`] is ever built and the hot path is untouched.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::public_http::Head;
use crate::store::truncate_ip;
use crate::store::writer::{Event, EventSink, RequestEvent, RequestKind};
use crate::tunnel::Tunnel;
use crate::Shared;

/// Counters shared between the splice (`Metered`) and `data::pair`.
#[derive(Default)]
pub struct ConnStats {
    /// Bytes read from the visitor.
    pub bytes_in: AtomicU64,
    /// Bytes written to the visitor.
    pub bytes_out: AtomicU64,
    /// First byte written to the visitor (time to first byte).
    pub first_write: OnceLock<Instant>,
    /// HTTP status parsed from the response head; 0 = none seen.
    pub status: AtomicU16,
}

/// Parses `HTTP/1.x NNN` out of the first response bytes, even when they arrive split.
#[derive(Default)]
pub struct StatusTap {
    buf: [u8; 12],
    len: usize,
    done: bool,
}

impl StatusTap {
    /// Feeds response bytes; returns the status once (and only once) it is known.
    pub fn feed(&mut self, data: &[u8]) -> Option<u16> {
        if self.done {
            return None;
        }
        let take = data.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
        self.len += take;
        // Fail fast on garbage so a non-HTTP stream stops being inspected.
        let known = self.len.min(7);
        if self.buf[..known] != b"HTTP/1."[..known] {
            self.done = true;
            return None;
        }
        if self.len < self.buf.len() {
            return None;
        }
        self.done = true;
        let b = &self.buf;
        if b[8] != b' ' || !b[9..12].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n =
            u16::from(b[9] - b'0') * 100 + u16::from(b[10] - b'0') * 10 + u16::from(b[11] - b'0');
        (100..600).contains(&n).then_some(n)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// First path segment only: `/api/v1/x` becomes `/api/…`.
fn first_segment(path: &str) -> String {
    match path.get(1..).and_then(|r| r.find('/')) {
        Some(i) => format!("{}/…", &path[..=i]),
        None => path.to_owned(),
    }
}

/// One public connection's pending log row. Exactly one `Event::Request` is emitted: through
/// [`ReqLog::reject`], [`ReqLog::paired`], or on drop (outcome `rejected`) for any path that
/// forgot, so no exit can skip the log.
pub struct ReqLog {
    sink: EventSink,
    ev: Option<Box<RequestEvent>>,
    started: Instant,
    http: bool,
}

impl ReqLog {
    /// `None` when the console is off. `ip` is the visitor address; it is truncated here.
    pub(crate) fn new(
        sh: &Shared,
        kind: RequestKind,
        host: &str,
        ip: IpAddr,
        tunnel: Option<&Tunnel>,
        head: Option<&Head>,
    ) -> Option<Box<Self>> {
        let sink = sh.events.as_ref()?;
        let rl = &sh.cfg.request_log;
        let client_ip = truncate_ip(ip, rl.ip_mode).unwrap_or_default();
        let (method, path, user_agent) = match head {
            Some(h) => (
                Some(h.method.clone()),
                Some(if rl.log_paths {
                    h.path.clone()
                } else {
                    first_segment(&h.path)
                }),
                h.user_agent.clone(),
            ),
            None => (None, None, None),
        };
        Some(Box::new(Self {
            sink: sink.clone(),
            started: Instant::now(),
            http: kind != RequestKind::Tcp,
            ev: Some(Box::new(RequestEvent {
                ts_ms: now_ms(),
                kind,
                user_key: tunnel.map(|t| t.user.to_string()),
                tunnel_id: tunnel.map(|t| t.id.clone()),
                host: host.to_owned(),
                client_ip,
                method,
                path,
                status: None,
                outcome: "rejected",
                bytes_in: 0,
                bytes_out: 0,
                ttfb_ms: None,
                duration_ms: 0,
                user_agent,
            })),
        }))
    }

    /// Whether the connection carries HTTP (so the response status is worth tapping).
    pub fn is_http(&self) -> bool {
        self.http
    }

    fn emit(&mut self) {
        if let Some(mut ev) = self.ev.take() {
            ev.duration_ms = u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX);
            self.sink.emit(Event::Request(ev));
        }
    }

    /// Ends the row without a splice (early reject, timeout, backend failure).
    pub fn reject(mut self, outcome: &'static str, status: Option<u16>) {
        if let Some(ev) = self.ev.as_mut() {
            ev.outcome = outcome;
            ev.status = status;
        }
        self.emit();
    }

    /// Ends the row of a spliced connection. `prefix` counts head bytes read before pairing.
    pub fn paired(mut self, stats: &ConnStats, prefix: u64) {
        let started = self.started;
        if let Some(ev) = self.ev.as_mut() {
            ev.outcome = "paired";
            ev.bytes_in = stats.bytes_in.load(Ordering::Relaxed) + prefix;
            ev.bytes_out = stats.bytes_out.load(Ordering::Relaxed);
            ev.ttfb_ms = stats.first_write.get().map(|t| {
                u32::try_from(t.saturating_duration_since(started).as_millis()).unwrap_or(u32::MAX)
            });
            match stats.status.load(Ordering::Relaxed) {
                0 => {}
                s => {
                    ev.status = Some(s);
                    if s == 101 {
                        ev.kind = RequestKind::Ws;
                    }
                }
            }
        }
        self.emit();
    }
}

impl Drop for ReqLog {
    fn drop(&mut self) {
        self.emit();
    }
}

/// Address mode helper for code paths that persist an address (`tunnel_sessions.client_ip`).
pub fn persisted_ip(sh: &Shared, ip: IpAddr) -> Option<String> {
    truncate_ip(ip, sh.cfg.request_log.ip_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap(parts: &[&[u8]]) -> Option<u16> {
        let mut t = StatusTap::default();
        parts.iter().find_map(|p| t.feed(p))
    }

    #[test]
    fn status_tap_table() {
        assert_eq!(tap(&[b"HTTP/1.1 200 OK\r\n"]), Some(200));
        assert_eq!(tap(&[b"HTTP/1.0 404 Not Found\r\n"]), Some(404));
        assert_eq!(tap(&[b"HTTP/1.1 101 Switching\r\n"]), Some(101));
        // Split writes, down to single bytes.
        assert_eq!(tap(&[b"HTT", b"P/1.", b"1 5", b"03 x"]), Some(503));
        let one: Vec<&[u8]> = b"HTTP/1.1 302 Found".chunks(1).collect();
        assert_eq!(tap(&one), Some(302));
        // Garbage, wrong version, bad digits, out of range: no status.
        assert_eq!(tap(&[b"\x16\x03\x01 binary tls bytes"]), None);
        assert_eq!(tap(&[b"HTTP/2.0 200 OK\r\n"]), None);
        assert_eq!(tap(&[b"HTTP/1.1 2x0 OK\r\n"]), None);
        assert_eq!(tap(&[b"HTTP/1.1 999 Bad\r\n"]), None);
        assert_eq!(tap(&[b"HTTP/1.1200 OK\r\n"]), None);
        // Only the first response is inspected.
        let mut t = StatusTap::default();
        assert_eq!(t.feed(b"HTTP/1.1 200 OK"), Some(200));
        assert_eq!(t.feed(b"HTTP/1.1 500 X"), None);
    }

    #[test]
    fn first_segment_keeps_one_level() {
        assert_eq!(first_segment("/api/v1/x"), "/api/…");
        assert_eq!(first_segment("/api"), "/api");
        assert_eq!(first_segment("/"), "/");
        assert_eq!(first_segment("*"), "*");
    }
}
