//! In-memory ring of captured exchanges shared between the proxy and the UI.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// One proxied connection. Only the first request/response on a keep-alive connection is parsed;
/// the raw capture is cut at the configured byte limit.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Entry {
    pub id: u64,
    pub started_ms: u64,
    pub peer: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub status: Option<u16>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: Option<u64>,
    pub request_raw: String,
    pub response_raw: String,
    pub done: bool,
}

impl Entry {
    /// Refresh request fields from the bytes captured so far.
    pub fn observe_request(&mut self, captured: &[u8], total: u64) {
        self.bytes_up = total;
        self.request_raw = String::from_utf8_lossy(captured).into_owned();
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        // Partial heads still expose the fields parsed so far; errors just leave them unset.
        let _ = req.parse(captured);
        if let Some(m) = req.method {
            self.method = Some(m.to_owned());
        }
        if let Some(p) = req.path {
            self.path = Some(p.to_owned());
        }
        if let Some(h) = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("host"))
        {
            self.host = Some(String::from_utf8_lossy(h.value).into_owned());
        }
    }

    /// Refresh response fields from the bytes captured so far.
    pub fn observe_response(&mut self, captured: &[u8], total: u64) {
        self.bytes_down = total;
        self.response_raw = String::from_utf8_lossy(captured).into_owned();
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        let _ = resp.parse(captured);
        if let Some(code) = resp.code {
            self.status = Some(code);
        }
    }
}

#[derive(Debug)]
struct Inner {
    entries: VecDeque<Entry>,
    next_id: u64,
}

/// Bounded, thread-safe history; the oldest entries are evicted first.
#[derive(Debug)]
pub struct Store {
    inner: Mutex<Inner>,
    capacity: usize,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Store {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: VecDeque::new(),
                next_id: 1,
            }),
            capacity: capacity.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The data is plain-old-data; a panic elsewhere cannot leave it logically broken.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register a new connection and return its id.
    pub fn begin(&self, peer: String) -> u64 {
        let mut g = self.lock();
        let id = g.next_id;
        g.next_id += 1;
        if g.entries.len() == self.capacity {
            g.entries.pop_front();
        }
        g.entries.push_back(Entry {
            id,
            started_ms: now_ms(),
            peer,
            ..Entry::default()
        });
        id
    }

    /// Mutate entry `id` if it has not been evicted.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut Entry)) {
        let mut g = self.lock();
        let Some(front) = g.entries.front().map(|e| e.id) else {
            return;
        };
        let Some(idx) = id.checked_sub(front) else {
            return;
        };
        if let Some(e) = usize::try_from(idx).ok().and_then(|i| g.entries.get_mut(i)) {
            f(e);
        }
    }

    /// Mark finished and record the duration.
    pub fn finish(&self, id: u64) {
        let now = now_ms();
        self.update(id, |e| {
            e.duration_ms = Some(now.saturating_sub(e.started_ms));
            e.done = true;
        });
    }

    /// Newest first.
    pub fn snapshot(&self) -> Vec<Entry> {
        self.lock().entries.iter().rev().cloned().collect()
    }

    pub fn clear(&self) {
        self.lock().entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_and_complete_heads() {
        let mut e = Entry::default();
        e.observe_request(b"GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\n", 36);
        assert_eq!(e.method.as_deref(), Some("GET"));
        assert_eq!(e.path.as_deref(), Some("/a?b=1"));
        e.observe_response(b"HTTP/1.1 404 Not Found\r\n\r\n", 26);
        assert_eq!(e.status, Some(404));
        assert_eq!(e.bytes_down, 26);
    }

    #[test]
    fn garbage_leaves_fields_unset() {
        let mut e = Entry::default();
        e.observe_request(&[0x16, 0x03, 0x01, 0x00], 4);
        assert!(e.method.is_none());
        assert_eq!(e.bytes_up, 4);
    }

    #[test]
    fn evicts_oldest_and_updates_by_id() {
        let s = Store::new(2);
        let a = s.begin("a".into());
        let b = s.begin("b".into());
        let c = s.begin("c".into());
        s.update(a, |e| e.bytes_up = 99); // evicted: no-op
        s.update(c, |e| e.bytes_up = 7);
        s.finish(b);
        let snap = s.snapshot();
        assert_eq!(snap.iter().map(|e| e.id).collect::<Vec<_>>(), [c, b]);
        assert_eq!(snap[0].bytes_up, 7);
        assert!(snap[1].done);
        s.clear();
        assert!(s.snapshot().is_empty());
    }
}
