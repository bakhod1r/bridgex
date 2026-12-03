//! Latency histograms and in-memory usage rollups folded by the writer thread.

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};

/// Number of histogram buckets.
pub const BUCKETS: usize = 24;
/// Fixed log-scale latency histogram.
pub type Hist = [u32; BUCKETS];

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;

/// Inclusive upper bound of bucket `i` in ms: `2^(i/2)`; the last bucket is unbounded.
pub fn bucket_upper_ms(i: usize) -> f64 {
    if i >= BUCKETS - 1 {
        f64::INFINITY
    } else {
        // `i` is below 23, so the conversion is exact.
        2f64.powf(f64::from(u8::try_from(i).unwrap_or(0)) / 2.0)
    }
}

/// Bucket index holding a latency of `ms`.
pub fn bucket_for(ms: u32) -> usize {
    let v = f64::from(ms);
    (0..BUCKETS - 1)
        .find(|&i| v <= bucket_upper_ms(i))
        .unwrap_or(BUCKETS - 1)
}

/// Upper bound (ms) of the bucket containing the `q`-quantile (`0.0..=1.0`); for the open last
/// bucket its lower bound is returned. `None` for an empty histogram.
pub fn percentile(h: &Hist, q: f64) -> Option<f64> {
    let total: u64 = h.iter().map(|&c| u64::from(c)).sum();
    if total == 0 {
        return None;
    }
    // Rank is at most `total`, so the float round trip is safe for any realistic count.
    let rank = ((q.clamp(0.0, 1.0) * total as f64).ceil() as u64).max(1);
    let mut seen = 0u64;
    for (i, &c) in h.iter().enumerate() {
        seen += u64::from(c);
        if seen >= rank {
            return Some(if i == BUCKETS - 1 {
                bucket_upper_ms(i - 1)
            } else {
                bucket_upper_ms(i)
            });
        }
    }
    None
}

/// Serialises a histogram as 24 little-endian `u32`.
pub fn encode(h: &Hist) -> Vec<u8> {
    h.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Inverse of [`encode`]; `None` when the blob has the wrong length.
pub fn decode(b: &[u8]) -> Option<Hist> {
    if b.len() != BUCKETS * 4 {
        return None;
    }
    let mut h = [0u32; BUCKETS];
    for (slot, chunk) in h.iter_mut().zip(b.chunks_exact(4)) {
        *slot = u32::from_le_bytes(chunk.try_into().ok()?);
    }
    Some(h)
}

/// Adds `other` into `h`, saturating.
pub fn merge(h: &mut Hist, other: &Hist) {
    for (a, b) in h.iter_mut().zip(other) {
        *a = a.saturating_add(*b);
    }
}

/// One rollup row's counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Agg {
    pub requests: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub s_none: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub hist: Hist,
}

impl Agg {
    fn add(&mut self, status: Option<u16>, bytes_in: u64, bytes_out: u64, latency_ms: u32) {
        self.requests += 1;
        match status {
            Some(200..=299) => self.s2xx += 1,
            Some(300..=399) => self.s3xx += 1,
            Some(400..=499) => self.s4xx += 1,
            Some(500..=599) => self.s5xx += 1,
            _ => self.s_none += 1,
        }
        self.bytes_in += bytes_in;
        self.bytes_out += bytes_out;
        let b = bucket_for(latency_ms);
        self.hist[b] = self.hist[b].saturating_add(1);
    }
}

type Key = (i64, String, String);

/// Pending minute and hour rollups, drained into SQLite additively.
pub struct Rollups {
    minute: HashMap<Key, Agg>,
    hour: HashMap<Key, Agg>,
    cap: usize,
}

/// Host used once the in-memory key cap is reached.
pub const OTHER_HOST: &str = "_other";

impl Rollups {
    pub fn new(cap: usize) -> Self {
        Self {
            minute: HashMap::new(),
            hour: HashMap::new(),
            cap,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.minute.is_empty() && self.hour.is_empty()
    }

    /// Records one request. `user_key` is `""` for unrouted requests.
    pub fn record(
        &mut self,
        ts_ms: i64,
        user_key: &str,
        host: &str,
        status: Option<u16>,
        bytes: (u64, u64),
        latency_ms: u32,
    ) {
        let cap = self.cap;
        for (map, unit) in [(&mut self.minute, MINUTE_MS), (&mut self.hour, HOUR_MS)] {
            let slot = ts_ms.div_euclid(unit);
            let mut key = (slot, user_key.to_owned(), host.to_owned());
            if !map.contains_key(&key) && map.len() >= cap {
                key.2 = OTHER_HOST.to_owned();
            }
            map.entry(key)
                .or_default()
                .add(status, bytes.0, bytes.1, latency_ms);
        }
    }

    /// Upserts every pending row (additively) and empties the maps.
    pub fn flush(&mut self, conn: &Connection) -> rusqlite::Result<()> {
        let minute = std::mem::take(&mut self.minute);
        let hour = std::mem::take(&mut self.hour);
        for (table, col, map) in [
            ("usage_minute", "minute", minute),
            ("usage_hour", "hour", hour),
        ] {
            for ((slot, user, host), agg) in map {
                upsert(conn, table, col, (slot, &user, &host), &agg)?;
            }
        }
        Ok(())
    }
}

fn upsert(
    conn: &Connection,
    table: &str,
    col: &str,
    (slot, user, host): (i64, &str, &str),
    agg: &Agg,
) -> rusqlite::Result<()> {
    let mut hist = agg.hist;
    let old: Option<Vec<u8>> = conn
        .prepare_cached(&format!(
            "SELECT lat_hist FROM {table} WHERE {col} = ?1 AND user_key = ?2 AND host = ?3"
        ))?
        .query_row(params![slot, user, host], |r| r.get(0))
        .optional()?;
    if let Some(old) = old.as_deref().and_then(decode) {
        merge(&mut hist, &old);
    }
    conn.prepare_cached(&format!(
        "INSERT INTO {table} ({col}, user_key, host, requests, s2xx, s3xx, s4xx, s5xx, s_none, \
         bytes_in, bytes_out, lat_hist) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12) \
         ON CONFLICT({col}, user_key, host) DO UPDATE SET \
         requests = requests + excluded.requests, s2xx = s2xx + excluded.s2xx, \
         s3xx = s3xx + excluded.s3xx, s4xx = s4xx + excluded.s4xx, s5xx = s5xx + excluded.s5xx, \
         s_none = s_none + excluded.s_none, bytes_in = bytes_in + excluded.bytes_in, \
         bytes_out = bytes_out + excluded.bytes_out, lat_hist = excluded.lat_hist"
    ))?
    .execute(params![
        slot,
        user,
        host,
        agg.requests as i64,
        agg.s2xx as i64,
        agg.s3xx as i64,
        agg.s4xx as i64,
        agg.s5xx as i64,
        agg.s_none as i64,
        agg.bytes_in as i64,
        agg.bytes_out as i64,
        encode(&hist),
    ])?;
    Ok(())
}
