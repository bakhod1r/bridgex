//! Read-only statistics over the rollup tables, tunnel history and the recent past, for the
//! console's overview, anomaly and system endpoints. Everything here runs on a pooled read
//! connection (see [`super::Store::read`]), never on the writer's.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use super::rollup::{self, Hist, BUCKETS};
use super::StoreError;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
/// Rows listed in each "top" table.
pub const TOP_N: usize = 10;

/// A supported `?range=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour1,
    Hours24,
    Days7,
    Days30,
}

impl Range {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "1h" => Some(Self::Hour1),
            "24h" => Some(Self::Hours24),
            "7d" => Some(Self::Days7),
            "30d" => Some(Self::Days30),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hour1 => "1h",
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
            Self::Days30 => "30d",
        }
    }

    /// `(table, slot column, slot length in ms, slots in the range, slots per chart bucket)`.
    /// Minute rollups serve up to 24 h (they are kept 7 days), hour rollups beyond.
    fn plan(self) -> (&'static str, &'static str, i64, i64, i64) {
        match self {
            Self::Hour1 => ("usage_minute", "minute", MINUTE_MS, 60, 1),
            Self::Hours24 => ("usage_minute", "minute", MINUTE_MS, 1440, 15),
            Self::Days7 => ("usage_hour", "hour", HOUR_MS, 168, 1),
            Self::Days30 => ("usage_hour", "hour", HOUR_MS, 720, 6),
        }
    }
}

#[derive(Default, Clone)]
struct Sum {
    requests: u64,
    s2xx: u64,
    s3xx: u64,
    s4xx: u64,
    s5xx: u64,
    s_none: u64,
    bytes_in: u64,
    bytes_out: u64,
    hist: Hist,
}

impl Sum {
    fn add(&mut self, o: &Sum) {
        self.requests += o.requests;
        self.s2xx += o.s2xx;
        self.s3xx += o.s3xx;
        self.s4xx += o.s4xx;
        self.s5xx += o.s5xx;
        self.s_none += o.s_none;
        self.bytes_in += o.bytes_in;
        self.bytes_out += o.bytes_out;
        rollup::merge(&mut self.hist, &o.hist);
    }
}

fn ratio(num: u64, den: u64) -> Value {
    if den == 0 {
        Value::Null
    } else {
        json!(num as f64 / den as f64)
    }
}

fn pct(h: &Hist) -> Value {
    json!({
        "p50": rollup::percentile(h, 0.50),
        "p95": rollup::percentile(h, 0.95),
        "p99": rollup::percentile(h, 0.99),
    })
}

fn row_sum(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Sum> {
    let u = |i: usize| {
        r.get::<_, i64>(at + i)
            .map(|v| u64::try_from(v).unwrap_or(0))
    };
    let blob: Vec<u8> = r.get(at + 8)?;
    Ok(Sum {
        requests: u(0)?,
        s2xx: u(1)?,
        s3xx: u(2)?,
        s4xx: u(3)?,
        s5xx: u(4)?,
        s_none: u(5)?,
        bytes_in: u(6)?,
        bytes_out: u(7)?,
        hist: rollup::decode(&blob).unwrap_or([0; BUCKETS]),
    })
}

fn totals_json(s: &Sum) -> Value {
    json!({
        "requests": s.requests,
        "bytes_in": s.bytes_in,
        "bytes_out": s.bytes_out,
        "s2xx": s.s2xx, "s3xx": s.s3xx, "s4xx": s.s4xx, "s5xx": s.s5xx, "s_none": s.s_none,
        "error_rate": ratio(s.s5xx, s.requests),
    })
}

/// Sums of `[from, to)` slots only (no histograms): the previous-period comparison.
fn plain_totals(
    c: &Connection,
    table: &str,
    col: &str,
    from: i64,
    to: i64,
) -> Result<Sum, StoreError> {
    Ok(c.query_row(
        &format!(
            "SELECT COALESCE(SUM(requests),0), COALESCE(SUM(s2xx),0), COALESCE(SUM(s3xx),0), \
             COALESCE(SUM(s4xx),0), COALESCE(SUM(s5xx),0), COALESCE(SUM(s_none),0), \
             COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), x'' \
             FROM {table} WHERE {col} >= ?1 AND {col} < ?2"
        ),
        params![from, to],
        |r| row_sum(r, 0),
    )?)
}

/// The cacheable part of `GET /stats/overview` (everything but the live tunnel count).
pub fn overview(
    c: &Connection,
    range: Range,
    now_ms: i64,
    with_paths: bool,
) -> Result<Value, StoreError> {
    let (table, col, unit, slots, per_bucket) = range.plan();
    let to = now_ms.div_euclid(unit) + 1;
    let from = to - slots;
    let mut total = Sum::default();
    let mut series: BTreeMap<i64, Sum> = BTreeMap::new();
    let mut users: HashMap<String, Sum> = HashMap::new();
    let mut hosts: HashMap<String, (Sum, String)> = HashMap::new();
    {
        let mut st = c.prepare(&format!(
            "SELECT {col}, user_key, host, requests, s2xx, s3xx, s4xx, s5xx, s_none, \
             bytes_in, bytes_out, lat_hist FROM {table} WHERE {col} >= ?1 AND {col} < ?2"
        ))?;
        let mut rows = st.query(params![from, to])?;
        while let Some(r) = rows.next()? {
            let slot: i64 = r.get(0)?;
            let (user, host): (String, String) = (r.get(1)?, r.get(2)?);
            let s = row_sum(r, 3)?;
            total.add(&s);
            let b = (slot - from) / per_bucket;
            series.entry(b).or_default().add(&s);
            if !user.is_empty() {
                users.entry(user.clone()).or_default().add(&s);
            }
            if !host.is_empty() && host != rollup::OTHER_HOST {
                hosts
                    .entry(host)
                    .or_insert_with(|| (Sum::default(), user))
                    .0
                    .add(&s);
            }
        }
    }
    let prev = plain_totals(c, table, col, from - slots, from)?;
    let step_ms = unit * per_bucket;
    let nb = slots / per_bucket;
    let points: Vec<Value> = (0..nb)
        .map(|b| {
            let s = series.get(&b).cloned().unwrap_or_default();
            json!({
                "t": (from + b * per_bucket) * unit,
                "requests": s.requests, "bytes_in": s.bytes_in, "bytes_out": s.bytes_out,
                "s2xx": s.s2xx, "s3xx": s.s3xx, "s4xx": s.s4xx, "s5xx": s.s5xx,
                "latency_ms": pct(&s.hist),
            })
        })
        .collect();
    let top = |mut v: Vec<(String, String, Sum)>, key: &str, extra: &str| -> Vec<Value> {
        v.sort_by(|a, b| {
            (b.2.requests, b.2.bytes_in + b.2.bytes_out, &b.0).cmp(&(
                a.2.requests,
                a.2.bytes_in + a.2.bytes_out,
                &a.0,
            ))
        });
        v.into_iter()
            .take(TOP_N)
            .map(|(k, x, s)| {
                let mut o = json!({
                    key: k, "requests": s.requests, "bytes_in": s.bytes_in,
                    "bytes_out": s.bytes_out, "s5xx": s.s5xx,
                    "error_rate": ratio(s.s5xx, s.requests),
                });
                if !extra.is_empty() {
                    o[extra] = json!(x);
                }
                o
            })
            .collect()
    };
    let top_users = top(
        users
            .into_iter()
            .map(|(k, s)| (k, String::new(), s))
            .collect(),
        "user",
        "",
    );
    let top_tunnels = top(
        hosts.into_iter().map(|(h, (s, u))| (h, u, s)).collect(),
        "host",
        "owner",
    );
    let active_users = series_users(c, table, col, from, to)?;
    let top_paths = if with_paths && range != Range::Days30 && range != Range::Days7 {
        Some(top_paths(c, from * unit, to * unit)?)
    } else {
        None
    };
    Ok(json!({
        "range": range.as_str(),
        "from": from * unit,
        "to": to * unit,
        "step_ms": step_ms,
        "totals": totals_json(&total),
        "previous": totals_json(&prev),
        "active_users": active_users,
        "latency_ms": pct(&total.hist),
        "series": points,
        "top_users": top_users,
        "top_tunnels": top_tunnels,
        "top_paths": top_paths,
    }))
}

fn series_users(
    c: &Connection,
    table: &str,
    col: &str,
    from: i64,
    to: i64,
) -> Result<i64, StoreError> {
    Ok(c.query_row(
        &format!(
            "SELECT COUNT(DISTINCT user_key) FROM {table} \
             WHERE {col} >= ?1 AND {col} < ?2 AND user_key <> '' AND requests > 0"
        ),
        params![from, to],
        |r| r.get(0),
    )?)
}

fn top_paths(c: &Connection, from_ms: i64, to_ms: i64) -> Result<Vec<Value>, StoreError> {
    let mut st = c.prepare(
        "SELECT host, path, COUNT(*), SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END) \
         FROM request_log WHERE ts >= ?1 AND ts < ?2 AND path IS NOT NULL \
         GROUP BY host, path ORDER BY COUNT(*) DESC, host, path LIMIT ?3",
    )?;
    let rows = st
        .query_map(params![from_ms, to_ms, TOP_N as i64], |r| {
            Ok(json!({
                "host": r.get::<_, String>(0)?,
                "path": r.get::<_, String>(1)?,
                "requests": r.get::<_, i64>(2)?,
                "s5xx": r.get::<_, i64>(3)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

// ------------------------------------------------------------------ anomalies

/// Thresholds of the deterministic detectors (`[admin].anomaly_*`).
#[derive(Debug, Clone)]
pub struct Thresholds {
    pub window_mins: i64,
    pub ratio_5xx: f64,
    pub min_requests: u64,
    pub traffic_factor: f64,
    pub auth_failures: i64,
    pub new_tunnels: i64,
}

/// One detector result.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub kind: &'static str,
    pub severity: &'static str,
    /// Stable identity (kind + subject) so a stream can announce a finding once.
    pub key: String,
    pub message: String,
    pub evidence: Value,
}

impl Finding {
    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind, "severity": self.severity, "key": self.key,
            "message": self.message, "evidence": self.evidence,
        })
    }
}

/// Runs every detector as of `now_ms`. Windows are half-open minute ranges ending at the
/// current minute (inclusive), so the same data always gives the same findings.
pub fn anomalies(c: &Connection, t: &Thresholds, now_ms: i64) -> Result<Vec<Finding>, StoreError> {
    let mut out = Vec::new();
    let cur = now_ms.div_euclid(MINUTE_MS);
    let (w_from, w_to) = (cur + 1 - t.window_mins, cur + 1);
    let (b_from, b_to) = (w_from - 60, w_from);
    let win = plain_totals(c, "usage_minute", "minute", w_from, w_to)?;
    let base = plain_totals(c, "usage_minute", "minute", b_from, b_to)?;

    // 5xx spike: the window's share of 5xx responses, against the absolute threshold; the
    // trailing hour is evidence (a share that was already this high is "ongoing").
    if win.requests >= t.min_requests {
        let r = win.s5xx as f64 / win.requests as f64;
        if r >= t.ratio_5xx {
            let br = (base.requests > 0).then(|| base.s5xx as f64 / base.requests as f64);
            out.push(Finding {
                kind: "error_spike",
                severity: if r >= 0.5 { "critical" } else { "warning" },
                key: "error_spike".to_owned(),
                message: format!(
                    "{:.0}% of the last {} min of requests were 5xx",
                    r * 100.0,
                    t.window_mins
                ),
                evidence: json!({
                    "window_mins": t.window_mins, "requests": win.requests, "s5xx": win.s5xx,
                    "ratio": r, "baseline_ratio": br, "threshold": t.ratio_5xx,
                }),
            });
        }
        // Traffic spike: window rate against the average rate of the hour before it.
        let base_rate = base.requests as f64 / (60.0 / t.window_mins as f64);
        let rate = win.requests as f64;
        if base.requests > 0 && rate >= base_rate * t.traffic_factor {
            out.push(Finding {
                kind: "traffic_spike",
                severity: if rate >= base_rate * t.traffic_factor * 2.0 {
                    "critical"
                } else {
                    "warning"
                },
                key: "traffic_spike".to_owned(),
                message: format!(
                    "{} requests in {} min, {:.1}x the trailing average",
                    win.requests,
                    t.window_mins,
                    rate / base_rate
                ),
                evidence: json!({
                    "window_mins": t.window_mins, "requests": win.requests,
                    "baseline_per_window": base_rate, "factor": rate / base_rate,
                    "threshold_factor": t.traffic_factor,
                }),
            });
        }
    }

    // Failed console sign-ins per (already truncated) address prefix, last 10 minutes.
    let since = now_ms - 10 * MINUTE_MS;
    let mut st = c.prepare(
        "SELECT ip, COUNT(*) FROM audit_log \
         WHERE ts >= ?1 AND ts <= ?2 AND action IN ('login_denied','login_failed') AND ip IS NOT NULL \
         GROUP BY ip HAVING COUNT(*) >= ?3 ORDER BY COUNT(*) DESC, ip LIMIT 20",
    )?;
    for row in st.query_map(params![since, now_ms, t.auth_failures], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (ip, n) = row?;
        out.push(Finding {
            kind: "auth_failures",
            severity: if n >= t.auth_failures * 5 { "critical" } else { "warning" },
            key: format!("auth_failures:{ip}"),
            message: format!("{n} failed sign-ins from {ip} in 10 min"),
            evidence: json!({ "prefix": ip, "failures": n, "window_mins": 10, "threshold": t.auth_failures }),
        });
    }

    // Many tunnels from one user, last 10 minutes.
    let mut st = c.prepare(
        "SELECT user_key, COUNT(*) FROM tunnel_sessions WHERE opened_at >= ?1 AND opened_at <= ?2 \
         GROUP BY user_key HAVING COUNT(*) >= ?3 ORDER BY COUNT(*) DESC, user_key LIMIT 20",
    )?;
    for row in st.query_map(params![since, now_ms, t.new_tunnels], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (user, n) = row?;
        out.push(Finding {
            kind: "tunnel_churn",
            severity: if n >= t.new_tunnels * 5 { "critical" } else { "warning" },
            key: format!("tunnel_churn:{user}"),
            message: format!("{user} opened {n} tunnels in 10 min"),
            evidence: json!({ "user": user, "tunnels": n, "window_mins": 10, "threshold": t.new_tunnels }),
        });
    }
    Ok(out)
}

// ------------------------------------------------------------------ history and system

/// Closed tunnels, newest first, keyset on the row id (`opened` order).
pub fn tunnel_history(
    c: &Connection,
    user: Option<&str>,
    host: Option<&str>,
    after: Option<i64>,
    limit: i64,
) -> Result<Vec<(i64, Value)>, StoreError> {
    let mut st = c.prepare(
        "SELECT rowid, tunnel_id, user_key, hostname, protocol, opened_at, closed_at, close_reason, \
         conns, bytes_in, bytes_out FROM tunnel_sessions \
         WHERE closed_at IS NOT NULL AND (?1 IS NULL OR user_key = ?1) AND (?2 IS NULL OR hostname = ?2) \
         AND (?3 IS NULL OR rowid < ?3) ORDER BY rowid DESC LIMIT ?4",
    )?;
    let rows = st
        .query_map(params![user, host, after, limit + 1], |r| {
            let (opened, closed): (i64, i64) = (r.get(5)?, r.get(6)?);
            Ok((
                r.get::<_, i64>(0)?,
                json!({
                    "id": r.get::<_, String>(1)?,
                    "owner": r.get::<_, String>(2)?,
                    "host": r.get::<_, String>(3)?,
                    "protocol": r.get::<_, String>(4)?,
                    "opened_at": opened,
                    "closed_at": closed,
                    "duration_ms": (closed - opened).max(0),
                    "close_reason": r.get::<_, Option<String>>(7)?,
                    "conns": r.get::<_, i64>(8)?,
                    "bytes_in": r.get::<_, i64>(9)?,
                    "bytes_out": r.get::<_, i64>(10)?,
                }),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// `meta` value parsed as an integer.
pub fn meta_i64(c: &Connection, k: &str) -> Result<Option<i64>, StoreError> {
    let v: Option<String> = c
        .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
        .optional()?;
    Ok(v.and_then(|v| v.parse().ok()))
}

/// Audit chain head facts for `GET /system`: no hashes, only whether the anchor is current.
pub fn audit_status(c: &Connection) -> Result<Value, StoreError> {
    let anchor = super::audit::read_anchor(c)?.map(|(id, _)| id);
    let last: Option<i64> = c.query_row("SELECT MAX(id) FROM audit_log", [], |r| r.get(0))?;
    let keyed = meta_i64(c, "audit_keyed_from_id")?.is_some();
    Ok(json!({
        "rows": c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get::<_, i64>(0))?,
        "last_id": last,
        "anchor_id": anchor,
        "anchor_current": anchor.unwrap_or(0) == last.unwrap_or(0),
        "keyed": keyed,
        "pruned_through_id": meta_i64(c, "audit_prune_id")?,
    }))
}
