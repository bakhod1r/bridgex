//! Abuse rules engine (ADMIN_PLAN section 10).
//!
//! A task wakes every [`INTERVAL`], reads the enabled `abuse_rules` and measures each one against
//! the minute rollups, the request log and the audit log through the read pool, so the tunnel
//! hot path never sees it. A subject over the threshold gets the rule's action:
//!
//! - `flag`: one `rule.flag` audit row (not repeated for the same rule and subject within the
//!   rule's window, and never less than [`MIN_COOLDOWN_SECS`]);
//! - `suspend_user`: the user is suspended and their live tunnels are kicked (`user.suspend`);
//! - `block_ip`: a public-scope block of the address prefix (`ip.block`), expiring after the
//!   rule's `action_secs`.
//!
//! Every row is written by the actor `system:rule:<name>`. Actions are idempotent: a user who is
//! already suspended or blocked, and an address already blocked, are left alone. Admins are never
//! suspended automatically (they are flagged instead), and loopback addresses are never blocked.
//! Every action also goes out on the console stream as a `rule` event.

use std::net::IpAddr;
use std::time::Duration;

use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::config::IpMode;
pub use crate::console::RuleHit;
use crate::gate::Access;
use crate::store::admin::AuditRow;
use crate::store::rules::{self, Action, Metric, Rule};
use crate::store::users::{BlockScope, Suspension};
use crate::store::StoreError;
use crate::Shared;

/// How often the rules run.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// Shortest time a flag is not repeated for one rule and subject.
pub const MIN_COOLDOWN_SECS: i64 = 600;
/// Most subjects one rule acts on per run (the worst offenders first).
const MAX_PER_RULE: usize = 50;
const MINUTE_MS: i64 = 60_000;

/// One subject over a rule's threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct Offender {
    /// User key, or address prefix for per-address metrics.
    pub subject: String,
    pub value: f64,
    pub evidence: Value,
}

/// Subjects that exceed `rule` as of `now_ms`, worst first (at most [`MAX_PER_RULE`]).
pub fn offenders(c: &Connection, rule: &Rule, now_ms: i64) -> Result<Vec<Offender>, StoreError> {
    let mut out = Vec::new();
    match rule.metric {
        Metric::RequestsPerMin | Metric::Error5xxRatio | Metric::BytesPerHour => {
            // Whole minutes ending with the current one.
            let mins = (rule.window_secs + 59) / 60;
            let mins = mins.max(1);
            let cur = now_ms.div_euclid(MINUTE_MS);
            let mut st = c.prepare(
                "SELECT user_key, SUM(requests), SUM(s5xx), SUM(bytes_in + bytes_out) \
                 FROM usage_minute WHERE minute >= ?1 AND minute <= ?2 AND user_key <> '' \
                 GROUP BY user_key",
            )?;
            let rows = st.query_map(params![cur + 1 - mins, cur], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            for row in rows {
                let (user, req, s5xx, bytes) = row?;
                if req < rule.min_volume.max(1) {
                    continue;
                }
                let value = match rule.metric {
                    Metric::RequestsPerMin => req as f64 / mins as f64,
                    Metric::Error5xxRatio => s5xx as f64 / req as f64,
                    _ => bytes as f64 * 3600.0 / (mins as f64 * 60.0),
                };
                if value >= rule.threshold {
                    out.push(Offender {
                        subject: user,
                        value,
                        evidence: json!({
                            "window_mins": mins, "requests": req, "s5xx": s5xx, "bytes": bytes,
                        }),
                    });
                }
            }
        }
        Metric::AuthFailuresPerIp10m => {
            let need = rule.threshold.ceil().max(1.0) as i64;
            let mut st = c.prepare(
                "SELECT ip, COUNT(*) FROM audit_log \
                 WHERE ts >= ?1 AND ts <= ?2 AND action IN ('login_denied','login_failed') \
                   AND ip IS NOT NULL \
                 GROUP BY ip HAVING COUNT(*) >= ?3 ORDER BY COUNT(*) DESC, ip LIMIT ?4",
            )?;
            let rows = st.query_map(
                params![
                    now_ms - rule.window_secs * 1000,
                    now_ms,
                    need,
                    MAX_PER_RULE as i64
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            for row in rows {
                let (ip, n) = row?;
                out.push(Offender {
                    subject: ip,
                    value: n as f64,
                    evidence: json!({ "failures": n, "window_secs": rule.window_secs }),
                });
            }
        }
        Metric::DistinctIpsPerMin => {
            let need = rule.threshold.ceil().max(1.0) as i64;
            let mut st = c.prepare(
                "SELECT user_key, MAX(n) FROM ( \
                   SELECT user_key, ts / 60000 AS m, COUNT(DISTINCT client_ip) AS n \
                   FROM request_log \
                   WHERE ts >= ?1 AND ts <= ?2 AND user_key IS NOT NULL AND user_key <> '' \
                     AND client_ip <> '' GROUP BY user_key, m) \
                 GROUP BY user_key HAVING MAX(n) >= ?3",
            )?;
            let rows = st.query_map(
                params![now_ms - rule.window_secs * 1000, now_ms, need],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            for row in rows {
                let (user, n) = row?;
                out.push(Offender {
                    subject: user,
                    value: n as f64,
                    evidence: json!({ "distinct_ips": n, "window_secs": rule.window_secs }),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.value
            .total_cmp(&a.value)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    out.truncate(MAX_PER_RULE);
    Ok(out)
}

/// CIDR to block for a stored address prefix, or `None` when it must never be blocked
/// (unparsable, loopback, unspecified). Truncated prefixes are blocked as the whole /24 or /48
/// they stand for.
pub fn block_cidr(prefix: &str, mode: IpMode) -> Option<String> {
    let ip: IpAddr = prefix.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    let bits = match (ip, mode) {
        (IpAddr::V4(_), IpMode::Truncated) => 24,
        (IpAddr::V4(_), _) => 32,
        (IpAddr::V6(_), IpMode::Truncated) => 48,
        (IpAddr::V6(_), _) => 128,
    };
    Some(format!("{ip}/{bits}"))
}

fn target_of(rule: &Rule, subject: &str) -> String {
    if rule.metric.subject_is_ip() {
        format!("ip:{subject}")
    } else {
        format!("user:{subject}")
    }
}

/// Writes a `rule.flag` row unless the same rule flagged the same subject within its cooldown.
async fn flag(
    access: &Access,
    rule: &Rule,
    subject: &str,
    details: Value,
    now: i64,
) -> Result<bool, StoreError> {
    let actor = format!("system:rule:{}", rule.name);
    let target = target_of(rule, subject);
    let since = now - rule.window_secs.max(MIN_COOLDOWN_SECS) * 1000;
    let (a2, t2) = (actor.clone(), target.clone());
    let recent: bool = access
        .store()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_log \
                 WHERE actor = ?1 AND action = 'rule.flag' AND target = ?2 AND ts > ?3)",
                params![a2, t2, since],
                |r| r.get(0),
            )?)
        })
        .await?;
    if recent {
        return Ok(false);
    }
    access
        .audit(AuditRow {
            ts: now,
            actor,
            action: "rule.flag",
            target: Some(target),
            details,
            ip: None,
        })
        .await?;
    Ok(true)
}

/// Applies `rule` to one offender. `None` when nothing was (or needed to be) done.
async fn act(
    sh: &Shared,
    access: &Access,
    rule: &Rule,
    o: &Offender,
    now: i64,
) -> Result<Option<&'static str>, StoreError> {
    let actor = format!("system:rule:{}", rule.name);
    let details = json!({
        "rule": rule.name, "metric": rule.metric.as_str(), "value": o.value,
        "threshold": rule.threshold, "window_secs": rule.window_secs,
        "evidence": o.evidence,
    });
    match rule.action {
        Action::Flag => Ok(flag(access, rule, &o.subject, details, now)
            .await?
            .then_some("flagged")),
        Action::SuspendUser => {
            let until = rule.action_secs.map(|s| now + s * 1000);
            let (res, _kicked) = access
                .suspend_for_rule(&actor, &o.subject, until, now, details.clone())
                .await?;
            match res {
                Suspension::Done => Ok(Some("suspended")),
                // Nothing to suspend (no registered user, or an admin): record it instead.
                Suspension::NoUser | Suspension::Admin => {
                    let mut d = details;
                    d["note"] = json!("not suspended: no such user or an admin");
                    Ok(flag(access, rule, &o.subject, d, now)
                        .await?
                        .then_some("flagged"))
                }
                Suspension::NotActive(_) => Ok(None),
            }
        }
        Action::BlockIp => {
            let Some(cidr) = block_cidr(&o.subject, sh.cfg.request_log.ip_mode) else {
                return Ok(None);
            };
            let Ok(ip) = o.subject.parse::<IpAddr>() else {
                return Ok(None);
            };
            if access.ip_blocked(ip, BlockScope::Public) {
                return Ok(None);
            }
            let expires = rule.action_secs.map(|s| now + s * 1000);
            let reason = format!(
                "rule {}: {} {:.0} >= {}",
                rule.name,
                rule.metric.as_str(),
                o.value,
                rule.threshold
            );
            match access
                .add_ip_block(&actor, &cidr, BlockScope::Public, Some(&reason), expires)
                .await
            {
                Ok(_) => Ok(Some("blocked")),
                Err(StoreError::Conflict(_)) => Ok(None),
                Err(e) => Err(e),
            }
        }
    }
}

/// Runs every enabled rule once as of `now`. A failure on one subject is logged and does not
/// stop the others. Returns the hits that acted (published on the console stream as well).
pub async fn evaluate(sh: &Shared, now: i64) -> Result<Vec<RuleHit>, StoreError> {
    let Some(access) = sh.access.as_ref() else {
        return Ok(Vec::new());
    };
    let all = access.store().read(rules::list).await?;
    let mut hits = Vec::new();
    for rule in all.into_iter().filter(|r| r.enabled) {
        let r2 = rule.clone();
        let found = access.store().read(move |c| offenders(c, &r2, now)).await?;
        for o in found {
            match act(sh, access, &rule, &o, now).await {
                Ok(Some(outcome)) => {
                    let hit = RuleHit {
                        rule: rule.name.clone(),
                        metric: rule.metric.as_str(),
                        subject: o.subject.clone(),
                        value: o.value,
                        threshold: rule.threshold,
                        action: rule.action.as_str(),
                        outcome,
                        at: now,
                    };
                    // No receiver is not an error.
                    let _ = sh.console.rules.send(hit.clone());
                    hits.push(hit);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(rule = %rule.name, error = %e, "abuse rule action failed");
                }
            }
        }
    }
    Ok(hits)
}

/// The engine task: one run per [`INTERVAL`] until shutdown.
pub async fn run(sh: std::sync::Arc<Shared>) {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            _ = tick.tick() => {
                if let Err(e) = evaluate(&sh, crate::tunnel::unix_ms()).await {
                    tracing::warn!(error = %e, "abuse rules run failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn rule(metric: Metric, threshold: f64, min_volume: i64) -> Rule {
        Rule {
            id: 1,
            name: "t".into(),
            enabled: true,
            metric,
            threshold,
            window_secs: 300,
            min_volume,
            action: Action::Flag,
            action_secs: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn seed(c: &Connection, minute: i64, user: &str, req: i64, s5xx: i64, bytes: i64) {
        c.execute(
            "INSERT INTO usage_minute (minute, user_key, host, requests, s2xx, s3xx, s4xx, s5xx, \
             s_none, bytes_in, bytes_out, lat_hist) VALUES (?1,?2,'h',?3,?4,0,0,?5,0,?6,0,x'')",
            params![minute, user, req, req - s5xx, s5xx, bytes],
        )
        .unwrap();
    }

    #[test]
    fn rollup_metrics_respect_window_threshold_and_volume() {
        let d = tempfile::tempdir().unwrap();
        let c = Store::open(d.path()).unwrap().writer_connection().unwrap();
        let now = 1_000 * MINUTE_MS + 5;
        let cur = now / MINUTE_MS;
        // 5-minute window: minutes cur-4..=cur. `busy` sends 3000 (600/min), `calm` 100,
        // `old` is outside the window, `anon` has no user.
        seed(&c, cur, "github:busy", 1500, 900, 5_000_000);
        seed(&c, cur - 4, "github:busy", 1500, 900, 5_000_000);
        seed(&c, cur, "github:calm", 100, 0, 10);
        seed(&c, cur - 5, "github:old", 99_999, 99_999, 1);
        seed(&c, cur, "", 99_999, 0, 1);
        let rpm = offenders(&c, &rule(Metric::RequestsPerMin, 600.0, 0), now).unwrap();
        assert_eq!(rpm.len(), 1);
        assert_eq!(rpm[0].subject, "github:busy");
        assert!((rpm[0].value - 600.0).abs() < 1e-9);
        assert!(offenders(&c, &rule(Metric::RequestsPerMin, 601.0, 0), now)
            .unwrap()
            .is_empty());
        let ratio = offenders(&c, &rule(Metric::Error5xxRatio, 0.5, 100), now).unwrap();
        assert_eq!(ratio.len(), 1, "calm has no 5xx; old/anon are out of scope");
        assert!((ratio[0].value - 0.6).abs() < 1e-9);
        assert!(offenders(&c, &rule(Metric::Error5xxRatio, 0.5, 5000), now)
            .unwrap()
            .is_empty());
        // 10 MB over 5 min = 120 MB/h.
        let bph = offenders(&c, &rule(Metric::BytesPerHour, 100_000_000.0, 0), now).unwrap();
        assert_eq!(bph.len(), 1);
        assert!((bph[0].value - 120_000_000.0).abs() < 1.0);
    }

    #[test]
    fn auth_failures_and_distinct_ips() {
        let d = tempfile::tempdir().unwrap();
        let c = Store::open(d.path()).unwrap().writer_connection().unwrap();
        let now = 10_000_000;
        for i in 0..5 {
            crate::store::audit::append(
                &c,
                None,
                now - 1000 * i,
                &crate::store::audit::AuditEntry {
                    actor: "system",
                    action: "login_failed",
                    target: None,
                    details: &json!({}),
                    ip: Some("9.9.9.0"),
                },
            )
            .unwrap();
        }
        let f = offenders(&c, &rule(Metric::AuthFailuresPerIp10m, 5.0, 0), now).unwrap();
        assert_eq!(
            (f.len(), f[0].subject.as_str(), f[0].value),
            (1, "9.9.9.0", 5.0)
        );
        assert!(
            offenders(&c, &rule(Metric::AuthFailuresPerIp10m, 6.0, 0), now)
                .unwrap()
                .is_empty()
        );
        for (i, ip) in ["1.1.1.0", "2.2.2.0", "3.3.3.0"].into_iter().enumerate() {
            c.execute(
                "INSERT INTO request_log (ts, kind, user_key, host, client_ip, outcome, bytes_in, \
                 bytes_out, duration_ms) VALUES (?1,'http','github:roamer','h',?2,'ok',0,0,1)",
                params![now - 10 - i as i64, ip],
            )
            .unwrap();
        }
        let n = offenders(&c, &rule(Metric::DistinctIpsPerMin, 3.0, 0), now).unwrap();
        assert_eq!((n.len(), n[0].value), (1, 3.0));
        assert!(offenders(&c, &rule(Metric::DistinctIpsPerMin, 4.0, 0), now)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn block_cidr_covers_the_prefix_and_spares_loopback() {
        assert_eq!(
            block_cidr("9.9.9.0", IpMode::Truncated).as_deref(),
            Some("9.9.9.0/24")
        );
        assert_eq!(
            block_cidr("9.9.9.7", IpMode::Full).as_deref(),
            Some("9.9.9.7/32")
        );
        assert_eq!(
            block_cidr("2001:db8:1::", IpMode::Truncated).as_deref(),
            Some("2001:db8:1::/48")
        );
        assert_eq!(block_cidr("127.0.0.0", IpMode::Truncated), None);
        assert_eq!(block_cidr("::1", IpMode::Full), None);
        assert_eq!(block_cidr("nonsense", IpMode::Full), None);
    }
}
