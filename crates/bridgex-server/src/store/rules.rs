//! Abuse rule storage (ADMIN_PLAN section 10): validation, CRUD with an audit row in the same
//! transaction, and the "recent hits" query over the audit log.
//!
//! A rule never carries code: it is a metric, a threshold over a window and one of three
//! actions. The evaluation itself lives in [`crate::abuse`].

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use super::admin::{append, tx, AuditRow};
use super::audit::AuditKey;
use super::StoreError;

/// Most rules a database may hold.
pub const MAX_RULES: i64 = 100;

/// What a rule measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// Requests per minute of one user, averaged over the window.
    RequestsPerMin,
    /// Share of 5xx among one user's requests in the window.
    Error5xxRatio,
    /// Bytes (both directions) of one user, normalised to one hour.
    BytesPerHour,
    /// Failed console sign-ins per stored address prefix in the window.
    AuthFailuresPerIp10m,
    /// Most distinct client addresses one user was seen from in any single minute.
    DistinctIpsPerMin,
}

impl Metric {
    pub const ALL: [Metric; 5] = [
        Self::RequestsPerMin,
        Self::Error5xxRatio,
        Self::BytesPerHour,
        Self::AuthFailuresPerIp10m,
        Self::DistinctIpsPerMin,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestsPerMin => "requests_per_min",
            Self::Error5xxRatio => "error_5xx_ratio",
            Self::BytesPerHour => "bytes_per_hour",
            Self::AuthFailuresPerIp10m => "auth_failures_per_ip_10m",
            Self::DistinctIpsPerMin => "distinct_ips_per_min",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }

    /// The subject is an address prefix, not a user.
    pub fn subject_is_ip(self) -> bool {
        self == Self::AuthFailuresPerIp10m
    }
}

/// What a hit does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Audit row and live event only.
    Flag,
    /// Status `suspended` (until `action_secs` pass, or until an admin lifts it) and the
    /// user's live tunnels are kicked.
    SuspendUser,
    /// Public-scope IP block of the offending prefix (for `action_secs`, or until removed).
    BlockIp,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::SuspendUser => "suspend_user",
            Self::BlockIp => "block_ip",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Flag, Self::SuspendUser, Self::BlockIp]
            .into_iter()
            .find(|a| a.as_str() == s)
    }
}

/// A stored rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub metric: Metric,
    pub threshold: f64,
    pub window_secs: i64,
    pub min_volume: i64,
    pub action: Action,
    pub action_secs: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Rule {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "enabled": self.enabled,
            "metric": self.metric.as_str(), "threshold": self.threshold,
            "window_secs": self.window_secs, "min_volume": self.min_volume,
            "action": self.action.as_str(), "action_secs": self.action_secs,
            "created_at": self.created_at, "updated_at": self.updated_at,
        })
    }

    /// Checks the combination of fields. Names end up in the audit actor
    /// (`system:rule:<name>`), so they are a strict charset.
    pub fn validate(&self) -> Result<(), StoreError> {
        let bad = |m: &str| Err(StoreError::Invalid(m.to_owned()));
        if self.name.is_empty()
            || self.name.len() > 48
            || !self.name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return bad("name must be 1-48 characters of a-z 0-9 - _ .");
        }
        if !self.threshold.is_finite() || self.threshold <= 0.0 || self.threshold > 1e15 {
            return bad("threshold must be a positive number");
        }
        if self.metric == Metric::Error5xxRatio && self.threshold > 1.0 {
            return bad("threshold of error_5xx_ratio must be 0 < t <= 1");
        }
        if !(60..=86_400).contains(&self.window_secs) {
            return bad("window_secs must be 60..=86400");
        }
        if !(0..=1_000_000_000).contains(&self.min_volume) {
            return bad("min_volume must be 0..=1000000000");
        }
        match (self.metric.subject_is_ip(), self.action) {
            (true, Action::SuspendUser) => {
                return bad("suspend_user needs a per-user metric; use flag or block_ip")
            }
            (false, Action::BlockIp) => {
                return bad("block_ip needs auth_failures_per_ip_10m; use flag or suspend_user")
            }
            _ => {}
        }
        match (self.action, self.action_secs) {
            (Action::Flag, Some(_)) => bad("action_secs does not apply to flag"),
            (_, Some(s)) if !(60..=30 * 86_400).contains(&s) => {
                bad("action_secs must be 60..=2592000 (or null: until lifted by hand)")
            }
            _ => Ok(()),
        }
    }
}

const COLS: &str = "id, name, enabled, metric, threshold, window_secs, min_volume, action, \
                    action_secs, created_at, updated_at";

fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    // The table's CHECKs make the two parses infallible; fall back to the harmless values.
    let metric: String = r.get(3)?;
    let action: String = r.get(7)?;
    Ok(Rule {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        metric: Metric::parse(&metric).unwrap_or(Metric::RequestsPerMin),
        threshold: r.get(4)?,
        window_secs: r.get(5)?,
        min_volume: r.get(6)?,
        action: Action::parse(&action).unwrap_or(Action::Flag),
        action_secs: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

/// All rules, oldest first.
pub fn list(conn: &Connection) -> Result<Vec<Rule>, StoreError> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM abuse_rules ORDER BY id LIMIT ?1"
    ))?;
    let rows = st
        .query_map([MAX_RULES], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// One rule by id.
pub fn get(conn: &Connection, id: i64) -> Result<Option<Rule>, StoreError> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM abuse_rules WHERE id = ?1"),
            [id],
            from_row,
        )
        .optional()?)
}

fn audit(
    actor: &str,
    ip: Option<&str>,
    ts: i64,
    action: &'static str,
    name: &str,
    details: Value,
) -> AuditRow {
    AuditRow {
        ts,
        actor: actor.to_owned(),
        action,
        target: Some(format!("rule:{name}")),
        details,
        ip: ip.map(str::to_owned),
    }
}

fn name_taken(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

/// Inserts `r` (its `id` and timestamps are ignored) and audits `rule.create`.
pub fn create(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    (actor, ip): (&str, Option<&str>),
    ts: i64,
    r: &Rule,
) -> Result<Rule, StoreError> {
    r.validate()?;
    let t = tx(conn)?;
    let n: i64 = t.query_row("SELECT COUNT(*) FROM abuse_rules", [], |r| r.get(0))?;
    if n >= MAX_RULES {
        return Err(StoreError::Conflict(format!(
            "at most {MAX_RULES} rules are allowed"
        )));
    }
    t.execute(
        "INSERT INTO abuse_rules (name, enabled, metric, threshold, window_secs, min_volume, \
         action, action_secs, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
        params![
            r.name,
            i64::from(r.enabled),
            r.metric.as_str(),
            r.threshold,
            r.window_secs,
            r.min_volume,
            r.action.as_str(),
            r.action_secs,
            ts
        ],
    )
    .map_err(|e| {
        if name_taken(&e) {
            StoreError::Conflict(format!("a rule named {} exists", r.name))
        } else {
            e.into()
        }
    })?;
    let id = t.last_insert_rowid();
    let stored = get(&t, id)?.ok_or_else(|| StoreError::NotFound("rule".into()))?;
    append(
        &t,
        key,
        &audit(actor, ip, ts, "rule.create", &stored.name, stored.to_json()),
    )?;
    t.commit()?;
    Ok(stored)
}

/// Replaces the editable fields of rule `id` with those of `new` and audits `rule.update`
/// with `{from, to}` limited to the fields that changed. `None` when the rule is gone; an
/// unchanged rule writes nothing and returns it as is.
pub fn update(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    (actor, ip): (&str, Option<&str>),
    ts: i64,
    id: i64,
    new: &Rule,
) -> Result<Option<Rule>, StoreError> {
    new.validate()?;
    let t = tx(conn)?;
    let Some(old) = get(&t, id)? else {
        return Ok(None);
    };
    let (mut from, mut to) = (serde_json::Map::new(), serde_json::Map::new());
    let (a, b) = (old.to_json(), new.to_json());
    for k in [
        "name",
        "enabled",
        "metric",
        "threshold",
        "window_secs",
        "min_volume",
        "action",
        "action_secs",
    ] {
        if a[k] != b[k] {
            from.insert(k.to_owned(), a[k].clone());
            to.insert(k.to_owned(), b[k].clone());
        }
    }
    if from.is_empty() {
        return Ok(Some(old));
    }
    t.execute(
        "UPDATE abuse_rules SET name=?2, enabled=?3, metric=?4, threshold=?5, window_secs=?6, \
         min_volume=?7, action=?8, action_secs=?9, updated_at=?10 WHERE id=?1",
        params![
            id,
            new.name,
            i64::from(new.enabled),
            new.metric.as_str(),
            new.threshold,
            new.window_secs,
            new.min_volume,
            new.action.as_str(),
            new.action_secs,
            ts
        ],
    )
    .map_err(|e| {
        if name_taken(&e) {
            StoreError::Conflict(format!("a rule named {} exists", new.name))
        } else {
            e.into()
        }
    })?;
    let stored = get(&t, id)?.ok_or_else(|| StoreError::NotFound("rule".into()))?;
    append(
        &t,
        key,
        &audit(
            actor,
            ip,
            ts,
            "rule.update",
            &stored.name,
            json!({ "from": from, "to": to }),
        ),
    )?;
    t.commit()?;
    Ok(Some(stored))
}

/// Deletes rule `id` and audits `rule.delete`; `false` when it does not exist.
pub fn delete(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    (actor, ip): (&str, Option<&str>),
    ts: i64,
    id: i64,
) -> Result<bool, StoreError> {
    let t = tx(conn)?;
    let Some(old) = get(&t, id)? else {
        return Ok(false);
    };
    t.execute("DELETE FROM abuse_rules WHERE id = ?1", [id])?;
    append(
        &t,
        key,
        &audit(actor, ip, ts, "rule.delete", &old.name, old.to_json()),
    )?;
    t.commit()?;
    Ok(true)
}

/// Audit actions the engine writes when a rule fires.
pub const HIT_ACTIONS: [&str; 3] = ["rule.flag", "user.suspend", "ip.block"];

/// The newest rule hits (rows written by `system:rule:<name>` actors), newest first.
pub fn recent_hits(conn: &Connection, limit: i64) -> Result<Vec<Value>, StoreError> {
    let mut st = conn.prepare(
        "SELECT id, ts, actor, action, target, details FROM audit_log \
         WHERE actor LIKE 'system:rule:%' AND action IN ('rule.flag','user.suspend','ip.block') \
         ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = st
        .query_map([limit], |r| {
            let details: String = r.get(5)?;
            let actor: String = r.get(2)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "ts": r.get::<_, i64>(1)?,
                "rule": actor.strip_prefix("system:rule:").unwrap_or(&actor),
                "action": r.get::<_, String>(3)?,
                "target": r.get::<_, Option<String>>(4)?,
                "details": serde_json::from_str::<Value>(&details).unwrap_or(Value::Null),
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn sample(name: &str) -> Rule {
        Rule {
            id: 0,
            name: name.to_owned(),
            enabled: true,
            metric: Metric::RequestsPerMin,
            threshold: 100.0,
            window_secs: 300,
            min_volume: 0,
            action: Action::Flag,
            action_secs: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn validation_matrix() {
        assert!(sample("ok-1.a_b").validate().is_ok());
        for bad in ["", "UP", "a b", "a:b", &"x".repeat(49)] {
            assert!(sample(bad).validate().is_err(), "{bad:?}");
        }
        let mut r = sample("r");
        r.threshold = f64::NAN;
        assert!(r.validate().is_err());
        r.threshold = 0.0;
        assert!(r.validate().is_err());
        r = sample("r");
        r.metric = Metric::Error5xxRatio;
        r.threshold = 1.5;
        assert!(r.validate().is_err());
        r.threshold = 0.5;
        assert!(r.validate().is_ok());
        r = sample("r");
        r.window_secs = 30;
        assert!(r.validate().is_err());
        r = sample("r");
        r.action = Action::BlockIp;
        assert!(r.validate().is_err(), "block_ip needs the per-ip metric");
        r.metric = Metric::AuthFailuresPerIp10m;
        assert!(r.validate().is_ok());
        r.action = Action::SuspendUser;
        assert!(r.validate().is_err(), "no user to suspend");
        r = sample("r");
        r.action_secs = Some(600);
        assert!(r.validate().is_err(), "flag takes no duration");
        r.action = Action::SuspendUser;
        assert!(r.validate().is_ok());
        r.action_secs = Some(5);
        assert!(r.validate().is_err());
    }

    #[test]
    fn crud_audits_in_the_same_transaction_and_defaults_are_disabled() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Store::open(d.path()).unwrap().writer_connection().unwrap();
        let defaults = list(&c).unwrap();
        assert!(defaults.len() >= 4 && defaults.iter().all(|r| !r.enabled));
        let who = ("admin:root", Some("1.2.3.0"));
        let made = create(&mut c, None, who, 10, &sample("mine")).unwrap();
        assert!(matches!(
            create(&mut c, None, who, 11, &sample("mine")),
            Err(StoreError::Conflict(_))
        ));
        let mut edit = made.clone();
        edit.threshold = 5.0;
        edit.enabled = false;
        let u = update(&mut c, None, who, 12, made.id, &edit)
            .unwrap()
            .unwrap();
        assert_eq!((u.threshold, u.enabled, u.updated_at), (5.0, false, 12));
        let rows_before: i64 = c
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .unwrap();
        update(&mut c, None, who, 13, made.id, &u).unwrap();
        let rows_after: i64 = c
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows_before, rows_after, "no-op update writes nothing");
        assert!(update(&mut c, None, who, 14, 9999, &u).unwrap().is_none());
        assert!(delete(&mut c, None, who, 15, made.id).unwrap());
        assert!(!delete(&mut c, None, who, 16, made.id).unwrap());
        let actions: Vec<String> = c
            .prepare("SELECT action FROM audit_log ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(actions, ["rule.create", "rule.update", "rule.delete"]);
        assert!(crate::store::audit::verify_chain(&c, None).unwrap().ok());
    }
}
