//! Chunked retention pruning. Never touches `audit_log`.

use rusqlite::{params, Connection};

use super::StoreError;
use crate::config::RetentionConfig;

const DAY_MS: i64 = 86_400_000;

/// Rows deleted by one [`prune`] run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub request_log: u64,
    pub usage_minute: u64,
    pub usage_hour: u64,
    pub tunnel_sessions: u64,
    pub admin_sessions: u64,
    pub ip_blocks: u64,
    /// Number of `DELETE` statements issued (each one its own short transaction).
    pub chunks: u64,
}

/// Deletes `table` rows matching `cond` in chunks of `chunk` so no single statement holds the
/// write lock for long. `key` is the row identity used to pick each chunk.
fn delete_chunked(
    conn: &Connection,
    (table, key): (&str, &str),
    cond: &str,
    bound: i64,
    chunk: u32,
    report: &mut PruneReport,
) -> Result<u64, StoreError> {
    let sql = format!(
        "DELETE FROM {table} WHERE ({key}) IN \
         (SELECT {key} FROM {table} WHERE {cond} LIMIT ?2)"
    );
    let mut total = 0u64;
    loop {
        let n = conn.prepare_cached(&sql)?.execute(params![bound, chunk])? as u64;
        report.chunks += 1;
        total += n;
        if n < u64::from(chunk) {
            return Ok(total);
        }
    }
}

/// Applies the retention policy as of `now_ms`, deleting at most `chunk` rows per statement.
pub fn prune(
    conn: &Connection,
    cfg: &RetentionConfig,
    now_ms: i64,
    chunk: u32,
) -> Result<PruneReport, StoreError> {
    let chunk = chunk.max(1);
    let mut rep = PruneReport::default();
    let cutoff = |days: u32| now_ms - i64::from(days) * DAY_MS;

    rep.request_log = delete_chunked(
        conn,
        ("request_log", "id"),
        "ts < ?1",
        cutoff(cfg.request_log_days),
        chunk,
        &mut rep,
    )?;

    // Row cap: drop the oldest rows beyond the maximum.
    let rows: i64 = conn.query_row("SELECT COUNT(*) FROM request_log", [], |r| r.get(0))?;
    let max = i64::try_from(cfg.request_log_max_rows).unwrap_or(i64::MAX);
    if rows > max {
        let keep_from: i64 = conn.query_row(
            "SELECT id FROM request_log ORDER BY id DESC LIMIT 1 OFFSET ?1",
            [max],
            |r| r.get(0),
        )?;
        // Everything with id <= keep_from falls outside the newest `max` rows.
        rep.request_log += delete_chunked(
            conn,
            ("request_log", "id"),
            "id <= ?1",
            keep_from,
            chunk,
            &mut rep,
        )?;
    }

    rep.usage_minute = delete_chunked(
        conn,
        ("usage_minute", "minute, user_key, host"),
        "minute < ?1",
        cutoff(cfg.minute_rollup_days).div_euclid(60_000),
        chunk,
        &mut rep,
    )?;
    rep.usage_hour = delete_chunked(
        conn,
        ("usage_hour", "hour, user_key, host"),
        "hour < ?1",
        cutoff(cfg.hour_rollup_days).div_euclid(3_600_000),
        chunk,
        &mut rep,
    )?;
    rep.tunnel_sessions = delete_chunked(
        conn,
        ("tunnel_sessions", "tunnel_id"),
        "opened_at < ?1",
        cutoff(cfg.tunnel_history_days),
        chunk,
        &mut rep,
    )?;
    rep.admin_sessions = delete_chunked(
        conn,
        ("admin_sessions", "id_sha256"),
        "expires_at < ?1",
        now_ms,
        chunk,
        &mut rep,
    )?;
    rep.ip_blocks = delete_chunked(
        conn,
        ("ip_blocks", "id"),
        "expires_at IS NOT NULL AND expires_at < ?1",
        now_ms,
        chunk,
        &mut rep,
    )?;
    conn.execute_batch("PRAGMA incremental_vacuum(1000)")?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::audit::{self, AuditEntry};
    use crate::store::Store;

    const NOW: i64 = 1_000 * DAY_MS;

    fn seed(conn: &Connection) {
        for i in 0..10 {
            // ids 1..=5 are 40 days old, 6..=10 are fresh.
            let ts = if i < 5 {
                NOW - 40 * DAY_MS
            } else {
                NOW - DAY_MS
            };
            conn.execute(
                "INSERT INTO request_log (ts, kind, host, client_ip, outcome, bytes_in, \
                 bytes_out, duration_ms) VALUES (?1,'http','h','1.1.1.0','paired',0,0,1)",
                [ts],
            )
            .unwrap();
        }
        for (min, hour) in [
            (NOW / 60_000 - 10 * 1440, NOW / 3_600_000 - 500 * 24),
            (NOW / 60_000, NOW / 3_600_000),
        ] {
            for table_col in [("usage_minute", min), ("usage_hour", hour)] {
                conn.execute(
                    &format!(
                        "INSERT INTO {} VALUES (?1,'u','h',1,0,0,0,0,0,0,0,x'00')",
                        table_col.0
                    ),
                    [table_col.1],
                )
                .unwrap();
            }
        }
        for (id, opened) in [("old", NOW - 100 * DAY_MS), ("new", NOW - DAY_MS)] {
            conn.execute(
                "INSERT INTO tunnel_sessions (tunnel_id, user_key, hostname, protocol, opened_at) \
                 VALUES (?1,'u','h','http',?2)",
                params![id, opened],
            )
            .unwrap();
        }
        for (id, exp) in [(b"a", NOW - 1), (b"b", NOW + 1)] {
            conn.execute(
                "INSERT INTO admin_sessions (id_sha256, identity, csrf_sha256, created_at, last_seen_at, expires_at) \
                 VALUES (?1,'l',x'00',0,0,?2)",
                params![id.to_vec(), exp],
            )
            .unwrap();
        }
        for (cidr, exp) in [
            ("1.0.0.0/8", Some(NOW - 1)),
            ("2.0.0.0/8", None),
            ("3.0.0.0/8", Some(NOW + 1)),
        ] {
            conn.execute(
                "INSERT INTO ip_blocks (cidr, scope, expires_at, created_at, created_by) \
                 VALUES (?1,'all',?2,0,'t')",
                params![cidr, exp],
            )
            .unwrap();
        }
        audit::append(
            conn,
            None,
            0,
            &AuditEntry {
                actor: "system",
                action: "keep",
                target: None,
                details: &serde_json::json!({}),
                ip: None,
            },
        )
        .unwrap();
    }

    fn count(conn: &Connection, t: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn prunes_by_age_in_chunks_and_keeps_audit() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        seed(&conn);
        let rep = prune(&conn, &RetentionConfig::default(), NOW, 2).unwrap();
        assert_eq!(rep.request_log, 5);
        assert_eq!(rep.usage_minute, 1);
        assert_eq!(rep.usage_hour, 1);
        assert_eq!(rep.tunnel_sessions, 1);
        assert_eq!(rep.admin_sessions, 1);
        assert_eq!(rep.ip_blocks, 1);
        // request_log: 5 rows at chunk 2 = 3 statements; the other tables one each (< chunk).
        assert_eq!(rep.chunks, 3 + 5);
        assert_eq!(count(&conn, "request_log"), 5);
        assert_eq!(count(&conn, "usage_minute"), 1);
        assert_eq!(count(&conn, "ip_blocks"), 2);
        assert_eq!(count(&conn, "audit_log"), 1);
        assert!(audit::verify_chain(&conn, None).unwrap().ok());
    }

    #[test]
    fn caps_request_log_rows() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        seed(&conn);
        let cfg = RetentionConfig {
            request_log_max_rows: 3,
            ..RetentionConfig::default()
        };
        let rep = prune(&conn, &cfg, NOW, 1000).unwrap();
        assert_eq!(rep.request_log, 7);
        assert_eq!(count(&conn, "request_log"), 3);
        let min_id: i64 = conn
            .query_row("SELECT MIN(id) FROM request_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(min_id, 8, "newest rows survive");
    }

    #[test]
    fn prune_on_empty_db_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        let rep = prune(&conn, &RetentionConfig::default(), NOW, 0).unwrap();
        assert_eq!(rep.request_log, 0);
    }
}
