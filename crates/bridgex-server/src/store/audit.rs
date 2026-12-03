//! Append-only audit log with a SHA-256 hash chain.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use super::StoreError;

/// `prev_hash` of the first row.
pub const GENESIS: [u8; 32] = [0; 32];

/// One audit entry to append. `details` must never contain secrets.
#[derive(Debug, Clone)]
pub struct AuditEntry<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub details: &'a serde_json::Value,
    pub ip: Option<&'a str>,
}

fn field(h: &mut Sha256, v: Option<&str>) {
    match v {
        Some(s) => {
            h.update([1]);
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        None => h.update([0]),
    }
}

fn row_hash(prev: &[u8], ts: i64, e: [Option<&str>; 5]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(ts.to_le_bytes());
    for f in e {
        field(&mut h, f);
    }
    h.finalize().into()
}

/// Appends one entry chained to the previous row. Call inside the caller's transaction so the
/// audit row commits atomically with the change it records.
pub fn append(conn: &Connection, ts: i64, e: &AuditEntry<'_>) -> Result<i64, StoreError> {
    let prev: Vec<u8> = conn
        .query_row(
            "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS.to_vec());
    let details = e.details.to_string();
    let hash = row_hash(
        &prev,
        ts,
        [
            Some(e.actor),
            Some(e.action),
            e.target,
            Some(&details),
            e.ip,
        ],
    );
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, details, ip, prev_hash, hash) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            ts,
            e.actor,
            e.action,
            e.target,
            details,
            e.ip,
            prev,
            hash.to_vec()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Result of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub rows: u64,
    /// Id of the first row whose link or hash does not verify.
    pub first_bad: Option<i64>,
}

impl ChainReport {
    pub fn ok(&self) -> bool {
        self.first_bad.is_none()
    }
}

/// Re-computes every hash in id order.
pub fn verify_chain(conn: &Connection) -> Result<ChainReport, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, actor, action, target, details, ip, prev_hash, hash \
         FROM audit_log ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut expected_prev = GENESIS.to_vec();
    let mut count = 0u64;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let ts: i64 = r.get(1)?;
        let actor: String = r.get(2)?;
        let action: String = r.get(3)?;
        let target: Option<String> = r.get(4)?;
        let details: String = r.get(5)?;
        let ip: Option<String> = r.get(6)?;
        let prev: Vec<u8> = r.get(7)?;
        let hash: Vec<u8> = r.get(8)?;
        let want = row_hash(
            &prev,
            ts,
            [
                Some(&actor),
                Some(&action),
                target.as_deref(),
                Some(&details),
                ip.as_deref(),
            ],
        );
        if prev != expected_prev || hash != want {
            return Ok(ChainReport {
                rows: count,
                first_bad: Some(id),
            });
        }
        expected_prev = hash;
        count += 1;
    }
    Ok(ChainReport {
        rows: count,
        first_bad: None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::store::Store;

    fn add(conn: &Connection, n: i64) {
        let d = json!({"n": n});
        append(
            conn,
            n,
            &AuditEntry {
                actor: "system",
                action: "test",
                target: if n % 2 == 0 { Some("user:x") } else { None },
                details: &d,
                ip: Some("1.2.3.0"),
            },
        )
        .unwrap();
    }

    #[test]
    fn append_only_and_chain_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let conn = store.writer_connection().unwrap();
        for n in 0..5 {
            add(&conn, n);
        }
        let rep = verify_chain(&conn).unwrap();
        assert!(rep.ok());
        assert_eq!(rep.rows, 5);
        let upd = conn.execute("UPDATE audit_log SET actor = 'evil'", []);
        assert!(upd.unwrap_err().to_string().contains("append-only"));
        let del = conn.execute("DELETE FROM audit_log", []);
        assert!(del.unwrap_err().to_string().contains("append-only"));
    }

    #[test]
    fn empty_chain_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        assert_eq!(
            verify_chain(&conn).unwrap(),
            ChainReport {
                rows: 0,
                first_bad: None
            }
        );
    }

    #[test]
    fn detects_edit_with_trigger_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        for n in 0..4 {
            add(&conn, n);
        }
        conn.execute_batch("DROP TRIGGER audit_no_update").unwrap();
        conn.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 3", [])
            .unwrap();
        let rep = verify_chain(&conn).unwrap();
        assert_eq!(rep.first_bad, Some(3));
        assert_eq!(rep.rows, 2);
        assert!(!rep.ok());
    }

    #[test]
    fn detects_broken_link() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        for n in 0..3 {
            add(&conn, n);
        }
        conn.execute_batch("DROP TRIGGER audit_no_delete").unwrap();
        conn.execute("DELETE FROM audit_log WHERE id = 2", [])
            .unwrap();
        assert_eq!(verify_chain(&conn).unwrap().first_bad, Some(3));
    }
}
