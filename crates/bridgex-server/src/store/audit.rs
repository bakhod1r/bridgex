//! Append-only audit log with a hash chain.
//!
//! Without `state.audit_key_file` the chain is plain SHA-256 (tamper-evident against accidents
//! only). With a key the row hash is HMAC-SHA256, so someone who can write `bridgex.db` but
//! does not hold the key cannot recompute the chain.
//!
//! Introducing a key on an existing log: rows below `audit_keyed_from_id` (recorded in `meta`,
//! the id of the first row appended after the key was first configured) keep verifying as plain
//! SHA-256; every row from that id on is HMAC. Once recorded, the boundary is itself
//! authenticated by a MAC and cannot be removed, and appending without the key is refused.
//!
//! Pruning (CLI only, never automatic) removes a prefix of the log and records a checkpoint in
//! `meta` (id and hash of the last removed row, MAC'd when keyed); verification then starts the
//! chain from that hash instead of the genesis value. See [`prune_before`].
//!
//! `meta` also holds the chain anchor (id and hash of the last row, MAC'd when keyed), updated
//! in the same transaction as every append, so deleting trailing rows is detected.

use std::fmt::Write as _;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::StoreError;
use crate::config::StateConfig;

/// `prev_hash` of the first row.
pub const GENESIS: [u8; 32] = [0; 32];

const K_ANCHOR_ID: &str = "audit_anchor_id";
const K_ANCHOR_HASH: &str = "audit_anchor_hash";
const K_ANCHOR_MAC: &str = "audit_anchor_mac";
const K_KEYED_FROM: &str = "audit_keyed_from_id";
const K_KEYED_MAC: &str = "audit_keyed_from_mac";
const K_PRUNE_ID: &str = "audit_prune_id";
const K_PRUNE_HASH: &str = "audit_prune_hash";
const K_PRUNE_MAC: &str = "audit_prune_mac";

/// Secret for the keyed audit chain (HMAC-SHA256).
#[derive(Clone)]
pub struct AuditKey {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditKey(<redacted>)")
    }
}

impl AuditKey {
    /// Shortest accepted key.
    pub const MIN_LEN: usize = 32;

    /// Builds a key from raw bytes (at least [`Self::MIN_LEN`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() < Self::MIN_LEN {
            return Err(StoreError::AuditKey(format!(
                "audit key must be at least {} bytes, got {}",
                Self::MIN_LEN,
                b.len()
            )));
        }
        Ok(Self { bytes: b.to_vec() })
    }

    /// Reads a key file. On unix the file must not be accessible to group or others (0600 or
    /// stricter). One trailing newline is ignored.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let err = |m: String| StoreError::AuditKey(format!("{}: {m}", path.display()));
        let meta = std::fs::metadata(path).map_err(|e| err(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(err(format!(
                    "mode {mode:03o} is too open, require 0600 or stricter"
                )));
            }
        }
        if !meta.is_file() {
            return Err(err("not a regular file".into()));
        }
        let mut raw = std::fs::read(path).map_err(|e| err(e.to_string()))?;
        if raw.last() == Some(&b'\n') {
            raw.pop();
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
        }
        Self::from_bytes(&raw).map_err(|e| err(e.to_string()))
    }

    /// Loads the key named by `state.audit_key_file`. Unset keeps the unkeyed chain and warns.
    pub fn from_config(state: &StateConfig) -> Result<Option<Self>, StoreError> {
        match &state.audit_key_file {
            Some(p) => Self::load(p).map(Some),
            None => {
                tracing::warn!(
                    "state.audit_key_file is unset: the audit hash chain is unkeyed and a \
                     database writer can forge it; set a 0600 key file of 32+ bytes"
                );
                Ok(None)
            }
        }
    }

    fn mac(&self, msg: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.bytes, msg)
    }
}

/// HMAC-SHA256 (RFC 2104).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// One audit entry to append. `details` must never contain secrets.
#[derive(Debug, Clone)]
pub struct AuditEntry<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub details: &'a serde_json::Value,
    pub ip: Option<&'a str>,
}

fn field(m: &mut Vec<u8>, v: Option<&str>) {
    match v {
        Some(s) => {
            m.push(1);
            m.extend_from_slice(&(s.len() as u64).to_le_bytes());
            m.extend_from_slice(s.as_bytes());
        }
        None => m.push(0),
    }
}

fn row_hash(key: Option<&AuditKey>, prev: &[u8], ts: i64, e: [Option<&str>; 5]) -> [u8; 32] {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(prev);
    m.extend_from_slice(&ts.to_le_bytes());
    for f in e {
        field(&mut m, f);
    }
    match key {
        Some(k) => k.mac(&m),
        None => Sha256::digest(&m).into(),
    }
}

fn anchor_mac(key: &AuditKey, id: i64, hash: &[u8]) -> [u8; 32] {
    let mut m = b"bridgex-audit-anchor".to_vec();
    m.extend_from_slice(&id.to_le_bytes());
    m.extend_from_slice(hash);
    key.mac(&m)
}

fn prune_mac(key: &AuditKey, id: i64, hash: &[u8]) -> [u8; 32] {
    let mut m = b"bridgex-audit-prune".to_vec();
    m.extend_from_slice(&id.to_le_bytes());
    m.extend_from_slice(hash);
    key.mac(&m)
}

fn boundary_mac(key: &AuditKey, id: i64) -> [u8; 32] {
    let mut m = b"bridgex-audit-keyed-from".to_vec();
    m.extend_from_slice(&id.to_le_bytes());
    key.mac(&m)
}

fn meta_get(conn: &Connection, k: &str) -> Result<Option<String>, StoreError> {
    Ok(conn
        .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
        .optional()?)
}

fn meta_set(conn: &Connection, k: &str, v: &str) -> Result<(), StoreError> {
    conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)", [k, v])?;
    Ok(())
}

fn keyed_from(conn: &Connection) -> Result<Option<i64>, StoreError> {
    Ok(meta_get(conn, K_KEYED_FROM)?.and_then(|v| v.parse().ok()))
}

fn tail(conn: &Connection) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Checkpoint left by [`prune_before`]: id and hash of the last removed row.
fn prune_checkpoint(conn: &Connection) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
    let id = meta_get(conn, K_PRUNE_ID)?.and_then(|v| v.parse().ok());
    let hash = meta_get(conn, K_PRUNE_HASH)?.and_then(|v| unhex(&v));
    Ok(id.zip(hash))
}

/// Where the chain continues from: the tail, else the prune checkpoint, else genesis.
fn chain_head(conn: &Connection) -> Result<(i64, Vec<u8>), StoreError> {
    if let Some(t) = tail(conn)? {
        return Ok(t);
    }
    Ok(prune_checkpoint(conn)?.unwrap_or((0, GENESIS.to_vec())))
}

/// Records the keyed-chain boundary (first row id that will be HMAC'd) if not yet recorded.
/// Called by [`append`] and by the writer at startup. No-op for an unkeyed chain.
pub fn introduce_key(conn: &Connection, key: Option<&AuditKey>) -> Result<(), StoreError> {
    let Some(key) = key else { return Ok(()) };
    if keyed_from(conn)?.is_some() {
        return Ok(());
    }
    let next: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM audit_log", [], |r| {
        r.get(0)
    })?;
    meta_set(conn, K_KEYED_FROM, &next.to_string())?;
    meta_set(conn, K_KEYED_MAC, &hex(&boundary_mac(key, next)))?;
    // Authenticate the current tail as the anchor from the moment the key is introduced.
    let (id, hash) = chain_head(conn)?;
    set_anchor(conn, Some(key), id, &hash)
}

fn set_anchor(
    conn: &Connection,
    key: Option<&AuditKey>,
    id: i64,
    hash: &[u8],
) -> Result<(), StoreError> {
    meta_set(conn, K_ANCHOR_ID, &id.to_string())?;
    meta_set(conn, K_ANCHOR_HASH, &hex(hash))?;
    match key {
        Some(k) => meta_set(conn, K_ANCHOR_MAC, &hex(&anchor_mac(k, id, hash))),
        None => {
            conn.execute("DELETE FROM meta WHERE k = ?1", [K_ANCHOR_MAC])?;
            Ok(())
        }
    }
}

/// Appends one entry chained to the previous row and moves the anchor. Call inside the
/// caller's transaction so the audit row and anchor commit atomically with the change they
/// record. Refuses an unkeyed append to a log that has been keyed (downgrade protection).
pub fn append(
    conn: &Connection,
    key: Option<&AuditKey>,
    ts: i64,
    e: &AuditEntry<'_>,
) -> Result<i64, StoreError> {
    if key.is_none() && keyed_from(conn)?.is_some() {
        return Err(StoreError::AuditKey(
            "audit log is keyed but no audit key is configured".into(),
        ));
    }
    introduce_key(conn, key)?;
    let prev: Vec<u8> = chain_head(conn)?.1;
    let details = e.details.to_string();
    let hash = row_hash(
        key,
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
    let id = conn.last_insert_rowid();
    set_anchor(conn, key, id, &hash)?;
    Ok(id)
}

/// Current chain anchor `(id, hash)` from `meta`, if present and well formed.
pub fn read_anchor(conn: &Connection) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
    let id = meta_get(conn, K_ANCHOR_ID)?.and_then(|v| v.parse().ok());
    let hash = meta_get(conn, K_ANCHOR_HASH)?.and_then(|v| unhex(&v));
    Ok(id.zip(hash))
}

/// The line shipped to the external log (`target = "audit_anchor"`) for an anchor.
pub fn anchor_log_line(id: i64, hash: &[u8]) -> String {
    format!("audit anchor id={id} hash={}", hex(hash))
}

/// Result of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub rows: u64,
    /// Id of the first row whose link or hash does not verify, or the first missing row when
    /// trailing rows were removed.
    pub first_bad: Option<i64>,
}

impl ChainReport {
    pub fn ok(&self) -> bool {
        self.first_bad.is_none()
    }
}

fn bad(rows: u64, id: i64) -> Result<ChainReport, StoreError> {
    Ok(ChainReport {
        rows,
        first_bad: Some(id),
    })
}

/// Re-computes every hash in id order, then compares the chain tail with the stored anchor.
/// `key` must be the configured audit key (or `None` when the chain was never keyed).
pub fn verify_chain(conn: &Connection, key: Option<&AuditKey>) -> Result<ChainReport, StoreError> {
    let boundary = keyed_from(conn)?;
    if let Some(key) = key {
        // With a key configured the boundary must exist and be authentic: removing it would
        // let an attacker re-hash the keyed rows as plain SHA-256.
        let mac_ok = boundary.zip(meta_get(conn, K_KEYED_MAC)?.and_then(|v| unhex(&v)));
        let ok = mac_ok.is_some_and(|(b, m)| bool::from(m.ct_eq(&boundary_mac(key, b)[..])));
        if !ok {
            return bad(0, boundary.unwrap_or(1));
        }
    } else if let Some(b) = boundary {
        return bad(0, b);
    }
    let (base_id, base_hash) = prune_checkpoint(conn)?.unwrap_or((0, GENESIS.to_vec()));
    if base_id > 0 {
        // A prune checkpoint replaces the genesis value; with a key it must be authentic.
        if let Some(key) = key {
            let m = meta_get(conn, K_PRUNE_MAC)?.and_then(|v| unhex(&v));
            if !m.is_some_and(|m| bool::from(m.ct_eq(&prune_mac(key, base_id, &base_hash)[..]))) {
                return bad(0, base_id);
            }
        }
    }
    let mut stmt = conn.prepare(
        "SELECT id, ts, actor, action, target, details, ip, prev_hash, hash \
         FROM audit_log ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut expected_prev = base_hash.clone();
    let mut count = 0u64;
    let mut last: (i64, Vec<u8>) = (base_id, base_hash);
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
        let row_key = if boundary.is_some_and(|b| id >= b) {
            key
        } else {
            None
        };
        let want = row_hash(
            row_key,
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
        if id <= base_id || prev != expected_prev || hash != want {
            return bad(count, id);
        }
        expected_prev.clone_from(&hash);
        last = (id, hash);
        count += 1;
    }
    let Some((aid, ahash)) = read_anchor(conn)? else {
        return bad(count, last.0 + 1);
    };
    if aid != last.0 {
        return bad(count, aid.min(last.0) + 1);
    }
    if ahash != last.1 {
        return bad(count, last.0);
    }
    if let Some(key) = key {
        let m = meta_get(conn, K_ANCHOR_MAC)?.and_then(|v| unhex(&v));
        if !m.is_some_and(|m| bool::from(m.ct_eq(&anchor_mac(key, aid, &ahash)[..]))) {
            return bad(count, last.0);
        }
    }
    Ok(ChainReport {
        rows: count,
        first_bad: None,
    })
}

/// What [`prune_before`] did (or, for a dry run, would do).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneOutcome {
    /// Rows removed (or that would be removed).
    pub rows: u64,
    /// Highest removed id; `None` when nothing is older than the cutoff.
    pub up_to_id: Option<i64>,
    pub dry_run: bool,
    /// Rows left after the prune, the `audit.pruned` row included.
    pub remaining: u64,
}

const NO_DELETE_TRIGGER: &str = "CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log \
     BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END";

/// Removes the leading run of audit rows older than `cutoff_ms` and keeps the chain verifiable.
/// The newest row is never removed.
///
/// The chain is verified first (a broken chain is refused, so a checkpoint never blesses
/// tampering). In one transaction the delete trigger is dropped, the prefix deleted, the trigger
/// recreated, a checkpoint (id and hash of the last removed row, MAC'd when keyed) stored in
/// `meta`, and an `audit.pruned` row appended; the chain is verified again before commit and the
/// whole change is rolled back if it does not pass. `dry_run` only counts.
pub fn prune_before(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    cutoff_ms: i64,
    now_ms: i64,
    actor: &str,
    dry_run: bool,
) -> Result<PruneOutcome, StoreError> {
    let rep = verify_chain(conn, key)?;
    if let Some(id) = rep.first_bad {
        return Err(StoreError::Invalid(format!(
            "audit chain does not verify (first bad id {id}); refusing to prune"
        )));
    }
    let t = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // Only a leading run counts, so the remaining rows stay one contiguous chain.
    let first_keep: Option<i64> = t.query_row(
        "SELECT MIN(id) FROM audit_log WHERE ts >= ?1",
        [cutoff_ms],
        |r| r.get(0),
    )?;
    let up_to: Option<i64> = match first_keep {
        Some(k) => Some(k - 1),
        // The newest row always stays: ids are not AUTOINCREMENT, so an emptied table would
        // hand out ids that collide with the checkpoint.
        None => t.query_row("SELECT MAX(id) - 1 FROM audit_log", [], |r| r.get(0))?,
    };
    let rows: i64 = match up_to {
        Some(u) => t.query_row("SELECT COUNT(*) FROM audit_log WHERE id <= ?1", [u], |r| {
            r.get(0)
        })?,
        None => 0,
    };
    let total: i64 = t.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
    let (Some(up_to), true) = (up_to, rows > 0) else {
        return Ok(PruneOutcome {
            rows: 0,
            up_to_id: None,
            dry_run,
            remaining: u64::try_from(total).unwrap_or(0),
        });
    };
    let rows_u = u64::try_from(rows).unwrap_or(0);
    if dry_run {
        return Ok(PruneOutcome {
            rows: rows_u,
            up_to_id: Some(up_to),
            dry_run,
            remaining: u64::try_from(total - rows).unwrap_or(0),
        });
    }
    let hash: Vec<u8> = t.query_row("SELECT hash FROM audit_log WHERE id = ?1", [up_to], |r| {
        r.get(0)
    })?;
    t.execute_batch("DROP TRIGGER audit_no_delete")?;
    t.execute("DELETE FROM audit_log WHERE id <= ?1", [up_to])?;
    t.execute_batch(NO_DELETE_TRIGGER)?;
    meta_set(&t, K_PRUNE_ID, &up_to.to_string())?;
    meta_set(&t, K_PRUNE_HASH, &hex(&hash))?;
    match key {
        Some(k) => meta_set(&t, K_PRUNE_MAC, &hex(&prune_mac(k, up_to, &hash)))?,
        None => {
            t.execute("DELETE FROM meta WHERE k = ?1", [K_PRUNE_MAC])?;
        }
    }
    let details = serde_json::json!({
        "rows": rows,
        "up_to_id": up_to,
        "cutoff": cutoff_ms,
    });
    append(
        &t,
        key,
        now_ms,
        &AuditEntry {
            actor,
            action: "audit.pruned",
            target: None,
            details: &details,
            ip: None,
        },
    )?;
    let after = verify_chain(&t, key)?;
    if let Some(id) = after.first_bad {
        return Err(StoreError::Invalid(format!(
            "audit chain would not verify after pruning (first bad id {id}); rolled back"
        )));
    }
    t.commit()?;
    Ok(PruneOutcome {
        rows: rows_u,
        up_to_id: Some(up_to),
        dry_run,
        remaining: after.rows,
    })
}

/// `bridgex-server prune-audit`: opens the database file `db` (which must already be at this
/// binary's schema version) and runs [`prune_before`] for rows older than `days` days as of
/// `now_ms`. Safe while the server runs (the write is one short immediate transaction).
pub fn prune_file(
    db: &Path,
    key: Option<&AuditKey>,
    days: u32,
    now_ms: i64,
    dry_run: bool,
) -> Result<PruneOutcome, StoreError> {
    if !db.is_file() {
        return Err(StoreError::Invalid(format!(
            "database {} does not exist",
            db.display()
        )));
    }
    let mut conn = Connection::open(db)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    let found: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let supported = super::schema_version();
    if found != supported {
        return Err(if found > supported {
            StoreError::NewerSchema { found, supported }
        } else {
            StoreError::Invalid(format!(
                "database schema version {found} is older than {supported}; start the server once to migrate it"
            ))
        });
    }
    let cutoff = now_ms.saturating_sub(i64::from(days).saturating_mul(86_400_000));
    prune_before(&mut conn, key, cutoff, now_ms, "cli:prune-audit", dry_run)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::store::Store;

    fn key(b: u8) -> AuditKey {
        AuditKey::from_bytes(&[b; 40]).unwrap()
    }

    fn add(conn: &Connection, k: Option<&AuditKey>, n: i64) {
        let d = json!({"n": n});
        append(
            conn,
            k,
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

    fn open(k: Option<&AuditKey>, rows: i64) -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        for n in 0..rows {
            add(&conn, k, n);
        }
        (dir, conn)
    }

    type RawRow = (
        i64,
        i64,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
    );

    /// Recomputes every row hash with `k`, as an attacker with DB write access.
    fn rehash(conn: &Connection, k: Option<&AuditKey>) {
        conn.execute_batch("DROP TRIGGER IF EXISTS audit_no_update")
            .unwrap();
        let rows: Vec<RawRow> = conn
            .prepare("SELECT id, ts, actor, action, target, details, ip FROM audit_log ORDER BY id")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut prev = GENESIS.to_vec();
        for (id, ts, a, ac, t, d, ip) in rows {
            let h = row_hash(
                k,
                &prev,
                ts,
                [Some(&a), Some(&ac), t.as_deref(), Some(&d), ip.as_deref()],
            )
            .to_vec();
            conn.execute(
                "UPDATE audit_log SET prev_hash = ?1, hash = ?2 WHERE id = ?3",
                params![prev, h, id],
            )
            .unwrap();
            prev = h;
        }
    }

    #[test]
    fn hmac_matches_rfc4231_vectors() {
        let k = [0x0b; 20];
        assert_eq!(
            hex(&hmac_sha256(&k, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Key longer than the block size is hashed first (RFC 4231 case 6).
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn append_only_and_chain_verifies() {
        let (_d, conn) = open(None, 5);
        let rep = verify_chain(&conn, None).unwrap();
        assert!(rep.ok());
        assert_eq!(rep.rows, 5);
        let upd = conn.execute("UPDATE audit_log SET actor = 'evil'", []);
        assert!(upd.unwrap_err().to_string().contains("append-only"));
        let del = conn.execute("DELETE FROM audit_log", []);
        assert!(del.unwrap_err().to_string().contains("append-only"));
    }

    #[test]
    fn empty_chain_is_ok() {
        let (_d, conn) = open(None, 0);
        assert_eq!(
            verify_chain(&conn, None).unwrap(),
            ChainReport {
                rows: 0,
                first_bad: None
            }
        );
        let k = key(1);
        introduce_key(&conn, Some(&k)).unwrap();
        assert!(verify_chain(&conn, Some(&k)).unwrap().ok());
    }

    #[test]
    fn detects_edit_with_trigger_dropped() {
        let (_d, conn) = open(None, 4);
        conn.execute_batch("DROP TRIGGER audit_no_update").unwrap();
        conn.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 3", [])
            .unwrap();
        let rep = verify_chain(&conn, None).unwrap();
        assert_eq!(rep.first_bad, Some(3));
        assert_eq!(rep.rows, 2);
        assert!(!rep.ok());
    }

    #[test]
    fn detects_broken_link() {
        let (_d, conn) = open(None, 3);
        conn.execute_batch("DROP TRIGGER audit_no_delete").unwrap();
        conn.execute("DELETE FROM audit_log WHERE id = 2", [])
            .unwrap();
        assert_eq!(verify_chain(&conn, None).unwrap().first_bad, Some(3));
    }

    #[test]
    fn truncating_last_row_fails_verify_unkeyed_and_keyed() {
        for k in [None, Some(key(7))] {
            let (_d, conn) = open(k.as_ref(), 4);
            assert!(verify_chain(&conn, k.as_ref()).unwrap().ok());
            conn.execute_batch("DROP TRIGGER audit_no_delete").unwrap();
            conn.execute("DELETE FROM audit_log WHERE id = 4", [])
                .unwrap();
            let rep = verify_chain(&conn, k.as_ref()).unwrap();
            assert_eq!(rep.first_bad, Some(4), "{k:?}");
            assert_eq!(rep.rows, 3);
            // Deleting everything is caught too.
            conn.execute("DELETE FROM audit_log", []).unwrap();
            assert_eq!(verify_chain(&conn, k.as_ref()).unwrap().first_bad, Some(1));
        }
    }

    #[test]
    fn rows_beyond_anchor_or_missing_anchor_fail() {
        let (_d, conn) = open(None, 3);
        conn.execute("UPDATE meta SET v = '2' WHERE k = 'audit_anchor_id'", [])
            .unwrap();
        assert_eq!(verify_chain(&conn, None).unwrap().first_bad, Some(3));
        conn.execute("UPDATE meta SET v = '3' WHERE k = 'audit_anchor_id'", [])
            .unwrap();
        conn.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'audit_anchor_hash'",
            [hex(&[9; 32])],
        )
        .unwrap();
        assert_eq!(verify_chain(&conn, None).unwrap().first_bad, Some(3));
        conn.execute("DELETE FROM meta WHERE k LIKE 'audit_anchor%'", [])
            .unwrap();
        assert_eq!(verify_chain(&conn, None).unwrap().first_bad, Some(4));
    }

    #[test]
    fn rewrite_without_key_fails_and_correct_key_verifies() {
        let k = key(3);
        let (_d, conn) = open(Some(&k), 4);
        assert!(verify_chain(&conn, Some(&k)).unwrap().ok());
        assert!(
            !verify_chain(&conn, Some(&key(4))).unwrap().ok(),
            "wrong key"
        );
        assert!(!verify_chain(&conn, None).unwrap().ok(), "key required");

        // Attacker edits row 2, recomputes the chain as plain SHA-256 (no key) and rewrites
        // the anchor and boundary metadata to match.
        conn.execute_batch("DROP TRIGGER audit_no_update").unwrap();
        conn.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 2", [])
            .unwrap();
        rehash(&conn, None);
        let (id, h) = tail(&conn).unwrap().unwrap();
        set_anchor(&conn, None, id, &h).unwrap();
        conn.execute("DELETE FROM meta WHERE k LIKE 'audit_keyed%'", [])
            .unwrap();
        assert!(!verify_chain(&conn, Some(&k)).unwrap().ok());

        // Edit only (no recompute) is caught by the right key as well.
        let (_d2, conn2) = open(Some(&k), 3);
        conn2.execute_batch("DROP TRIGGER audit_no_update").unwrap();
        conn2
            .execute("UPDATE audit_log SET actor = 'evil' WHERE id = 3", [])
            .unwrap();
        assert_eq!(verify_chain(&conn2, Some(&k)).unwrap().first_bad, Some(3));
    }

    #[test]
    fn forged_anchor_without_key_fails() {
        let k = key(5);
        let (_d, conn) = open(Some(&k), 3);
        conn.execute("DELETE FROM meta WHERE k = 'audit_anchor_mac'", [])
            .unwrap();
        assert!(!verify_chain(&conn, Some(&k)).unwrap().ok());
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('audit_anchor_mac', ?1)",
            [hex(&[1; 32])],
        )
        .unwrap();
        assert!(!verify_chain(&conn, Some(&k)).unwrap().ok());
    }

    #[test]
    fn key_introduced_on_existing_unkeyed_chain() {
        let (_d, conn) = open(None, 3);
        let k = key(6);
        for n in 3..6 {
            add(&conn, Some(&k), n);
        }
        assert_eq!(keyed_from(&conn).unwrap(), Some(4));
        let rep = verify_chain(&conn, Some(&k)).unwrap();
        assert!(rep.ok());
        assert_eq!(rep.rows, 6);
        // Downgrade: appending without the key is refused.
        let d = json!({});
        let err = append(
            &conn,
            None,
            9,
            &AuditEntry {
                actor: "a",
                action: "b",
                target: None,
                details: &d,
                ip: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("no audit key"));
        // Removing the boundary with the key supplied fails.
        conn.execute("DELETE FROM meta WHERE k LIKE 'audit_keyed%'", [])
            .unwrap();
        assert!(!verify_chain(&conn, Some(&k)).unwrap().ok());
    }

    #[test]
    fn prune_keeps_chain_valid_keyed_and_unkeyed() {
        for k in [None, Some(key(8))] {
            let (_d, mut conn) = open(k.as_ref(), 6);
            // ts of row n is n-1 (0..5): cutoff 3 removes ids 1..=3.
            let dry = prune_before(&mut conn, k.as_ref(), 3, 100, "cli:test", true).unwrap();
            assert_eq!((dry.rows, dry.up_to_id, dry.remaining), (3, Some(3), 3));
            assert_eq!(verify_chain(&conn, k.as_ref()).unwrap().rows, 6, "dry run");
            let out = prune_before(&mut conn, k.as_ref(), 3, 100, "cli:test", false).unwrap();
            assert_eq!((out.rows, out.up_to_id, out.remaining), (3, Some(3), 4));
            let rep = verify_chain(&conn, k.as_ref()).unwrap();
            assert!(rep.ok(), "{rep:?}");
            assert_eq!(rep.rows, 4);
            let last: String = conn
                .query_row(
                    "SELECT action FROM audit_log ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(last, "audit.pruned");
            // Still append-only, and appends keep chaining.
            assert!(conn.execute("DELETE FROM audit_log", []).is_err());
            add(&conn, k.as_ref(), 50);
            assert!(verify_chain(&conn, k.as_ref()).unwrap().ok());
            // Nothing older: no-op, no new row.
            let again = prune_before(&mut conn, k.as_ref(), 0, 200, "cli:test", false).unwrap();
            assert_eq!((again.rows, again.up_to_id), (0, None));
            // Prune everything older: the newest row stays, the pruned row chains after it.
            prune_before(&mut conn, k.as_ref(), i64::MAX, 300, "cli:test", false).unwrap();
            let rep = verify_chain(&conn, k.as_ref()).unwrap();
            assert!(rep.ok() && rep.rows == 2, "{rep:?}");
        }
    }

    #[test]
    fn prune_checkpoint_forgery_and_broken_chain_refused() {
        let k = key(9);
        let (_d, mut conn) = open(Some(&k), 5);
        prune_before(&mut conn, Some(&k), 2, 100, "cli:t", false).unwrap();
        assert!(verify_chain(&conn, Some(&k)).unwrap().ok());
        conn.execute("DELETE FROM meta WHERE k = 'audit_prune_mac'", [])
            .unwrap();
        assert!(!verify_chain(&conn, Some(&k)).unwrap().ok());
        // A tampered log is not blessed by pruning.
        let (_d2, mut c2) = open(None, 4);
        c2.execute_batch("DROP TRIGGER audit_no_update").unwrap();
        c2.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 2", [])
            .unwrap();
        let e = prune_before(&mut c2, None, 100, 1, "cli:t", false).unwrap_err();
        assert!(e.to_string().contains("refusing to prune"), "{e}");
    }

    #[test]
    fn anchor_log_helper_and_read_anchor() {
        assert_eq!(
            anchor_log_line(7, &[0xab, 0x01]),
            "audit anchor id=7 hash=ab01"
        );
        let (_d, conn) = open(None, 2);
        let (id, h) = read_anchor(&conn).unwrap().unwrap();
        assert_eq!(id, 2);
        assert_eq!(h, tail(&conn).unwrap().unwrap().1);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("abc"), None);
    }

    #[test]
    fn key_file_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        let mode = |m| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        std::fs::write(&p, [b'k'; 40]).unwrap();
        mode(0o644);
        let e = AuditKey::load(&p).unwrap_err().to_string();
        assert!(e.contains("too open"), "{e}");
        mode(0o640);
        assert!(AuditKey::load(&p).is_err());
        mode(0o600);
        assert!(AuditKey::load(&p).is_ok());
        mode(0o400);
        assert!(AuditKey::load(&p).is_ok());
        mode(0o600);
        std::fs::write(&p, format!("{}\r\n", "k".repeat(32))).unwrap();
        mode(0o600);
        assert!(AuditKey::load(&p).is_ok(), "newline trimmed to 32 bytes");
        std::fs::write(&p, "k".repeat(31)).unwrap();
        let e = AuditKey::load(&p).unwrap_err().to_string();
        assert!(e.contains("at least 32"), "{e}");
        assert!(AuditKey::load(&dir.path().join("missing")).is_err());
        assert!(AuditKey::load(dir.path()).is_err());
        assert_eq!(format!("{:?}", key(1)), "AuditKey(<redacted>)");
        // A key longer than the HMAC block size works.
        assert!(AuditKey::from_bytes(&[1; 100]).is_ok());
        let _ = hmac_sha256(&[1; 100], b"x");
    }

    #[test]
    fn from_config_unset_is_none_and_set_loads() {
        use std::os::unix::fs::PermissionsExt;
        let mut st: StateConfig = toml::from_str("dir = \"/x\"").unwrap();
        assert!(AuditKey::from_config(&st).unwrap().is_none());
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, [b'k'; 32]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        st.audit_key_file = Some(p);
        assert!(AuditKey::from_config(&st).unwrap().is_some());
    }
}
