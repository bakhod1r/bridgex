//! Console identities, sessions and the role permission map (ADMIN_PLAN sections 4, 7, 7a).
//!
//! Every write runs in its own `BEGIN IMMEDIATE` transaction, the same behaviour the event
//! writer uses, so audit rows appended here chain correctly with the writer's.

use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use super::audit::{self, AuditEntry, AuditKey};
use super::{Store, StoreError};
use crate::admin_web::perm::{Role, RolePerms};

const K_ROLE_PERMS: &str = "role_perms";

/// A stored session joined with its identity row.
#[derive(Debug, Clone)]
pub struct SessionRow {
    pub identity: String,
    pub csrf_sha256: Vec<u8>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub bound_ip: Option<String>,
    /// `None`: the identity row is gone (revoked).
    pub role: Option<Role>,
    pub display: Option<String>,
    /// The user must change their password before anything else (local login).
    pub must_change: bool,
}

/// Everything needed to start a session.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub ts: i64,
    pub identity: String,
    pub provider: String,
    pub display: Option<String>,
    /// Role for an identity seen for the first time; an existing row keeps its role.
    pub first_role: Role,
    pub id_sha256: [u8; 32],
    pub csrf_sha256: [u8; 32],
    pub expires_at: i64,
    pub bound_ip: Option<String>,
    /// Session may only change the password (local bootstrap or admin-issued password).
    pub must_change: bool,
    /// Truncated client address (see `store::truncate_ip`).
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// Session being replaced (rotation): deleted in the same transaction.
    pub rotate_from: Option<[u8; 32]>,
}

/// One audit row to append in its own transaction.
#[derive(Debug, Clone)]
pub struct AuditRow {
    pub ts: i64,
    pub actor: String,
    pub action: &'static str,
    pub target: Option<String>,
    pub details: serde_json::Value,
    pub ip: Option<String>,
}

pub(super) fn tx(conn: &mut Connection) -> Result<rusqlite::Transaction<'_>, StoreError> {
    Ok(conn.transaction_with_behavior(TransactionBehavior::Immediate)?)
}

pub(super) fn append(
    conn: &Connection,
    key: Option<&AuditKey>,
    r: &AuditRow,
) -> Result<(), StoreError> {
    audit::append(
        conn,
        key,
        r.ts,
        &AuditEntry {
            actor: &r.actor,
            action: r.action,
            target: r.target.as_deref(),
            details: &r.details,
            ip: r.ip.as_deref(),
        },
    )?;
    Ok(())
}

/// Appends an audit row.
pub fn audit_row(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    r: &AuditRow,
) -> Result<(), StoreError> {
    let t = tx(conn)?;
    append(&t, key, r)?;
    t.commit()?;
    Ok(())
}

/// Upserts the identity, rotates the old session out, stores the new one and audits `login`,
/// atomically. Returns the identity's role.
pub fn login(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    s: &NewSession,
    audit_actor: &str,
) -> Result<Role, StoreError> {
    let t = tx(conn)?;
    t.execute(
        "INSERT INTO admin_identities (identity, provider, display, role, created_at, updated_at) \
         VALUES (?1,?2,?3,?4,?5,?5) \
         ON CONFLICT(identity) DO UPDATE SET display = excluded.display, updated_at = excluded.updated_at",
        params![s.identity, s.provider, s.display, s.first_role.as_str(), s.ts],
    )?;
    let role: String = t.query_row(
        "SELECT role FROM admin_identities WHERE identity = ?1",
        [&s.identity],
        |r| r.get(0),
    )?;
    if let Some(old) = &s.rotate_from {
        t.execute(
            "DELETE FROM admin_sessions WHERE id_sha256 = ?1",
            [old.to_vec()],
        )?;
    }
    t.execute(
        "INSERT INTO admin_sessions \
         (id_sha256, identity, bound_ip, csrf_sha256, created_at, last_seen_at, expires_at, ip, user_agent, must_change) \
         VALUES (?1,?2,?3,?4,?5,?5,?6,?7,?8,?9)",
        params![
            s.id_sha256.to_vec(),
            s.identity,
            s.bound_ip,
            s.csrf_sha256.to_vec(),
            s.ts,
            s.expires_at,
            s.ip,
            s.user_agent,
            i64::from(s.must_change)
        ],
    )?;
    append(
        &t,
        key,
        &AuditRow {
            ts: s.ts,
            actor: audit_actor.to_owned(),
            action: "login",
            target: None,
            details: serde_json::json!({ "provider": s.provider, "login": s.display }),
            ip: s.ip.clone(),
        },
    )?;
    t.commit()?;
    Ok(Role::parse(&role).unwrap_or(Role::Viewer))
}

/// Session plus the role permission map, read together.
pub fn lookup(
    conn: &Connection,
    id_sha256: &[u8; 32],
) -> Result<Option<(SessionRow, RolePerms)>, StoreError> {
    let row = conn
        .query_row(
            "SELECT s.identity, s.csrf_sha256, s.created_at, s.last_seen_at, s.expires_at, \
             s.bound_ip, i.role, i.display, s.must_change \
             FROM admin_sessions s LEFT JOIN admin_identities i ON i.identity = s.identity \
             WHERE s.id_sha256 = ?1",
            [id_sha256.to_vec()],
            |r| {
                let role: Option<String> = r.get(6)?;
                Ok(SessionRow {
                    identity: r.get(0)?,
                    csrf_sha256: r.get(1)?,
                    created_at: r.get(2)?,
                    last_seen_at: r.get(3)?,
                    expires_at: r.get(4)?,
                    bound_ip: r.get(5)?,
                    role: role.as_deref().and_then(Role::parse),
                    display: r.get(7)?,
                    must_change: r.get::<_, i64>(8)? != 0,
                })
            },
        )
        .optional()?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some((row, role_perms(conn)?)))
}

/// The persisted role map (defaults when never changed).
pub fn role_perms(conn: &Connection) -> Result<RolePerms, StoreError> {
    let v: Option<String> = conn
        .query_row("SELECT v FROM meta WHERE k = ?1", [K_ROLE_PERMS], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(v.map_or_else(RolePerms::default, |v| RolePerms::from_json(&v)))
}

/// Permission keys before and after a role edit.
pub type PermChange = (Vec<&'static str>, Vec<&'static str>);

/// Stores a new permission set for `role` and audits `role.permission` (`{from,to}`) in the
/// same transaction. Returns `None` (nothing written, nothing audited) when the set is
/// unchanged, else `(from, to)` as permission keys.
pub fn set_role_permissions(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    (actor, ip): (&str, Option<&str>),
    role: Role,
    perms: &[crate::admin_web::perm::Permission],
    now: i64,
) -> Result<Option<PermChange>, StoreError> {
    let t = tx(conn)?;
    let mut map = role_perms(&t)?;
    let from = map.list(role);
    map.set(role, perms.iter().copied());
    let to = map.list(role);
    if from == to {
        return Ok(None);
    }
    t.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
        params![K_ROLE_PERMS, map.to_json()],
    )?;
    append(
        &t,
        key,
        &AuditRow {
            ts: now,
            actor: actor.to_owned(),
            action: "role.permission",
            target: Some(format!("role:{}", role.as_str())),
            details: serde_json::json!({ "from": from, "to": to }),
            ip: ip.map(str::to_owned),
        },
    )?;
    t.commit()?;
    Ok(Some((from, to)))
}

pub fn touch(conn: &Connection, id_sha256: &[u8; 32], now: i64) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE admin_sessions SET last_seen_at = ?2 WHERE id_sha256 = ?1",
        params![id_sha256.to_vec(), now],
    )?;
    Ok(())
}

/// Deletes one session and optionally audits it (`logout`, `session.expired`, ...), atomically.
/// Returns whether a row was deleted; the audit row is written only then.
pub fn end_session(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    id_sha256: &[u8; 32],
    audit_row: Option<&AuditRow>,
) -> Result<bool, StoreError> {
    let t = tx(conn)?;
    let n = t.execute(
        "DELETE FROM admin_sessions WHERE id_sha256 = ?1",
        [id_sha256.to_vec()],
    )?;
    if n == 1 {
        if let Some(r) = audit_row {
            append(&t, key, r)?;
        }
    }
    t.commit()?;
    Ok(n == 1)
}

/// Sets an identity's role (inserting the row if needed). `role` is `admin|member|viewer`
/// (the table's CHECK rejects anything else). Used by tests and later phases.
pub fn set_identity(
    conn: &mut Connection,
    identity: &str,
    provider: &str,
    display: Option<&str>,
    role: &str,
    now: i64,
) -> Result<(), StoreError> {
    let t = tx(conn)?;
    t.execute(
        "INSERT INTO admin_identities (identity, provider, display, role, created_at, updated_at) \
         VALUES (?1,?2,?3,?4,?5,?5) \
         ON CONFLICT(identity) DO UPDATE SET role = excluded.role, display = excluded.display, updated_at = excluded.updated_at",
        params![identity, provider, display, role, now],
    )?;
    t.commit()?;
    Ok(())
}

/// Inserts a ready-made session (tests, and local login in A4b).
pub fn insert_session(
    conn: &mut Connection,
    identity: &str,
    id_sha256: &[u8; 32],
    csrf_sha256: &[u8; 32],
    now: i64,
    expires_at: i64,
) -> Result<(), StoreError> {
    let t = tx(conn)?;
    t.execute(
        "INSERT INTO admin_sessions \
         (id_sha256, identity, bound_ip, csrf_sha256, created_at, last_seen_at, expires_at, ip, user_agent) \
         VALUES (?1,?2,NULL,?3,?4,?4,?5,NULL,NULL)",
        params![id_sha256.to_vec(), identity, csrf_sha256.to_vec(), now, expires_at],
    )?;
    t.commit()?;
    Ok(())
}

/// The console's single write connection plus the audit key.
#[derive(Clone)]
pub struct AdminDb {
    conn: Arc<Mutex<Connection>>,
    key: Option<AuditKey>,
}

impl AdminDb {
    pub fn new(store: &Store, key: Option<AuditKey>) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Arc::new(Mutex::new(store.writer_connection()?)),
            key,
        })
    }

    /// Runs `f` on the write connection on the blocking pool.
    pub async fn run<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, Option<&AuditKey>) -> Result<T, StoreError> + Send + 'static,
    {
        let (conn, key) = (Arc::clone(&self.conn), self.key.clone());
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut c, key.as_ref())
        })
        .await?
    }
}
