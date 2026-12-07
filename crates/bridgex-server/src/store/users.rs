//! Registered users, panel tokens, IP blocks and reserved names (ADMIN_PLAN sections 4, 6, 7a).
//!
//! Every mutation runs in one `BEGIN IMMEDIATE` transaction together with its audit row, so a
//! change and its audit entry are atomic and chain correctly with the event writer's rows. The
//! `load_*` readers feed the in-memory snapshots in `gate.rs`.

use std::collections::HashMap;

use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use super::admin::{append, tx, AuditRow};
use super::audit::AuditKey;
use super::StoreError;
use crate::admin_web::perm::Role;
use crate::cidr::Cidr;

/// Panel token prefix; routes a token to `DbTokenAuth` and makes leaked tokens greppable.
pub const TOKEN_PREFIX: &str = "bx_";
/// Characters of the secret kept (after `bx_`) to identify a token in the UI.
const TOKEN_ID_CHARS: usize = 6;
const MAX_LABEL: usize = 100;
const MAX_REASON: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Pending,
    Active,
    Blocked,
    Suspended,
    Rejected,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Blocked => "blocked",
            Self::Suspended => "suspended",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "active" => Self::Active,
            "blocked" => Self::Blocked,
            "suspended" => Self::Suspended,
            "rejected" => Self::Rejected,
            _ => return None,
        })
    }
}

/// Where an IP block applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockScope {
    Public,
    Control,
    All,
}

impl BlockScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Control => "control",
            Self::All => "all",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "public" => Self::Public,
            "control" => Self::Control,
            "all" => Self::All,
            _ => return None,
        })
    }

    /// Whether a block with this scope applies to traffic of kind `want` (`Public`/`Control`).
    pub fn covers(self, want: Self) -> bool {
        self == Self::All || self == want
    }
}

/// Per-user quotas; `None` means "server default" (or off for `requests_per_min`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LimitsPatch {
    pub max_tunnels: Option<i64>,
    pub max_conns_per_tunnel: Option<i64>,
    pub requests_per_min: Option<i64>,
    pub bytes_per_day: Option<i64>,
    pub reserved_only: bool,
}

/// One `users` row as the gate needs it.
#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: i64,
    pub user_key: String,
    pub status: UserStatus,
    pub source_file: bool,
    pub suspended_until: Option<i64>,
    pub limits: LimitsPatch,
}

/// A live (not revoked) panel token's lookup data.
#[derive(Debug, Clone)]
pub struct TokenRow {
    pub id: i64,
    pub sha256: [u8; 32],
    pub user_key: String,
}

/// An IP block as loaded for the snapshot.
#[derive(Debug, Clone)]
pub struct BlockRow {
    pub id: i64,
    pub cidr: Cidr,
    pub scope: BlockScope,
    pub expires_at: Option<i64>,
}

/// Result of creating a token. `plaintext` is shown exactly once and never stored.
pub struct NewToken {
    pub id: i64,
    pub plaintext: String,
    pub prefix: String,
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewToken")
            .field("id", &self.id)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

pub fn sha256_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn row(
    actor: &str,
    ts: i64,
    action: &'static str,
    target: String,
    details: serde_json::Value,
) -> AuditRow {
    AuditRow {
        ts,
        actor: actor.to_owned(),
        action,
        target: Some(target),
        details,
        ip: None,
    }
}

fn user_id_status(
    t: &rusqlite::Transaction<'_>,
    user_key: &str,
) -> Result<(i64, UserStatus), StoreError> {
    let r: Option<(i64, String)> = t
        .query_row(
            "SELECT id, status FROM users WHERE user_key = ?1",
            [user_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (id, st) = r.ok_or_else(|| StoreError::NotFound(format!("user {user_key}")))?;
    let st = UserStatus::parse(&st).ok_or_else(|| StoreError::Invalid("bad status".into()))?;
    Ok((id, st))
}

fn trim_reason(reason: Option<&str>) -> Result<Option<String>, StoreError> {
    match reason.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) if r.len() > MAX_REASON => Err(StoreError::Invalid("reason too long".into())),
        other => Ok(other.map(str::to_owned)),
    }
}

/// Moves a user between statuses atomically: the current status must be one of `from`.
#[allow(clippy::too_many_arguments)]
fn transition(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    from: &[UserStatus],
    to: UserStatus,
    reason: Option<&str>,
    action: &'static str,
) -> Result<UserStatus, StoreError> {
    let reason = trim_reason(reason)?;
    let t = tx(conn)?;
    let (id, cur) = user_id_status(&t, user_key)?;
    if !from.contains(&cur) {
        return Err(StoreError::Conflict(format!(
            "user {user_key} is {}; cannot go to {}",
            cur.as_str(),
            to.as_str()
        )));
    }
    if to == UserStatus::Active {
        t.execute(
            "UPDATE users SET status='active', status_reason=?2, suspended_until=NULL, \
             approved_at=?3, approved_by=?4 WHERE id=?1",
            params![id, reason, ts, actor],
        )?;
    } else {
        t.execute(
            "UPDATE users SET status=?2, status_reason=?3 WHERE id=?1",
            params![id, to.as_str(), reason],
        )?;
    }
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            action,
            format!("user:{user_key}"),
            serde_json::json!({ "from": cur.as_str(), "to": to.as_str(), "reason": reason }),
        ),
    )?;
    t.commit()?;
    Ok(cur)
}

/// Creates a user in the given status (`POST /users`, tests). `user_key` is
/// `<provider>:<subject>` with provider `github`, `google`, `local` or `token`; `file` ids come
/// only from tokens.toml.
pub fn create_user(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    status: UserStatus,
    role: Role,
) -> Result<i64, StoreError> {
    let t = tx(conn)?;
    let id = create_user_in(&t, key, actor, ts, user_key, status, role)?;
    t.commit()?;
    Ok(id)
}

/// [`create_user`] inside the caller's transaction (which also commits it).
pub(super) fn create_user_in(
    t: &Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    status: UserStatus,
    role: Role,
) -> Result<i64, StoreError> {
    let (provider, subject) = user_key
        .split_once(':')
        .filter(|(p, s)| !p.is_empty() && !s.is_empty() && s.len() <= 200)
        .ok_or_else(|| StoreError::Invalid("user key must be <provider>:<subject>".into()))?;
    if !matches!(provider, "github" | "google" | "local" | "token") {
        return Err(StoreError::Invalid(format!(
            "unknown provider {provider:?}"
        )));
    }
    let (approved_at, approved_by) = if status == UserStatus::Active {
        (Some(ts), Some(actor))
    } else {
        (None, None)
    };
    let n = t.execute(
        "INSERT OR IGNORE INTO users (user_key, provider, subject, display_name, role, source, \
         status, created_at, approved_at, approved_by) VALUES (?1,?2,?3,?3,?4,'db',?5,?6,?7,?8)",
        params![
            user_key,
            provider,
            subject,
            role.as_str(),
            status.as_str(),
            ts,
            approved_at,
            approved_by
        ],
    )?;
    if n == 0 {
        return Err(StoreError::Conflict(format!("user {user_key} exists")));
    }
    let id = t.last_insert_rowid();
    append(
        t,
        key,
        &row(
            actor,
            ts,
            "user.create",
            format!("user:{user_key}"),
            serde_json::json!({ "status": status.as_str(), "role": role.as_str() }),
        ),
    )?;
    Ok(id)
}

/// `pending` or `rejected` to `active`.
pub fn approve(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
) -> Result<(), StoreError> {
    transition(
        conn,
        key,
        actor,
        ts,
        user_key,
        &[UserStatus::Pending, UserStatus::Rejected],
        UserStatus::Active,
        None,
        "user.approve",
    )
    .map(drop)
}

/// `pending` to `rejected`.
pub fn reject(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    reason: Option<&str>,
) -> Result<(), StoreError> {
    transition(
        conn,
        key,
        actor,
        ts,
        user_key,
        &[UserStatus::Pending],
        UserStatus::Rejected,
        reason,
        "user.reject",
    )
    .map(drop)
}

/// `rejected` back to `pending`.
pub fn reconsider(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
) -> Result<(), StoreError> {
    transition(
        conn,
        key,
        actor,
        ts,
        user_key,
        &[UserStatus::Rejected],
        UserStatus::Pending,
        None,
        "user.reconsider",
    )
    .map(drop)
}

/// Any non-blocked status to `blocked`. Returns the previous status.
pub fn block(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    reason: Option<&str>,
) -> Result<UserStatus, StoreError> {
    transition(
        conn,
        key,
        actor,
        ts,
        user_key,
        &[
            UserStatus::Pending,
            UserStatus::Active,
            UserStatus::Suspended,
            UserStatus::Rejected,
        ],
        UserStatus::Blocked,
        reason,
        "user.block",
    )
}

/// What [`suspend_by_rule`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspension {
    /// The user is now suspended.
    Done,
    /// No `users` row (e.g. a tokens.toml user that never registered).
    NoUser,
    /// Admins are never suspended automatically.
    Admin,
    /// Already suspended (not yet expired), blocked, pending or rejected: nothing to do.
    NotActive(UserStatus),
}

/// Suspends an active user until `until` (`None`: until an admin lifts it) and audits
/// `user.suspend`, atomically. Idempotent: anything but an active user (or one whose earlier
/// suspension ran out) is left alone. Admins are refused.
pub fn suspend_by_rule(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    until: Option<i64>,
    details: serde_json::Value,
) -> Result<Suspension, StoreError> {
    let t = tx(conn)?;
    let r: Option<(i64, String, String, Option<i64>)> = t
        .query_row(
            "SELECT id, status, role, suspended_until FROM users WHERE user_key = ?1",
            [user_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((id, status, role, was_until)) = r else {
        return Ok(Suspension::NoUser);
    };
    if role == "admin" {
        return Ok(Suspension::Admin);
    }
    let cur = UserStatus::parse(&status).ok_or_else(|| StoreError::Invalid("bad status".into()))?;
    let lapsed = cur == UserStatus::Suspended && was_until.is_some_and(|u| u <= ts);
    if cur != UserStatus::Active && !lapsed {
        return Ok(Suspension::NotActive(cur));
    }
    t.execute(
        "UPDATE users SET status='suspended', suspended_until=?2, status_reason=?3 WHERE id=?1",
        params![id, until, "abuse rule"],
    )?;
    let mut d = details;
    d["from"] = serde_json::json!(status);
    d["to"] = serde_json::json!("suspended");
    d["until"] = serde_json::json!(until);
    append(
        &t,
        key,
        &row(actor, ts, "user.suspend", format!("user:{user_key}"), d),
    )?;
    t.commit()?;
    Ok(Suspension::Done)
}

/// `blocked` or `suspended` to `active`.
pub fn unblock(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
) -> Result<(), StoreError> {
    transition(
        conn,
        key,
        actor,
        ts,
        user_key,
        &[UserStatus::Blocked, UserStatus::Suspended],
        UserStatus::Active,
        None,
        "user.unblock",
    )
    .map(drop)
}

/// Sets the console role. Also updates the matching console identity (when one exists) and
/// drops its sessions, so the new role applies at once.
pub fn set_role(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    role: Role,
) -> Result<(), StoreError> {
    let t = tx(conn)?;
    let (id, _) = user_id_status(&t, user_key)?;
    let from: String = t.query_row("SELECT role FROM users WHERE id=?1", [id], |r| r.get(0))?;
    t.execute(
        "UPDATE users SET role=?2 WHERE id=?1",
        params![id, role.as_str()],
    )?;
    t.execute(
        "UPDATE admin_identities SET role=?2, updated_at=?3 WHERE identity=?1",
        params![user_key, role.as_str(), ts],
    )?;
    t.execute("DELETE FROM admin_sessions WHERE identity=?1", [user_key])?;
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "role.change",
            format!("user:{user_key}"),
            serde_json::json!({ "from": from, "to": role.as_str() }),
        ),
    )?;
    t.commit()?;
    Ok(())
}

/// Replaces a user's quotas.
pub fn set_limits(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    l: &LimitsPatch,
) -> Result<(), StoreError> {
    for (name, v) in [
        ("max_tunnels", l.max_tunnels),
        ("max_conns_per_tunnel", l.max_conns_per_tunnel),
        ("requests_per_min", l.requests_per_min),
        ("bytes_per_day", l.bytes_per_day),
    ] {
        if v.is_some_and(|v| v < 0) {
            return Err(StoreError::Invalid(format!("{name} must be >= 0")));
        }
    }
    let t = tx(conn)?;
    let (id, _) = user_id_status(&t, user_key)?;
    t.execute(
        "UPDATE users SET max_tunnels=?2, max_conns_per_tunnel=?3, requests_per_min=?4, \
         bytes_per_day=?5, reserved_only=?6 WHERE id=?1",
        params![
            id,
            l.max_tunnels,
            l.max_conns_per_tunnel,
            l.requests_per_min,
            l.bytes_per_day,
            l.reserved_only
        ],
    )?;
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "user.limits",
            format!("user:{user_key}"),
            serde_json::json!({
                "max_tunnels": l.max_tunnels,
                "max_conns_per_tunnel": l.max_conns_per_tunnel,
                "requests_per_min": l.requests_per_min,
                "bytes_per_day": l.bytes_per_day,
                "reserved_only": l.reserved_only,
            }),
        ),
    )?;
    t.commit()?;
    Ok(())
}

/// Creates a panel token for `user_key`. The returned plaintext is the only copy; the audit row
/// and the database hold the SHA-256 and a short identifying prefix only.
pub fn create_token(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    user_key: &str,
    label: &str,
) -> Result<NewToken, StoreError> {
    let label = label.trim();
    if label.is_empty() || label.len() > MAX_LABEL {
        return Err(StoreError::Invalid(
            "label must be 1..=100 characters".into(),
        ));
    }
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    let secret = hex::encode(raw);
    let plaintext = format!("{TOKEN_PREFIX}{secret}");
    let prefix = secret[..TOKEN_ID_CHARS].to_owned();
    let t = tx(conn)?;
    let (user_id, _) = user_id_status(&t, user_key)?;
    t.execute(
        "INSERT INTO api_tokens (user_id, label, token_sha256, prefix, created_at, created_by) \
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            user_id,
            label,
            sha256_token(&plaintext).to_vec(),
            prefix,
            ts,
            actor
        ],
    )?;
    let id = t.last_insert_rowid();
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "token.create",
            format!("user:{user_key}"),
            serde_json::json!({ "token_id": id, "label": label, "prefix": prefix }),
        ),
    )?;
    t.commit()?;
    Ok(NewToken {
        id,
        plaintext,
        prefix,
    })
}

/// Revokes a token; `Ok(false)` when it does not exist or was already revoked.
pub fn revoke_token(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    token_id: i64,
) -> Result<bool, StoreError> {
    let t = tx(conn)?;
    let owner: Option<String> = t
        .query_row(
            "SELECT u.user_key FROM api_tokens a JOIN users u ON u.id = a.user_id \
             WHERE a.id = ?1 AND a.revoked_at IS NULL",
            [token_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(owner) = owner else { return Ok(false) };
    t.execute(
        "UPDATE api_tokens SET revoked_at = ?2 WHERE id = ?1",
        params![token_id, ts],
    )?;
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "token.revoke",
            format!("user:{owner}"),
            serde_json::json!({ "token_id": token_id }),
        ),
    )?;
    t.commit()?;
    Ok(true)
}

/// Adds a block. `cidr` must parse (bare address = single host). Returns the row id.
#[allow(clippy::too_many_arguments)]
pub fn add_ip_block(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    cidr: &str,
    scope: BlockScope,
    reason: Option<&str>,
    expires_at: Option<i64>,
) -> Result<i64, StoreError> {
    let cidr = cidr.trim();
    cidr.parse::<Cidr>()
        .map_err(|e| StoreError::Invalid(e.to_string()))?;
    let reason = trim_reason(reason)?;
    let t = tx(conn)?;
    let n = t.execute(
        "INSERT OR IGNORE INTO ip_blocks (cidr, scope, reason, expires_at, created_at, created_by) \
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![cidr, scope.as_str(), reason, expires_at, ts, actor],
    )?;
    if n == 0 {
        return Err(StoreError::Conflict(format!("{cidr} is already blocked")));
    }
    let id = t.last_insert_rowid();
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "ip.block",
            format!("ip:{cidr}"),
            serde_json::json!({ "scope": scope.as_str(), "reason": reason, "expires_at": expires_at }),
        ),
    )?;
    t.commit()?;
    Ok(id)
}

/// Removes a block by id; `Ok(false)` when absent.
pub fn remove_ip_block(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    id: i64,
) -> Result<bool, StoreError> {
    let t = tx(conn)?;
    let cidr: Option<String> = t
        .query_row("SELECT cidr FROM ip_blocks WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(cidr) = cidr else { return Ok(false) };
    t.execute("DELETE FROM ip_blocks WHERE id = ?1", [id])?;
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "ip.unblock",
            format!("ip:{cidr}"),
            serde_json::json!({}),
        ),
    )?;
    t.commit()?;
    Ok(true)
}

/// Reserves subdomain `name` (3..=63 chars, built-in reserved words refused) for `user_key`.
pub fn add_reserved(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    name: &str,
    user_key: &str,
) -> Result<(), StoreError> {
    let name = name.trim().to_ascii_lowercase();
    bridgex_proto::validate_subdomain(&name).map_err(|e| StoreError::Invalid(e.to_string()))?;
    let t = tx(conn)?;
    let (id, _) = user_id_status(&t, user_key)?;
    let n = t.execute(
        "INSERT OR IGNORE INTO reserved_subdomains (name, user_id, created_at, created_by) \
         VALUES (?1,?2,?3,?4)",
        params![name, id, ts, actor],
    )?;
    if n == 0 {
        return Err(StoreError::Conflict(format!("{name} is already reserved")));
    }
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "reserved.add",
            format!("name:{name}"),
            serde_json::json!({ "user": user_key }),
        ),
    )?;
    t.commit()?;
    Ok(())
}

/// Frees a reserved name; `Ok(false)` when it was not reserved.
pub fn remove_reserved(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    ts: i64,
    name: &str,
) -> Result<bool, StoreError> {
    let name = name.trim().to_ascii_lowercase();
    let t = tx(conn)?;
    let n = t.execute("DELETE FROM reserved_subdomains WHERE name = ?1", [&name])?;
    if n == 0 {
        return Ok(false);
    }
    append(
        &t,
        key,
        &row(
            actor,
            ts,
            "reserved.remove",
            format!("name:{name}"),
            serde_json::json!({}),
        ),
    )?;
    t.commit()?;
    Ok(true)
}

/// Every user (a few thousand rows at most).
pub fn load_users(conn: &Connection) -> Result<Vec<UserRow>, StoreError> {
    let mut s = conn.prepare(
        "SELECT id, user_key, status, source, suspended_until, max_tunnels, max_conns_per_tunnel, \
         requests_per_min, bytes_per_day, reserved_only FROM users",
    )?;
    let rows = s.query_map([], |r| {
        let status: String = r.get(2)?;
        let source: String = r.get(3)?;
        Ok(UserRow {
            id: r.get(0)?,
            user_key: r.get(1)?,
            status: UserStatus::parse(&status).unwrap_or(UserStatus::Blocked),
            source_file: source == "file",
            suspended_until: r.get(4)?,
            limits: LimitsPatch {
                max_tunnels: r.get(5)?,
                max_conns_per_tunnel: r.get(6)?,
                requests_per_min: r.get(7)?,
                bytes_per_day: r.get(8)?,
                reserved_only: r.get::<_, i64>(9)? != 0,
            },
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Live panel tokens with their owner.
pub fn load_tokens(conn: &Connection) -> Result<Vec<TokenRow>, StoreError> {
    let mut s = conn.prepare(
        "SELECT a.id, a.token_sha256, u.user_key FROM api_tokens a \
         JOIN users u ON u.id = a.user_id WHERE a.revoked_at IS NULL",
    )?;
    let rows = s.query_map([], |r| {
        let h: Vec<u8> = r.get(1)?;
        Ok((r.get::<_, i64>(0)?, h, r.get::<_, String>(2)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (id, h, user_key) = r?;
        if let Ok(sha256) = <[u8; 32]>::try_from(h.as_slice()) {
            out.push(TokenRow {
                id,
                sha256,
                user_key,
            });
        }
    }
    Ok(out)
}

/// Every IP block (expiry is applied at lookup time).
pub fn load_ip_blocks(conn: &Connection) -> Result<Vec<BlockRow>, StoreError> {
    let mut s = conn.prepare("SELECT id, cidr, scope, expires_at FROM ip_blocks")?;
    let rows = s.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<i64>>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (id, cidr, scope, expires_at) = r?;
        if let (Ok(cidr), Some(scope)) = (cidr.parse::<Cidr>(), BlockScope::parse(&scope)) {
            out.push(BlockRow {
                id,
                cidr,
                scope,
                expires_at,
            });
        }
    }
    Ok(out)
}

/// Reserved subdomain label to owning `user_key`.
pub fn load_reserved(conn: &Connection) -> Result<HashMap<String, String>, StoreError> {
    let mut s = conn.prepare(
        "SELECT r.name, u.user_key FROM reserved_subdomains r JOIN users u ON u.id = r.user_id",
    )?;
    let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::audit::verify_chain;
    use crate::store::Store;

    fn db() -> (tempfile::TempDir, Connection) {
        let d = tempfile::tempdir().unwrap();
        let c = Store::open(d.path()).unwrap().writer_connection().unwrap();
        (d, c)
    }

    fn mk(c: &mut Connection, k: &str, st: UserStatus) {
        create_user(c, None, "admin:local:root", 1, k, st, Role::Viewer).unwrap();
    }

    fn actions(c: &Connection) -> Vec<String> {
        let mut s = c
            .prepare("SELECT action FROM audit_log ORDER BY id")
            .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn status(c: &Connection, k: &str) -> String {
        c.query_row("SELECT status FROM users WHERE user_key=?1", [k], |r| {
            r.get(0)
        })
        .unwrap()
    }

    #[test]
    fn lifecycle_transitions_audit_and_reject_bad_moves() {
        let (_d, mut c) = db();
        mk(&mut c, "github:bob", UserStatus::Pending);
        assert!(matches!(
            unblock(&mut c, None, "a", 2, "github:bob"),
            Err(StoreError::Conflict(_))
        ));
        reject(&mut c, None, "a", 2, "github:bob", Some("spam")).unwrap();
        assert_eq!(status(&c, "github:bob"), "rejected");
        reconsider(&mut c, None, "a", 3, "github:bob").unwrap();
        approve(&mut c, None, "admin:github:root", 4, "github:bob").unwrap();
        let (st, by): (String, String) = c
            .query_row(
                "SELECT status, approved_by FROM users WHERE user_key='github:bob'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((st.as_str(), by.as_str()), ("active", "admin:github:root"));
        assert!(matches!(
            approve(&mut c, None, "a", 5, "github:bob"),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(
            block(&mut c, None, "a", 6, "github:bob", Some("abuse")).unwrap(),
            UserStatus::Active
        );
        assert!(matches!(
            approve(&mut c, None, "a", 7, "github:bob"),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            block(&mut c, None, "a", 7, "github:bob", None),
            Err(StoreError::Conflict(_))
        ));
        unblock(&mut c, None, "a", 8, "github:bob").unwrap();
        assert_eq!(status(&c, "github:bob"), "active");
        assert!(matches!(
            approve(&mut c, None, "a", 9, "github:nobody"),
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(
            actions(&c),
            [
                "user.create",
                "user.reject",
                "user.reconsider",
                "user.approve",
                "user.block",
                "user.unblock"
            ]
        );
        assert!(verify_chain(&c, None).unwrap().ok());
    }

    #[test]
    fn create_user_validates_key_and_provider() {
        let (_d, mut c) = db();
        for bad in ["alice", "file:x", "evil:x", ":x", "github:"] {
            assert!(
                create_user(&mut c, None, "a", 1, bad, UserStatus::Active, Role::Viewer).is_err(),
                "{bad}"
            );
        }
        mk(&mut c, "token:ci", UserStatus::Active);
        assert!(matches!(
            create_user(
                &mut c,
                None,
                "a",
                1,
                "token:ci",
                UserStatus::Active,
                Role::Viewer
            ),
            Err(StoreError::Conflict(_))
        ));
    }

    #[test]
    fn set_role_and_limits_persist_and_audit() {
        let (_d, mut c) = db();
        mk(&mut c, "github:bob", UserStatus::Active);
        c.execute(
            "INSERT INTO admin_identities (identity, provider, display, role, created_at, updated_at) \
             VALUES ('github:bob','github','bob','viewer',1,1)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO admin_sessions (id_sha256, identity, csrf_sha256, created_at, last_seen_at, expires_at) \
             VALUES (x'01','github:bob',x'02',1,1,9)",
            [],
        )
        .unwrap();
        set_role(&mut c, None, "a", 2, "github:bob", Role::Member).unwrap();
        let r: String = c
            .query_row(
                "SELECT role FROM users WHERE user_key='github:bob'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(r, "member");
        let sessions: i64 = c
            .query_row("SELECT COUNT(*) FROM admin_sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sessions, 0, "role change drops sessions");
        let lim = LimitsPatch {
            max_tunnels: Some(5),
            requests_per_min: Some(60),
            reserved_only: true,
            ..LimitsPatch::default()
        };
        set_limits(&mut c, None, "a", 3, "github:bob", &lim).unwrap();
        let u = load_users(&c).unwrap();
        assert_eq!(u[0].limits, lim);
        assert!(set_limits(
            &mut c,
            None,
            "a",
            4,
            "github:bob",
            &LimitsPatch {
                max_tunnels: Some(-1),
                ..LimitsPatch::default()
            }
        )
        .is_err());
        assert!(matches!(
            set_role(&mut c, None, "a", 5, "github:zzz", Role::Admin),
            Err(StoreError::NotFound(_))
        ));
        assert!(verify_chain(&c, None).unwrap().ok());
    }

    #[test]
    fn tokens_are_hashed_shown_once_and_revocable() {
        let (_d, mut c) = db();
        mk(&mut c, "token:ci", UserStatus::Active);
        let t = create_token(&mut c, None, "a", 2, "token:ci", "deploy").unwrap();
        assert!(t.plaintext.starts_with("bx_") && t.plaintext.len() == 3 + 48);
        assert_eq!(t.prefix, &t.plaintext[3..9]);
        let stored: Vec<u8> = c
            .query_row("SELECT token_sha256 FROM api_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, sha256_token(&t.plaintext).to_vec());
        let (label, prefix): (String, String) = c
            .query_row("SELECT label, prefix FROM api_tokens", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert!(!t.plaintext.contains(&label) && !label.contains(&t.plaintext[3..]));
        assert_eq!(prefix, t.prefix);
        let audit: String = c
            .query_row("SELECT group_concat(details) FROM audit_log", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(!audit.contains(&t.plaintext[3..]) && audit.contains(&t.prefix));
        assert_eq!(load_tokens(&c).unwrap().len(), 1);
        assert!(revoke_token(&mut c, None, "a", 3, t.id).unwrap());
        assert!(!revoke_token(&mut c, None, "a", 4, t.id).unwrap());
        assert!(load_tokens(&c).unwrap().is_empty());
        assert!(create_token(&mut c, None, "a", 5, "token:nobody", "x").is_err());
        assert!(create_token(&mut c, None, "a", 5, "token:ci", "  ").is_err());
        assert!(verify_chain(&c, None).unwrap().ok());
    }

    #[test]
    fn ip_blocks_add_remove_validate() {
        let (_d, mut c) = db();
        let id = add_ip_block(
            &mut c,
            None,
            "a",
            1,
            "203.0.113.0/24",
            BlockScope::Public,
            Some("scan"),
            None,
        )
        .unwrap();
        assert!(matches!(
            add_ip_block(
                &mut c,
                None,
                "a",
                1,
                "203.0.113.0/24",
                BlockScope::All,
                None,
                None
            ),
            Err(StoreError::Conflict(_))
        ));
        assert!(add_ip_block(&mut c, None, "a", 1, "nope", BlockScope::All, None, None).is_err());
        assert!(add_ip_block(
            &mut c,
            None,
            "a",
            1,
            "1.2.3.4/99",
            BlockScope::All,
            None,
            None
        )
        .is_err());
        let b = load_ip_blocks(&c).unwrap();
        assert_eq!(b.len(), 1);
        assert!(b[0].cidr.contains("203.0.113.9".parse().unwrap()));
        assert!(BlockScope::All.covers(BlockScope::Control));
        assert!(!BlockScope::Public.covers(BlockScope::Control));
        assert!(remove_ip_block(&mut c, None, "a", 2, id).unwrap());
        assert!(!remove_ip_block(&mut c, None, "a", 2, id).unwrap());
        assert_eq!(actions(&c), ["ip.block", "ip.unblock"]);
    }

    #[test]
    fn reserved_names_crud_and_validation() {
        let (_d, mut c) = db();
        mk(&mut c, "github:bob", UserStatus::Active);
        add_reserved(&mut c, None, "a", 1, "Bobs-App", "github:bob").unwrap();
        assert_eq!(load_reserved(&c).unwrap()["bobs-app"], "github:bob");
        for bad in ["www", "ab", "UP_", "a.b"] {
            assert!(
                add_reserved(&mut c, None, "a", 1, bad, "github:bob").is_err(),
                "{bad}"
            );
        }
        assert!(matches!(
            add_reserved(&mut c, None, "a", 1, "bobs-app", "github:bob"),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            add_reserved(&mut c, None, "a", 1, "other-name", "github:zzz"),
            Err(StoreError::NotFound(_))
        ));
        assert!(remove_reserved(&mut c, None, "a", 2, "bobs-app").unwrap());
        assert!(!remove_reserved(&mut c, None, "a", 2, "bobs-app").unwrap());
        assert!(verify_chain(&c, None).unwrap().ok());
    }

    #[test]
    fn concurrent_approve_and_block_leave_one_consistent_outcome() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::open(d.path()).unwrap();
        {
            let mut c = store.writer_connection().unwrap();
            mk(&mut c, "github:race", UserStatus::Pending);
        }
        let mut handles = Vec::new();
        for i in 0..8 {
            let mut c = store.writer_connection().unwrap();
            handles.push(std::thread::spawn(move || {
                if i % 2 == 0 {
                    approve(&mut c, None, "a", 10 + i, "github:race").is_ok()
                } else {
                    block(&mut c, None, "a", 10 + i, "github:race", None).is_ok()
                }
            }));
        }
        let ok: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let c = store.writer_connection().unwrap();
        let final_status = status(&c, "github:race");
        // Block always succeeds once; approve can only win before it. Never a torn state.
        assert_eq!(final_status, "blocked");
        let blocks = actions(&c).iter().filter(|a| *a == "user.block").count();
        assert_eq!(blocks, 1);
        assert_eq!(
            ok.iter().filter(|b| **b).count(),
            actions(&c)
                .iter()
                .filter(|a| a.starts_with("user.") && *a != "user.create")
                .count()
        );
        assert!(verify_chain(&c, None).unwrap().ok());
    }
}
