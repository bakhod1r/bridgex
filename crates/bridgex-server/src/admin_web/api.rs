//! The console JSON API under `/admin/api` (ADMIN_PLAN sections 7a and 8).
//!
//! By the time a request reaches [`AdminAuth::api`] it has a valid session, passed the CSRF and
//! Origin check (every non-GET) and holds the permission its route needs
//! ([`super::perm::ROUTES`]). This module does validation and the work itself:
//!
//! - every mutation goes through the store function that writes its audit row in the same
//!   transaction (`store::users`, `store::local`, [`crate::gate::Access`]); the in-memory tunnel
//!   actions (kick, pause, resume) write their audit row first and act only if it was stored;
//! - request bodies are capped by the caller, parsed with `deny_unknown_fields`, and answered
//!   with the one error shape `{"error":{"code","message"}}`;
//! - lists use keyset pagination with HMAC-signed opaque cursors bound to the endpoint and its
//!   filters (a forged, edited or foreign cursor is a 400);
//! - no response ever carries a password hash, a stored token hash or a session secret, and a
//!   token's plaintext appears only in the response that creates it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use rusqlite::types::Value as Sql;
use rusqlite::{params_from_iter, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::auth::{api_error, is_json, json as reply_json, pct_decode, AdminAuth, Authed};
use super::local as localpw;
use super::perm::{Permission, Role};
use super::Visitor;
use crate::store::admin::{self as db, AuditRow};
use crate::store::audit::verify_chain;
use crate::store::local as creds;
use crate::store::rules::{self, Action, Metric, Rule};
use crate::store::users::{BlockScope, LimitsPatch, UserStatus};
use crate::store::StoreError;
use crate::tunnel::{unix_ms, Tunnel};
use crate::Shared;

mod stats;

type Resp = Response<Full<Bytes>>;

/// Upper bound for one API call (the body is read separately, under its own timeout).
pub(super) const HANDLER_TIMEOUT: Duration = Duration::from_secs(15);

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 200;
const MAX_QUERY: usize = 1024;
/// Longest pause an admin can set (the tunnel resumes by itself afterwards).
const MAX_PAUSE_SECS: u64 = 7 * 24 * 3600;
const MAX_REASON: usize = 200;
const MAX_LISTED: i64 = 1000;

// ---------------------------------------------------------------- small helpers

fn ok(v: &Value) -> Resp {
    reply_json(StatusCode::OK, v)
}

fn created(v: &Value) -> Resp {
    reply_json(StatusCode::CREATED, v)
}

fn invalid(msg: &str) -> Resp {
    api_error(StatusCode::BAD_REQUEST, "validation", msg)
}

fn not_found(what: &str) -> Resp {
    api_error(
        StatusCode::NOT_FOUND,
        "not_found",
        &format!("{what} not found"),
    )
}

fn protected(msg: &str) -> Resp {
    api_error(StatusCode::FORBIDDEN, "protected", msg)
}

/// Managing local console accounts (create, disable, enable, reset) is the super admin's alone.
fn super_only(a: &Authed) -> Result<(), Resp> {
    if a.identity == creds::SUPER_IDENTITY {
        Ok(())
    } else {
        Err(protected("only the super admin manages local users"))
    }
}

fn internal() -> Resp {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "internal error",
    )
}

fn store_err(e: StoreError) -> Resp {
    match e {
        StoreError::Invalid(m) => invalid(&m),
        StoreError::NotFound(m) => api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            &format!("{m} not found"),
        ),
        StoreError::Conflict(m) => api_error(StatusCode::CONFLICT, "conflict", &m),
        e => {
            tracing::error!(error = %e, "console api store failure");
            internal()
        }
    }
}

/// Parses an id path segment (digits only, positive).
fn parse_id(s: &str) -> Option<i64> {
    (!s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
        .filter(|n| *n > 0)
}

fn no_control(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// A free-text reason: trimmed, at most [`MAX_REASON`] bytes, no control characters.
fn clean_reason(r: Option<String>) -> Result<Option<String>, Resp> {
    match r.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() > MAX_REASON || !no_control(&s) => Err(invalid("invalid reason")),
        other => Ok(other),
    }
}

/// Request body as `T`: an empty body is `{}`, a non-empty one must be JSON.
fn body_of<T: serde::de::DeserializeOwned>(
    headers: &hyper::HeaderMap,
    body: &Bytes,
) -> Result<T, Resp> {
    if !body.is_empty() && !is_json(headers) {
        return Err(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json",
        ));
    }
    let raw: &[u8] = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(raw)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad_request", "invalid JSON body"))
}

/// Query string to a map; unknown, repeated or oversized parameters are errors. Empty values
/// count as absent.
fn query_map(q: Option<&str>, allowed: &[&str]) -> Result<HashMap<String, String>, Resp> {
    let mut m = HashMap::new();
    let Some(q) = q else { return Ok(m) };
    if q.len() > MAX_QUERY {
        return Err(invalid("query string too long"));
    }
    for p in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let k = pct_decode(k);
        if !allowed.contains(&k.as_str()) {
            return Err(invalid("unknown query parameter"));
        }
        let v = pct_decode(v);
        if !no_control(&v) {
            return Err(invalid("invalid query value"));
        }
        if m.insert(k, v).is_some() {
            return Err(invalid("repeated query parameter"));
        }
    }
    m.retain(|_, v| !v.is_empty());
    Ok(m)
}

fn limit_of(m: &HashMap<String, String>) -> Result<i64, Resp> {
    match m.get("limit") {
        None => Ok(DEFAULT_LIMIT),
        Some(s) => s
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=MAX_LIMIT).contains(n))
            .ok_or_else(|| invalid("limit must be 1..=200")),
    }
}

/// `[a-z0-9._:-]`, 1..=`max` bytes (hostnames, tunnel ids, `tcp:<port>` labels).
fn host_like(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b':')
        })
}

fn ts_of(v: Option<i64>) -> Value {
    v.map_or(Value::Null, Value::from)
}

// ---------------------------------------------------------------- users

const USER_COLS: &str = "id, user_key, provider, subject, display_name, email, role, status, \
    status_reason, source, note, created_at, approved_at, approved_by, last_seen_at, \
    suspended_until, max_tunnels, max_conns_per_tunnel, requests_per_min, bytes_per_day, \
    reserved_only";

/// A `users` row: the few fields the handlers branch on, plus the public JSON view.
struct UserRec {
    id: i64,
    key: String,
    provider: String,
    subject: String,
    role: Role,
    json: Value,
}

fn user_rec(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRec> {
    let role: String = r.get(6)?;
    let (id, key, provider, subject): (i64, String, String, String) =
        (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
    let json = json!({
        "id": id,
        "user_key": key,
        "provider": provider,
        "subject": subject,
        "display_name": r.get::<_, Option<String>>(4)?,
        "email": r.get::<_, Option<String>>(5)?,
        "role": role,
        "status": r.get::<_, String>(7)?,
        "status_reason": r.get::<_, Option<String>>(8)?,
        "source": r.get::<_, String>(9)?,
        "note": r.get::<_, Option<String>>(10)?,
        "created_at": r.get::<_, i64>(11)?,
        "approved_at": r.get::<_, Option<i64>>(12)?,
        "approved_by": r.get::<_, Option<String>>(13)?,
        "last_seen_at": r.get::<_, Option<i64>>(14)?,
        "suspended_until": r.get::<_, Option<i64>>(15)?,
        "limits": {
            "max_tunnels": r.get::<_, Option<i64>>(16)?,
            "max_conns_per_tunnel": r.get::<_, Option<i64>>(17)?,
            "requests_per_min": r.get::<_, Option<i64>>(18)?,
            "bytes_per_day": r.get::<_, Option<i64>>(19)?,
            "reserved_only": r.get::<_, i64>(20)? != 0,
        },
    });
    Ok(UserRec {
        id,
        key,
        provider,
        subject,
        role: Role::parse(&role).unwrap_or(Role::Viewer),
        json,
    })
}

fn user_by_id(c: &Connection, id: i64) -> Result<Option<UserRec>, StoreError> {
    Ok(c.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
        [id],
        user_rec,
    )
    .optional()?)
}

fn user_by_key(c: &Connection, key: &str) -> Result<Option<UserRec>, StoreError> {
    let key = key.to_owned();
    Ok(c.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE user_key = ?1"),
        [key],
        user_rec,
    )
    .optional()?)
}

/// Console admins other than `key` that could still sign in (not blocked, not disabled).
fn other_admins(c: &Connection, key: &str) -> Result<i64, StoreError> {
    Ok(c.query_row(
        "SELECT COUNT(*) FROM ( \
           SELECT user_key AS k FROM users WHERE role = 'admin' AND status = 'active' \
           UNION SELECT identity FROM admin_identities WHERE role = 'admin') a \
         WHERE a.k <> ?1 \
           AND NOT EXISTS (SELECT 1 FROM admin_credentials c WHERE c.identity = a.k AND c.disabled = 1) \
           AND NOT EXISTS (SELECT 1 FROM users u WHERE u.user_key = a.k \
                           AND u.status IN ('blocked','rejected','suspended'))",
        [key],
        |r| r.get(0),
    )?)
}

/// What a user-targeted action is checked against.
#[derive(Clone, Copy, Default)]
struct Guard {
    /// The action may not be applied to the caller's own account.
    not_self: bool,
    /// The action can take admin rights away (or the ability to sign in) from the target.
    removes_admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsBody {
    // Absent = unchanged, `null` = unlimited / server default, number = set.
    #[serde(default, deserialize_with = "some_opt")]
    max_tunnels: Option<Option<i64>>,
    #[serde(default, deserialize_with = "some_opt")]
    max_conns_per_tunnel: Option<Option<i64>>,
    #[serde(default, deserialize_with = "some_opt")]
    requests_per_min: Option<Option<i64>>,
    #[serde(default, deserialize_with = "some_opt")]
    bytes_per_day: Option<Option<i64>>,
    reserved_only: Option<bool>,
}

/// Distinguishes an absent field (`None`) from an explicit `null` (`Some(None)`).
fn some_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    role: Option<String>,
    limits: Option<LimitsBody>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLocalBody {
    username: String,
    password: String,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordBody {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelBody {
    label: String,
}

fn check_limit(name: &str, v: Option<i64>, max: i64) -> Result<Option<i64>, Resp> {
    match v {
        Some(n) if !(0..=max).contains(&n) => Err(invalid(&format!("{name} must be 0..={max}"))),
        other => Ok(other),
    }
}

/// Overlays the fields present in `b` onto the user's `current` limits.
fn limits_of(b: LimitsBody, current: &Value) -> Result<LimitsPatch, Resp> {
    let cur = |k: &str| current[k].as_i64();
    let pick = |name: &str, new: Option<Option<i64>>, max: i64| -> Result<Option<i64>, Resp> {
        match new {
            None => Ok(cur(name)),
            Some(v) => check_limit(name, v, max),
        }
    };
    Ok(LimitsPatch {
        max_tunnels: pick("max_tunnels", b.max_tunnels, 100_000)?,
        max_conns_per_tunnel: pick("max_conns_per_tunnel", b.max_conns_per_tunnel, 1_000_000)?,
        requests_per_min: pick("requests_per_min", b.requests_per_min, 100_000_000)?,
        bytes_per_day: pick("bytes_per_day", b.bytes_per_day, 1 << 50)?,
        reserved_only: b
            .reserved_only
            .unwrap_or_else(|| current["reserved_only"].as_bool().unwrap_or(false)),
    })
}

fn valid_password(p: &str) -> Result<(), Resp> {
    if p.len() > localpw::MAX_PASSWORD_BYTES {
        return Err(invalid("password too long"));
    }
    if p.chars().count() < localpw::MIN_PASSWORD_CHARS {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "weak_password",
            "password must be at least 12 characters",
        ));
    }
    Ok(())
}

async fn hash(password: String) -> Result<String, Resp> {
    match tokio::task::spawn_blocking(move || localpw::hash_password(&password)).await {
        Ok(Ok(phc)) => Ok(phc),
        _ => {
            tracing::error!("password hashing failed");
            Err(internal())
        }
    }
}

// ---------------------------------------------------------------- the router

impl AdminAuth {
    /// Routes one authorised API call. Unknown shapes of listed routes cannot occur (the
    /// permission table is the allow-list); anything else is a 404 or 501.
    pub(super) async fn api<B>(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        req: &Request<B>,
        path: &str,
        body: Bytes,
    ) -> Resp {
        if sh.access.is_none() {
            return api_error(
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
                "needs [state]",
            );
        }
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let q = req.uri().query();
        let h = req.headers();
        match (req.method().as_str(), segs.as_slice()) {
            ("GET", ["tunnels"]) => self.tunnels(sh),
            ("GET", ["tunnels", "history"]) => self.tunnels_history(sh, q).await,
            ("GET", ["stats", "overview"]) => self.stats_overview(sh, q).await,
            ("GET", ["anomalies"]) => self.anomalies(sh, q).await,
            ("GET", ["system"]) => self.system(sh, q).await,
            ("GET", ["roles"]) => self.roles(sh).await,
            ("GET", ["rules"]) => self.rules(sh).await,
            ("PUT", ["roles", role]) => self.role_put(v, a, role, h, &body).await,
            ("POST", ["rules"]) => self.rule_create(sh, v, a, h, &body).await,
            ("PATCH", ["rules", id]) => self.rule_update(sh, v, a, id, h, &body, false).await,
            ("PUT", ["rules", id]) => self.rule_update(sh, v, a, id, h, &body, true).await,
            ("DELETE", ["rules", id]) => self.rule_delete(sh, v, a, id).await,
            ("POST", ["tunnels", host, "kick"]) => self.tunnel_kick(sh, v, a, host, h, &body).await,
            ("POST", ["tunnels", host, "pause"]) => {
                self.tunnel_pause(sh, v, a, host, h, &body).await
            }
            ("POST", ["tunnels", host, "resume"]) => self.tunnel_resume(sh, v, a, host).await,
            ("GET", ["users"]) => self.users_list(sh, q).await,
            ("GET", ["users", id]) => self.user_get(sh, id).await,
            ("POST", ["users"]) => self.local_create(sh, v, a, h, &body).await,
            ("PATCH", ["users", id]) => self.user_patch(sh, a, id, h, &body).await,
            (
                "POST",
                ["users", id, op @ ("approve" | "reject" | "reconsider" | "block" | "unblock")],
            ) => self.user_status(sh, a, id, op, h, &body).await,
            ("POST", ["users", id, op @ ("disable" | "enable")]) => {
                self.local_toggle(sh, v, a, id, *op == "disable").await
            }
            ("POST", ["users", id, "reset-password"]) => {
                self.local_reset(sh, v, a, id, h, &body).await
            }
            ("POST", ["users", id, "tokens"]) => self.token_create(sh, a, id, h, &body).await,
            ("DELETE", ["users", id, "tokens", tid]) => self.token_revoke(sh, a, id, tid).await,
            ("GET", ["activity"]) => self.activity(sh, q).await,
            ("GET", ["audit"]) => self.audit_list(sh, q).await,
            ("GET", ["audit", "verify"]) => self.audit_verify().await,
            ("GET", ["ipblocks"]) => self.ipblocks_list(sh).await,
            ("POST", ["ipblocks"]) => self.ipblock_add(sh, a, h, &body).await,
            ("DELETE", ["ipblocks", id]) => self.ipblock_remove(sh, a, id).await,
            ("GET", ["reserved-names"]) => self.reserved_list(sh).await,
            ("POST", ["reserved-names"]) => self.reserved_add(sh, a, h, &body).await,
            ("DELETE", ["reserved-names", name]) => self.reserved_remove(sh, a, name).await,
            _ => api_error(
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
                "not implemented yet",
            ),
        }
    }

    fn actor(a: &Authed) -> String {
        format!("admin:{}", a.identity)
    }

    // ---- cursors -------------------------------------------------------------------

    fn cursor_seal(&self, scope: &str, id: i64) -> String {
        let tag = ring::hmac::sign(&self.cursor_key, format!("{scope}|{id}").as_bytes());
        format!(
            "{}.{}",
            hex::encode(id.to_be_bytes()),
            hex::encode(tag.as_ref())
        )
    }

    fn cursor_open(&self, scope: &str, cursor: &str) -> Option<i64> {
        let (id_hex, tag_hex) = cursor.split_once('.')?;
        let id = i64::from_be_bytes(hex::decode(id_hex).ok()?.try_into().ok()?);
        let tag = hex::decode(tag_hex).ok()?;
        ring::hmac::verify(&self.cursor_key, format!("{scope}|{id}").as_bytes(), &tag)
            .ok()
            .map(|()| id)
    }

    /// `(limit, after)` of a paginated call; a cursor from another endpoint or filter set, or
    /// one that was edited, is refused.
    fn page(&self, m: &HashMap<String, String>, scope: &str) -> Result<(i64, Option<i64>), Resp> {
        let limit = limit_of(m)?;
        let after = match m.get("cursor") {
            None => None,
            Some(c) => Some(
                self.cursor_open(scope, c)
                    .ok_or_else(|| invalid("invalid cursor"))?,
            ),
        };
        Ok((limit, after))
    }

    /// Splits the `limit + 1` rows fetched into the page and its continuation cursor.
    fn paginate(&self, scope: &str, limit: i64, mut rows: Vec<(i64, Value)>) -> Value {
        let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let next = more
            .then(|| rows.last().map(|(id, _)| self.cursor_seal(scope, *id)))
            .flatten();
        json!({ "items": rows.into_iter().map(|(_, v)| v).collect::<Vec<_>>(), "next_cursor": next })
    }

    async fn audit_now(&self, row: AuditRow) -> Result<(), Resp> {
        self.db
            .run(move |c, k| db::audit_row(c, k, &row))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "console api audit write failed");
                internal()
            })
    }

    // ---- tunnels -------------------------------------------------------------------

    fn tunnel_json(t: &Tunnel) -> Value {
        use std::sync::atomic::Ordering::Relaxed;
        json!({
            "id": t.id,
            "host": t.hostname,
            "owner": t.user.as_str(),
            "protocol": match t.protocol { bridgex_proto::Protocol::Http => "http", bridgex_proto::Protocol::Tcp => "tcp" },
            "public_port": t.public_port,
            "since": t.opened_at,
            "conns": t.stats.conns.load(Relaxed),
            "bytes_in": t.stats.bytes_in.load(Relaxed),
            "bytes_out": t.stats.bytes_out.load(Relaxed),
            "paused": t.paused().is_some(),
            "paused_until": t.paused(),
        })
    }

    fn tunnels(&self, sh: &Shared) -> Resp {
        let mut all = sh.registry.list();
        all.sort_by(|a, b| (a.opened_at, &a.id).cmp(&(b.opened_at, &b.id)));
        ok(&json!({ "items": all.iter().map(|t| Self::tunnel_json(t)).collect::<Vec<_>>() }))
    }

    /// A live tunnel by hostname or tunnel id (TCP tunnels share the bare domain as hostname,
    /// so they are addressed by id).
    fn find_tunnel(sh: &Shared, key: &str) -> Result<Arc<Tunnel>, Resp> {
        let key = key.to_ascii_lowercase();
        if !host_like(&key, 253) {
            return Err(invalid("invalid host"));
        }
        sh.registry
            .lookup_host(&key)
            .or_else(|| sh.registry.get(&key))
            .ok_or_else(|| not_found("tunnel"))
    }

    fn tunnel_audit(
        &self,
        a: &Authed,
        v: &Visitor,
        action: &'static str,
        t: &Tunnel,
        details: Value,
    ) -> AuditRow {
        AuditRow {
            ts: (self.clock)(),
            actor: Self::actor(a),
            action,
            target: Some(format!("tunnel:{}", t.hostname)),
            details: {
                let mut d = details;
                d["tunnel_id"] = json!(t.id);
                d["owner"] = json!(t.user.as_str());
                d
            },
            ip: self.audit_ip(v.ip),
        }
    }

    async fn tunnel_kick(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        host: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        let b: ReasonBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let reason = match clean_reason(b.reason) {
            Ok(r) => r.unwrap_or_else(|| "closed by an administrator".to_owned()),
            Err(r) => return r,
        };
        let t = match Self::find_tunnel(sh, host) {
            Ok(t) => t,
            Err(r) => return r,
        };
        if t.kick_reason.get().is_some() {
            return api_error(
                StatusCode::CONFLICT,
                "conflict",
                "tunnel is already closing",
            );
        }
        let row = self.tunnel_audit(a, v, "tunnel.kick", &t, json!({ "reason": reason }));
        if let Err(r) = self.audit_now(row).await {
            return r;
        }
        t.kick(&reason);
        sh.console.tunnel("kicked", &t, reason.clone());
        ok(&json!({ "ok": true, "id": t.id, "host": t.hostname, "reason": reason }))
    }

    async fn tunnel_pause(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        host: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            duration_secs: Option<u64>,
            until: Option<i64>,
        }
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let now = unix_ms();
        let max_ms = i64::try_from(MAX_PAUSE_SECS * 1000).unwrap_or(i64::MAX);
        let until = match (b.duration_secs, b.until) {
            (Some(d), None) if (1..=MAX_PAUSE_SECS).contains(&d) => {
                now + i64::try_from(d * 1000).unwrap_or(max_ms)
            }
            (None, Some(u)) if u > now && u <= now + max_ms => u,
            (Some(_), None) => return invalid("duration_secs must be 1..=604800"),
            (None, Some(_)) => return invalid("until must be in the future, within 7 days"),
            _ => return invalid("give exactly one of duration_secs or until"),
        };
        let t = match Self::find_tunnel(sh, host) {
            Ok(t) => t,
            Err(r) => return r,
        };
        let row = self.tunnel_audit(a, v, "tunnel.pause", &t, json!({ "until": until }));
        if let Err(r) = self.audit_now(row).await {
            return r;
        }
        t.pause_until(until);
        sh.console.tunnel("paused", &t, until.to_string());
        ok(&json!({ "ok": true, "id": t.id, "host": t.hostname, "paused_until": until }))
    }

    async fn tunnel_resume(&self, sh: &Shared, v: &Visitor, a: &Authed, host: &str) -> Resp {
        let t = match Self::find_tunnel(sh, host) {
            Ok(t) => t,
            Err(r) => return r,
        };
        if t.paused().is_none() {
            return api_error(StatusCode::CONFLICT, "conflict", "tunnel is not paused");
        }
        let row = self.tunnel_audit(a, v, "tunnel.resume", &t, json!({}));
        if let Err(r) = self.audit_now(row).await {
            return r;
        }
        t.resume();
        sh.console.tunnel("resumed", &t, "admin".to_owned());
        ok(&json!({ "ok": true, "id": t.id, "host": t.hostname }))
    }

    // ---- users: reads --------------------------------------------------------------

    async fn users_list(&self, sh: &Shared, q: Option<&str>) -> Resp {
        let m = match query_map(q, &["status", "q", "limit", "cursor"]) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let status = match m.get("status").map(|s| UserStatus::parse(s)) {
            None => None,
            Some(Some(s)) => Some(s),
            Some(None) => return invalid("unknown status"),
        };
        let text = m.get("q").map(|s| s.trim().to_owned());
        if text.as_ref().is_some_and(|t| t.len() > 64) {
            return invalid("q too long");
        }
        let scope = format!(
            "users|{}|{}",
            status.map_or("", UserStatus::as_str),
            text.as_deref().unwrap_or("")
        );
        let (limit, after) = match self.page(&m, &scope) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(move |c| {
                let mut sql = format!("SELECT {USER_COLS} FROM users WHERE 1=1");
                let mut args: Vec<Sql> = Vec::new();
                if let Some(s) = status {
                    args.push(Sql::Text(s.as_str().to_owned()));
                    sql.push_str(&format!(" AND status = ?{}", args.len()));
                }
                if let Some(t) = text.filter(|t| !t.is_empty()) {
                    let like = format!(
                        "%{}%",
                        t.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
                    );
                    args.push(Sql::Text(like));
                    let n = args.len();
                    sql.push_str(&format!(
                        " AND (user_key LIKE ?{n} ESCAPE '\\' OR display_name LIKE ?{n} ESCAPE '\\' \
                         OR email LIKE ?{n} ESCAPE '\\')"
                    ));
                }
                if let Some(id) = after {
                    args.push(Sql::Integer(id));
                    sql.push_str(&format!(" AND id < ?{}", args.len()));
                }
                args.push(Sql::Integer(limit + 1));
                sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{}", args.len()));
                let mut st = c.prepare(&sql)?;
                let rows = st
                    .query_map(params_from_iter(args), user_rec)?
                    .map(|r| r.map(|u| (u.id, u.json)))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await;
        match res {
            Ok(rows) => ok(&self.paginate(&scope, limit, rows)),
            Err(e) => store_err(e),
        }
    }

    async fn user_get(&self, sh: &Shared, id: &str) -> Resp {
        let Some(id) = parse_id(id) else {
            return invalid("invalid user id");
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(move |c| {
                let Some(u) = user_by_id(c, id)? else {
                    return Ok(None);
                };
                let mut st = c.prepare(
                    "SELECT id, label, prefix, created_at, created_by, last_used_at, revoked_at \
                     FROM api_tokens WHERE user_id = ?1 ORDER BY id DESC LIMIT 200",
                )?;
                let tokens = st
                    .query_map([id], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "label": r.get::<_, String>(1)?,
                            "prefix": r.get::<_, String>(2)?,
                            "created_at": r.get::<_, i64>(3)?,
                            "created_by": r.get::<_, String>(4)?,
                            "last_used_at": r.get::<_, Option<i64>>(5)?,
                            "revoked_at": r.get::<_, Option<i64>>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(
                    "SELECT name, created_at, created_by FROM reserved_subdomains \
                     WHERE user_id = ?1 ORDER BY name LIMIT 200",
                )?;
                let reserved = st
                    .query_map([id], |r| {
                        Ok(json!({
                            "name": r.get::<_, String>(0)?,
                            "created_at": r.get::<_, i64>(1)?,
                            "created_by": r.get::<_, String>(2)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let local = if u.provider == "local" {
                    creds::get(c, &u.subject)?.map(|cr| {
                        json!({ "username": cr.username, "must_change": cr.must_change, "disabled": cr.disabled })
                    })
                } else {
                    None
                };
                Ok(Some((u, tokens, reserved, local)))
            })
            .await;
        match res {
            Ok(Some((u, tokens, reserved, local))) => {
                let mut tunnels: Vec<_> = sh
                    .registry
                    .list()
                    .into_iter()
                    .filter(|t| t.user.as_str() == u.key)
                    .map(|t| Self::tunnel_json(&t))
                    .collect();
                tunnels.truncate(200);
                let mut out = u.json;
                out["tokens"] = json!(tokens);
                out["reserved_names"] = json!(reserved);
                out["tunnels"] = json!(tunnels);
                out["local"] = local.unwrap_or(Value::Null);
                ok(&out)
            }
            Ok(None) => not_found("user"),
            Err(e) => store_err(e),
        }
    }

    // ---- users: guards and mutations -----------------------------------------------

    async fn load_user(&self, sh: &Shared, id: &str) -> Result<UserRec, Resp> {
        let Some(id) = parse_id(id) else {
            return Err(invalid("invalid user id"));
        };
        let Some(access) = sh.access.as_ref() else {
            return Err(internal());
        };
        match access.store().read(move |c| user_by_id(c, id)).await {
            Ok(Some(u)) => Ok(u),
            Ok(None) => Err(not_found("user")),
            Err(e) => Err(store_err(e)),
        }
    }

    fn is_self(a: &Authed, u: &UserRec) -> bool {
        if u.key == a.identity {
            return true;
        }
        let provider = a.identity.split(':').next().unwrap_or("");
        a.display
            .as_deref()
            .is_some_and(|d| u.key == format!("{provider}:{d}"))
    }

    /// The rules every user-targeted action obeys: not above the caller's role, not the caller
    /// (when the action is account-changing) and not the last admin.
    async fn guard(&self, sh: &Shared, a: &Authed, u: &UserRec, g: Guard) -> Result<(), Resp> {
        if u.role < a.role {
            return Err(protected("that account has a higher role than yours"));
        }
        if g.not_self && Self::is_self(a, u) {
            return Err(protected("you cannot do that to your own account"));
        }
        if g.removes_admin && u.role == Role::Admin {
            let Some(access) = sh.access.as_ref() else {
                return Err(internal());
            };
            let key = u.key.clone();
            match access.store().read(move |c| other_admins(c, &key)).await {
                Ok(0) => {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "last_admin",
                        "this is the last admin that can sign in",
                    ))
                }
                Ok(_) => {}
                Err(e) => return Err(store_err(e)),
            }
        }
        Ok(())
    }

    async fn user_value(&self, sh: &Shared, key: String) -> Result<Value, Resp> {
        let Some(access) = sh.access.as_ref() else {
            return Err(internal());
        };
        match access.store().read(move |c| user_by_key(c, &key)).await {
            Ok(Some(u)) => Ok(u.json),
            Ok(None) => Err(not_found("user")),
            Err(e) => Err(store_err(e)),
        }
    }

    async fn user_view(&self, sh: &Shared, key: String) -> Resp {
        match self.user_value(sh, key).await {
            Ok(u) => ok(&json!({ "user": u })),
            Err(r) => r,
        }
    }

    async fn user_status(
        &self,
        sh: &Shared,
        a: &Authed,
        id: &str,
        op: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        let b: ReasonBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let reason = match clean_reason(b.reason) {
            Ok(r) => r,
            Err(r) => return r,
        };
        if reason.is_some() && !matches!(op, "reject" | "block") {
            return invalid("this action takes no reason");
        }
        let u = match self.load_user(sh, id).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        let blocking = op == "block";
        let g = Guard {
            not_self: blocking,
            removes_admin: blocking,
        };
        if let Err(r) = self.guard(sh, a, &u, g).await {
            return r;
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let actor = Self::actor(a);
        let mut kicked = None;
        let res = match op {
            "approve" => access.approve(&actor, &u.key).await,
            "reject" => access.reject(&actor, &u.key, reason.as_deref()).await,
            "reconsider" => access.reconsider(&actor, &u.key).await,
            "block" => access
                .block_user(&actor, &u.key, reason.as_deref())
                .await
                .map(|n| kicked = Some(n)),
            _ => access.unblock_user(&actor, &u.key).await,
        };
        if let Err(e) = res {
            return store_err(e);
        }
        match self.user_value(sh, u.key).await {
            // A block also reports how many live tunnels it ended.
            Ok(user) => ok(&json!({ "user": user, "kicked_tunnels": kicked })),
            Err(r) => r,
        }
    }

    async fn user_patch(
        &self,
        sh: &Shared,
        a: &Authed,
        id: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        let b: PatchBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        if b.role.is_none() && b.limits.is_none() {
            return invalid("give role and/or limits");
        }
        let role = match b.role.as_deref().map(Role::parse) {
            None => None,
            Some(Some(r)) => Some(r),
            Some(None) => return invalid("role must be admin, member or viewer"),
        };
        let u = match self.load_user(sh, id).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        let limits = match b
            .limits
            .map(|l| limits_of(l, &u.json["limits"]))
            .transpose()
        {
            Ok(l) => l,
            Err(r) => return r,
        };
        if role.is_some_and(|r| r < a.role) {
            return protected("you cannot grant a role above your own");
        }
        let g = Guard {
            not_self: true,
            removes_admin: role.is_some_and(|r| r != Role::Admin),
        };
        if let Err(r) = self.guard(sh, a, &u, g).await {
            return r;
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let actor = Self::actor(a);
        if let Some(r) = role {
            if r != u.role {
                if let Err(e) = access.set_role(&actor, &u.key, r).await {
                    return store_err(e);
                }
            }
        }
        if let Some(l) = limits {
            if let Err(e) = access.set_limits(&actor, &u.key, l).await {
                return store_err(e);
            }
        }
        self.user_view(sh, u.key).await
    }

    async fn token_create(
        &self,
        sh: &Shared,
        a: &Authed,
        id: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        let b: LabelBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let label = b.label.trim().to_owned();
        if label.is_empty() || label.len() > 100 || !no_control(&label) {
            return invalid("label must be 1..=100 printable characters");
        }
        let u = match self.load_user(sh, id).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        if let Err(r) = self.guard(sh, a, &u, Guard::default()).await {
            return r;
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        match access.create_token(&Self::actor(a), &u.key, &label).await {
            Ok(t) => created(&json!({
                "id": t.id, "label": label, "prefix": t.prefix, "token": t.plaintext,
            })),
            Err(e) => store_err(e),
        }
    }

    async fn token_revoke(&self, sh: &Shared, a: &Authed, id: &str, tid: &str) -> Resp {
        let Some(tid) = parse_id(tid) else {
            return invalid("invalid token id");
        };
        let u = match self.load_user(sh, id).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        if let Err(r) = self.guard(sh, a, &u, Guard::default()).await {
            return r;
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let uid = u.id;
        let owned = access
            .store()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM api_tokens WHERE id = ?1 AND user_id = ?2 \
                     AND revoked_at IS NULL)",
                    [tid, uid],
                    |r| r.get::<_, bool>(0),
                )?)
            })
            .await;
        match owned {
            Ok(true) => {}
            Ok(false) => return not_found("token"),
            Err(e) => return store_err(e),
        }
        match access.revoke_token(&Self::actor(a), tid).await {
            Ok(true) => ok(&json!({ "ok": true })),
            Ok(false) => not_found("token"),
            Err(e) => store_err(e),
        }
    }

    // ---- local users ---------------------------------------------------------------

    fn local_enabled(&self) -> Result<(), Resp> {
        if self.local_users && self.local.is_some() {
            Ok(())
        } else {
            Err(api_error(
                StatusCode::FORBIDDEN,
                "local_users_disabled",
                "local users are not enabled (admin.local_users)",
            ))
        }
    }

    async fn local_create(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        if let Err(r) = self.local_enabled() {
            return r;
        }
        if let Err(r) = super_only(a) {
            return r;
        }
        let b: NewLocalBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let username = b.username.trim().to_ascii_lowercase();
        if !creds::valid_username(&username) || username == creds::SUPER_USER {
            return invalid("username must be 1-32 chars of a-z 0-9 . _ - (and not 'super')");
        }
        let role = match b.role.as_deref().map_or(Some(Role::Viewer), Role::parse) {
            Some(r) => r,
            None => return invalid("role must be admin, member or viewer"),
        };
        if role < a.role {
            return protected("you cannot grant a role above your own");
        }
        if let Err(r) = valid_password(&b.password) {
            return r;
        }
        let phc = match hash(b.password).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        let actor = Self::actor(a);
        let ip = self.audit_ip(v.ip);
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        // One transaction: credential, console identity, `users` row and audit rows.
        if let Err(e) = access
            .create_local_user(&actor, &username, &phc, role, ip.as_deref())
            .await
        {
            return store_err(e);
        }
        let key = creds::identity_of(&username);
        let mut r = self.user_view(sh, key).await;
        if r.status() == StatusCode::OK {
            *r.status_mut() = StatusCode::CREATED;
        }
        r
    }

    async fn local_target(
        &self,
        sh: &Shared,
        a: &Authed,
        id: &str,
        g: Guard,
    ) -> Result<UserRec, Resp> {
        self.local_enabled()?;
        super_only(a)?;
        let u = self.load_user(sh, id).await?;
        if u.provider != "local" {
            return Err(api_error(
                StatusCode::CONFLICT,
                "conflict",
                "not a local user",
            ));
        }
        self.guard(sh, a, &u, g).await?;
        Ok(u)
    }

    async fn local_toggle(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        id: &str,
        disable: bool,
    ) -> Resp {
        let g = Guard {
            not_self: disable,
            removes_admin: disable,
        };
        let u = match self.local_target(sh, a, id, g).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        let (actor, name, ip, now) = (
            Self::actor(a),
            u.subject.clone(),
            self.audit_ip(v.ip),
            (self.clock)(),
        );
        let res = self
            .db
            .run(move |c, k| creds::set_disabled(c, k, &actor, &name, disable, now, ip.as_deref()))
            .await;
        match res {
            Ok(()) => self.user_view(sh, u.key).await,
            Err(e) => store_err(e),
        }
    }

    async fn local_reset(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        id: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        let b: PasswordBody = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        if let Err(r) = valid_password(&b.password) {
            return r;
        }
        let g = Guard {
            not_self: true,
            removes_admin: false,
        };
        let u = match self.local_target(sh, a, id, g).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        let phc = match hash(b.password).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        let (actor, name, ip, now) = (
            Self::actor(a),
            u.subject,
            self.audit_ip(v.ip),
            (self.clock)(),
        );
        let res = self
            .db
            .run(move |c, k| creds::reset_password(c, k, &actor, &name, &phc, now, ip.as_deref()))
            .await;
        match res {
            Ok(ended) => ok(&json!({ "ok": true, "must_change": true, "sessions_ended": ended })),
            Err(e) => store_err(e),
        }
    }

    // ---- activity and audit --------------------------------------------------------

    async fn activity(&self, sh: &Shared, q: Option<&str>) -> Resp {
        let m = match query_map(q, &["host", "user", "status", "since", "limit", "cursor"]) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let host = m.get("host").map(|h| h.to_ascii_lowercase());
        if host.as_deref().is_some_and(|h| !host_like(h, 253)) {
            return invalid("invalid host");
        }
        let user = m.get("user").cloned();
        if user.as_deref().is_some_and(|u| u.len() > 200) {
            return invalid("invalid user");
        }
        // Exact status, or a class such as `5xx`.
        let status: Option<(i64, i64)> = match m.get("status").map(String::as_str) {
            None => None,
            Some(s) => {
                let class = s
                    .strip_suffix("xx")
                    .and_then(|c| c.parse::<i64>().ok())
                    .filter(|c| (1..=5).contains(c));
                match (
                    class,
                    s.parse::<i64>().ok().filter(|n| (100..=599).contains(n)),
                ) {
                    (Some(c), _) => Some((c * 100, c * 100 + 99)),
                    (None, Some(n)) => Some((n, n)),
                    _ => return invalid("status must be 100..=599 or 1xx..5xx"),
                }
            }
        };
        let since = match m
            .get("since")
            .map(|s| s.parse::<i64>().ok().filter(|n| *n >= 0))
        {
            None => None,
            Some(Some(n)) => Some(n),
            Some(None) => return invalid("since must be unix milliseconds"),
        };
        let scope = format!(
            "activity|{}|{}|{:?}|{}",
            host.as_deref().unwrap_or(""),
            user.as_deref().unwrap_or(""),
            status,
            since.unwrap_or(0)
        );
        let (limit, after) = match self.page(&m, &scope) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(move |c| {
                let mut sql = "SELECT id, ts, kind, user_key, tunnel_id, host, client_ip, method, path, \
                               status, outcome, bytes_in, bytes_out, ttfb_ms, duration_ms, user_agent \
                               FROM request_log WHERE 1=1"
                    .to_owned();
                let mut args: Vec<Sql> = Vec::new();
                let mut push = |v: Sql| {
                    args.push(v);
                    args.len()
                };
                if let Some(h) = host {
                    let n = push(Sql::Text(h));
                    sql.push_str(&format!(" AND host = ?{n}"));
                }
                if let Some(u) = user {
                    let n = push(Sql::Text(u));
                    sql.push_str(&format!(" AND user_key = ?{n}"));
                }
                if let Some((lo, hi)) = status {
                    let (a, b) = (push(Sql::Integer(lo)), push(Sql::Integer(hi)));
                    sql.push_str(&format!(" AND status BETWEEN ?{a} AND ?{b}"));
                }
                if let Some(s) = since {
                    let n = push(Sql::Integer(s));
                    sql.push_str(&format!(" AND ts >= ?{n}"));
                }
                if let Some(id) = after {
                    let n = push(Sql::Integer(id));
                    sql.push_str(&format!(" AND id < ?{n}"));
                }
                let n = push(Sql::Integer(limit + 1));
                sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{n}"));
                let mut st = c.prepare(&sql)?;
                let rows = st
                    .query_map(params_from_iter(args), |r| {
                        let id: i64 = r.get(0)?;
                        Ok((
                            id,
                            json!({
                                "id": id,
                                "ts": r.get::<_, i64>(1)?,
                                "kind": r.get::<_, String>(2)?,
                                "user": r.get::<_, Option<String>>(3)?,
                                "tunnel_id": r.get::<_, Option<String>>(4)?,
                                "host": r.get::<_, String>(5)?,
                                "client_ip": r.get::<_, String>(6)?,
                                "method": r.get::<_, Option<String>>(7)?,
                                "path": r.get::<_, Option<String>>(8)?,
                                "status": r.get::<_, Option<i64>>(9)?,
                                "outcome": r.get::<_, String>(10)?,
                                "bytes_in": r.get::<_, i64>(11)?,
                                "bytes_out": r.get::<_, i64>(12)?,
                                "ttfb_ms": r.get::<_, Option<i64>>(13)?,
                                "duration_ms": r.get::<_, i64>(14)?,
                                "user_agent": r.get::<_, Option<String>>(15)?,
                            }),
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await;
        match res {
            Ok(rows) => ok(&self.paginate(&scope, limit, rows)),
            Err(e) => store_err(e),
        }
    }

    async fn audit_list(&self, sh: &Shared, q: Option<&str>) -> Resp {
        let m = match query_map(q, &["limit", "cursor"]) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let scope = "audit";
        let (limit, after) = match self.page(&m, scope) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT id, ts, actor, action, target, details, ip FROM audit_log \
                     WHERE (?1 IS NULL OR id < ?1) ORDER BY id DESC LIMIT ?2",
                )?;
                let rows = st
                    .query_map(rusqlite::params![after, limit + 1], |r| {
                        let id: i64 = r.get(0)?;
                        let details: String = r.get(5)?;
                        Ok((
                            id,
                            json!({
                                "id": id,
                                "ts": r.get::<_, i64>(1)?,
                                "actor": r.get::<_, String>(2)?,
                                "action": r.get::<_, String>(3)?,
                                "target": r.get::<_, Option<String>>(4)?,
                                "details": serde_json::from_str::<Value>(&details).unwrap_or(Value::String(details)),
                                "ip": r.get::<_, Option<String>>(6)?,
                            }),
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await;
        match res {
            Ok(rows) => ok(&self.paginate(scope, limit, rows)),
            Err(e) => store_err(e),
        }
    }

    async fn audit_verify(&self) -> Resp {
        match self.db.run(|c, k| verify_chain(c, k)).await {
            Ok(rep) => ok(&json!({ "ok": rep.ok(), "rows": rep.rows, "first_bad": rep.first_bad })),
            Err(e) => store_err(e),
        }
    }

    // ---- role permissions ----------------------------------------------------------

    /// `PUT /roles/{role}` with `{"permissions": [...]}`: replaces a role's permission set.
    ///
    /// Only an admin may do this, so no role edit can lock the last admin out: the admin row
    /// is immutable (always all permissions) and `pause` stays admin only.
    async fn role_put(
        &self,
        v: &Visitor,
        a: &Authed,
        role: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            permissions: Vec<String>,
        }
        let Some(role) = Role::parse(role) else {
            return not_found("role");
        };
        if a.role != Role::Admin {
            return protected("only an admin edits role permissions");
        }
        if role == Role::Admin {
            return protected("the admin role cannot be edited");
        }
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        if b.permissions.len() > Permission::ALL.len() * 2 {
            return invalid("too many permissions");
        }
        let mut perms = Vec::new();
        for k in &b.permissions {
            match Permission::from_key(k) {
                Some(Permission::Pause) => return invalid("pause is admin only"),
                Some(p) => {
                    if !perms.contains(&p) {
                        perms.push(p);
                    }
                }
                None => return invalid("unknown permission"),
            }
        }
        let (actor, ip, now) = (Self::actor(a), self.audit_ip(v.ip), (self.clock)());
        let res = self
            .db
            .run(move |c, k| {
                db::set_role_permissions(c, k, (&actor, ip.as_deref()), role, &perms, now)
            })
            .await;
        match res {
            Ok(changed) => {
                let now_perms = match self
                    .db
                    .run(move |c, _| db::role_perms(c).map(|m| m.list(role)))
                    .await
                {
                    Ok(p) => p,
                    Err(e) => return store_err(e),
                };
                ok(&json!({
                    "role": role.as_str(),
                    "permissions": now_perms,
                    "changed": changed.is_some(),
                }))
            }
            Err(e) => store_err(e),
        }
    }

    // ---- abuse rules ---------------------------------------------------------------

    async fn rule_create(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            name: String,
            metric: String,
            threshold: f64,
            window_secs: i64,
            action: String,
            #[serde(default)]
            enabled: bool,
            #[serde(default)]
            min_volume: i64,
            #[serde(default)]
            action_secs: Option<i64>,
        }
        if sh.access.is_none() {
            return internal();
        }
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let (Some(metric), Some(action)) = (Metric::parse(&b.metric), Action::parse(&b.action))
        else {
            return invalid("unknown metric or action");
        };
        let rule = Rule {
            id: 0,
            name: b.name.trim().to_owned(),
            enabled: b.enabled,
            metric,
            threshold: b.threshold,
            window_secs: b.window_secs,
            min_volume: b.min_volume,
            action,
            action_secs: b.action_secs,
            created_at: 0,
            updated_at: 0,
        };
        let (actor, ip, now) = (Self::actor(a), self.audit_ip(v.ip), (self.clock)());
        match self
            .db
            .run(move |c, k| rules::create(c, k, (&actor, ip.as_deref()), now, &rule))
            .await
        {
            Ok(r) => created(&r.to_json()),
            Err(e) => store_err(e),
        }
    }

    /// `PATCH /rules/{id}` changes the fields given; `PUT` (`full`) needs the whole rule.
    #[allow(clippy::too_many_arguments)]
    async fn rule_update(
        &self,
        sh: &Shared,
        v: &Visitor,
        a: &Authed,
        id: &str,
        h: &hyper::HeaderMap,
        body: &Bytes,
        full: bool,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            name: Option<String>,
            enabled: Option<bool>,
            metric: Option<String>,
            threshold: Option<f64>,
            window_secs: Option<i64>,
            min_volume: Option<i64>,
            action: Option<String>,
            // Absent = unchanged, `null` = until lifted by hand.
            #[serde(default, deserialize_with = "some_opt")]
            action_secs: Option<Option<i64>>,
        }
        let Some(id) = parse_id(id) else {
            return invalid("invalid rule id");
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let given = [
            b.name.is_some(),
            b.enabled.is_some(),
            b.metric.is_some(),
            b.threshold.is_some(),
            b.window_secs.is_some(),
            b.min_volume.is_some(),
            b.action.is_some(),
            b.action_secs.is_some(),
        ];
        if full && given.contains(&false) {
            return invalid("PUT needs every field; use PATCH for a partial change");
        }
        if !given.contains(&true) {
            return invalid("give at least one field");
        }
        let old = match access.store().read(move |c| rules::get(c, id)).await {
            Ok(Some(r)) => r,
            Ok(None) => return not_found("rule"),
            Err(e) => return store_err(e),
        };
        let metric = match b.metric.as_deref().map(Metric::parse) {
            None => old.metric,
            Some(Some(m)) => m,
            Some(None) => return invalid("unknown metric"),
        };
        let action = match b.action.as_deref().map(Action::parse) {
            None => old.action,
            Some(Some(x)) => x,
            Some(None) => return invalid("unknown action"),
        };
        let new = Rule {
            name: b.name.map_or(old.name.clone(), |n| n.trim().to_owned()),
            enabled: b.enabled.unwrap_or(old.enabled),
            metric,
            threshold: b.threshold.unwrap_or(old.threshold),
            window_secs: b.window_secs.unwrap_or(old.window_secs),
            min_volume: b.min_volume.unwrap_or(old.min_volume),
            action,
            action_secs: b.action_secs.unwrap_or(old.action_secs),
            ..old
        };
        let (actor, ip, now) = (Self::actor(a), self.audit_ip(v.ip), (self.clock)());
        match self
            .db
            .run(move |c, k| rules::update(c, k, (&actor, ip.as_deref()), now, id, &new))
            .await
        {
            Ok(Some(r)) => ok(&r.to_json()),
            Ok(None) => not_found("rule"),
            Err(e) => store_err(e),
        }
    }

    async fn rule_delete(&self, sh: &Shared, v: &Visitor, a: &Authed, id: &str) -> Resp {
        let Some(id) = parse_id(id) else {
            return invalid("invalid rule id");
        };
        if sh.access.is_none() {
            return internal();
        }
        let (actor, ip, now) = (Self::actor(a), self.audit_ip(v.ip), (self.clock)());
        match self
            .db
            .run(move |c, k| rules::delete(c, k, (&actor, ip.as_deref()), now, id))
            .await
        {
            Ok(true) => ok(&json!({ "ok": true })),
            Ok(false) => not_found("rule"),
            Err(e) => store_err(e),
        }
    }

    // ---- IP blocks and reserved names ----------------------------------------------

    async fn ipblocks_list(&self, sh: &Shared) -> Resp {
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT id, cidr, scope, reason, expires_at, created_at, created_by \
                     FROM ip_blocks ORDER BY id DESC LIMIT ?1",
                )?;
                let rows = st
                    .query_map([MAX_LISTED], ipblock_json)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await;
        match res {
            Ok(items) => ok(&json!({ "items": items })),
            Err(e) => store_err(e),
        }
    }

    async fn ipblock_add(
        &self,
        sh: &Shared,
        a: &Authed,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            cidr: String,
            scope: Option<String>,
            reason: Option<String>,
            expires_at: Option<i64>,
        }
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let scope = match b
            .scope
            .as_deref()
            .map_or(Some(BlockScope::All), BlockScope::parse)
        {
            Some(s) => s,
            None => return invalid("scope must be public, control or all"),
        };
        let reason = match clean_reason(b.reason) {
            Ok(r) => r,
            Err(r) => return r,
        };
        if b.cidr.trim().len() > 64 || !no_control(&b.cidr) {
            return invalid("invalid cidr");
        }
        if b.expires_at.is_some_and(|t| t <= (self.clock)()) {
            return invalid("expires_at must be in the future (unix milliseconds)");
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let id = match access
            .add_ip_block(
                &Self::actor(a),
                &b.cidr,
                scope,
                reason.as_deref(),
                b.expires_at,
            )
            .await
        {
            Ok(id) => id,
            Err(e) => return store_err(e),
        };
        let row = access
            .store()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT id, cidr, scope, reason, expires_at, created_at, created_by \
                     FROM ip_blocks WHERE id = ?1",
                    [id],
                    ipblock_json,
                )?)
            })
            .await;
        match row {
            Ok(j) => created(&j),
            Err(e) => store_err(e),
        }
    }

    async fn ipblock_remove(&self, sh: &Shared, a: &Authed, id: &str) -> Resp {
        let Some(id) = parse_id(id) else {
            return invalid("invalid block id");
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        match access.remove_ip_block(&Self::actor(a), id).await {
            Ok(true) => ok(&json!({ "ok": true })),
            Ok(false) => not_found("ip block"),
            Err(e) => store_err(e),
        }
    }

    async fn reserved_list(&self, sh: &Shared) -> Resp {
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT r.name, u.id, u.user_key, r.created_at, r.created_by \
                     FROM reserved_subdomains r JOIN users u ON u.id = r.user_id \
                     ORDER BY r.name LIMIT ?1",
                )?;
                let rows = st
                    .query_map([MAX_LISTED], |r| {
                        Ok(json!({
                            "name": r.get::<_, String>(0)?,
                            "user_id": r.get::<_, i64>(1)?,
                            "user_key": r.get::<_, String>(2)?,
                            "created_at": r.get::<_, i64>(3)?,
                            "created_by": r.get::<_, String>(4)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await;
        match res {
            Ok(items) => ok(&json!({ "items": items })),
            Err(e) => store_err(e),
        }
    }

    async fn reserved_add(
        &self,
        sh: &Shared,
        a: &Authed,
        h: &hyper::HeaderMap,
        body: &Bytes,
    ) -> Resp {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct B {
            name: String,
            user_id: i64,
        }
        let b: B = match body_of(h, body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let name = b.name.trim().to_ascii_lowercase();
        if name.len() > 63
            || !name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return invalid("name must be a-z, 0-9 and '-', at most 63 characters");
        }
        let Some(uid) = parse_id(&b.user_id.to_string()) else {
            return invalid("invalid user_id");
        };
        let u = match self.load_user(sh, &uid.to_string()).await {
            Ok(u) => u,
            Err(r) => return r,
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        match access.add_reserved(&Self::actor(a), &name, &u.key).await {
            Ok(()) => created(&json!({ "name": name, "user_id": u.id, "user_key": u.key })),
            Err(e) => store_err(e),
        }
    }

    async fn reserved_remove(&self, sh: &Shared, a: &Authed, name: &str) -> Resp {
        let name = name.to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 63
            || !name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return invalid("invalid name");
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        match access.remove_reserved(&Self::actor(a), &name).await {
            Ok(true) => ok(&json!({ "ok": true })),
            Ok(false) => not_found("reserved name"),
            Err(e) => store_err(e),
        }
    }
}

fn ipblock_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "cidr": r.get::<_, String>(1)?,
        "scope": r.get::<_, String>(2)?,
        "reason": r.get::<_, Option<String>>(3)?,
        "expires_at": ts_of(r.get::<_, Option<i64>>(4)?),
        "created_at": r.get::<_, i64>(5)?,
        "created_by": r.get::<_, String>(6)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::users::{create_user, UserStatus};
    use crate::store::Store;

    #[test]
    fn ids_and_hostlike() {
        assert_eq!(parse_id("42"), Some(42));
        for bad in ["", "0", "-1", "1a", "+1", " 1", "99999999999999999999"] {
            assert_eq!(parse_id(bad), None, "{bad}");
        }
        assert!(host_like("a-b.test.local", 253) && host_like("tcp:80", 253));
        assert!(!host_like("A.b", 253) && !host_like("a/b", 253) && !host_like("", 253));
    }

    #[test]
    fn query_rules() {
        let m = query_map(Some("limit=5&q=a%20b&status="), &["limit", "q", "status"]).unwrap();
        assert_eq!(m.get("q").map(String::as_str), Some("a b"));
        assert!(!m.contains_key("status"), "empty means absent");
        assert!(query_map(Some("x=1"), &["limit"]).is_err());
        assert!(query_map(Some("limit=1&limit=2"), &["limit"]).is_err());
        assert!(query_map(Some("q=%00"), &["q"]).is_err());
        assert!(query_map(Some(&"a=1&".repeat(400)), &["a"]).is_err());
        assert_eq!(limit_of(&HashMap::new()).unwrap(), DEFAULT_LIMIT);
        for bad in ["0", "201", "x", "-1"] {
            let m = HashMap::from([("limit".to_owned(), bad.to_owned())]);
            assert!(limit_of(&m).is_err(), "{bad}");
        }
    }

    #[test]
    fn last_admin_counts_only_admins_who_can_sign_in() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Store::open(d.path()).unwrap().writer_connection().unwrap();
        create_user(
            &mut c,
            None,
            "a",
            1,
            "github:root",
            UserStatus::Active,
            Role::Admin,
        )
        .unwrap();
        assert_eq!(other_admins(&c, "github:root").unwrap(), 0);
        assert_eq!(other_admins(&c, "github:someone-else").unwrap(), 1);
        create_user(
            &mut c,
            None,
            "a",
            1,
            "github:two",
            UserStatus::Active,
            Role::Admin,
        )
        .unwrap();
        assert_eq!(other_admins(&c, "github:root").unwrap(), 1);
        c.execute(
            "UPDATE users SET status='blocked' WHERE user_key='github:two'",
            [],
        )
        .unwrap();
        assert_eq!(
            other_admins(&c, "github:root").unwrap(),
            0,
            "blocked admin does not count"
        );
        c.execute(
            "INSERT INTO admin_identities (identity, provider, display, role, created_at, updated_at) \
             VALUES ('local:ops','local','ops','admin',1,1)",
            [],
        )
        .unwrap();
        assert_eq!(
            other_admins(&c, "github:root").unwrap(),
            1,
            "console-only admin counts"
        );
        c.execute(
            "INSERT INTO admin_credentials (identity, username, phc, must_change, disabled, created_at) \
             VALUES ('local:ops','ops','x',0,1,1)",
            [],
        )
        .unwrap();
        assert_eq!(
            other_admins(&c, "github:root").unwrap(),
            0,
            "disabled local admin does not"
        );
    }
}
