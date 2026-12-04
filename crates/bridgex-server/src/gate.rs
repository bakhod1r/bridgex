//! Registration gate (ADMIN_PLAN section 6): panel tokens, the users snapshot, IP blocks and the
//! `GatedAuth` wrapper that decides who may open tunnels.
//!
//! Decisions are made from in-memory snapshots, never from a database read on the control path.
//! Every admin mutation goes through [`Access`], which commits it (with its audit row) and then
//! rebuilds the snapshots; a block also kicks the user's live tunnels at once.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::admin_web::perm::Role;
use crate::auth::{AuthError, Authenticator, UserId, VerifyFuture, MAX_TOKEN_LEN};
use crate::config::RegistrationMode;
use crate::registry::{Registry, UserLimits};
use crate::store::admin::AdminDb;
use crate::store::audit::AuditKey;
use crate::store::users::{
    self, BlockRow, BlockScope, LimitsPatch, NewToken, TokenRow, UserRow, UserStatus, TOKEN_PREFIX,
};
use crate::store::writer::{Clock, Event, EventSink};
use crate::store::{Store, StoreError};

pub const MSG_PENDING: &str = "account pending approval; ask the server admin";
pub const MSG_BLOCKED: &str = "account blocked";
/// Same user's repeated attempts emit one `Register` event per this window.
const REGISTER_DEDUP: Duration = Duration::from_secs(60);
const MAX_RECENT: usize = 10_000;

tokio::task_local! {
    /// Control peer address while a token is being verified (for the `Register` audit row).
    pub static PEER_IP: IpAddr;
}

/// Immutable view of the access tables.
#[derive(Default)]
pub struct Snapshots {
    users: HashMap<String, UserRow>,
    tokens: Vec<TokenRow>,
    blocks: Vec<BlockRow>,
}

/// Construction inputs for [`Access`].
pub struct AccessParams {
    pub store: Store,
    pub db: AdminDb,
    pub registry: Arc<Registry>,
    pub mode: RegistrationMode,
    /// `registration.default_max_tunnels`; `0` = server default.
    pub default_max_tunnels: usize,
    pub clock: Clock,
    pub events: Option<EventSink>,
}

pub struct Access {
    store: Store,
    db: AdminDb,
    registry: Arc<Registry>,
    mode: RegistrationMode,
    default_max_tunnels: usize,
    clock: Clock,
    events: Option<EventSink>,
    snap: RwLock<Arc<Snapshots>>,
    reload_lock: tokio::sync::Mutex<()>,
    recent: DashMap<String, Instant>,
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a unix-millisecond timestamp.
pub fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn usize_pos(v: Option<i64>) -> Option<usize> {
    v.filter(|v| *v > 0).and_then(|v| usize::try_from(v).ok())
}

impl Access {
    /// Loads the snapshots and pushes the reserved names into the registry.
    pub async fn new(p: AccessParams) -> Result<Arc<Self>, StoreError> {
        let a = Arc::new(Self {
            store: p.store,
            db: p.db,
            registry: p.registry,
            mode: p.mode,
            default_max_tunnels: p.default_max_tunnels,
            clock: p.clock,
            events: p.events,
            snap: RwLock::new(Arc::new(Snapshots::default())),
            reload_lock: tokio::sync::Mutex::new(()),
            recent: DashMap::new(),
        });
        a.reload().await?;
        Ok(a)
    }

    fn snap(&self) -> Arc<Snapshots> {
        Arc::clone(&self.snap.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Rebuilds every snapshot from the database (also on `SIGHUP`). Serialised so an older
    /// read can never overwrite a newer one.
    pub async fn reload(&self) -> Result<(), StoreError> {
        let _g = self.reload_lock.lock().await;
        let (users, tokens, blocks, reserved) = self
            .store
            .read(|c| {
                Ok((
                    users::load_users(c)?,
                    users::load_tokens(c)?,
                    users::load_ip_blocks(c)?,
                    users::load_reserved(c)?,
                ))
            })
            .await?;
        let snap = Snapshots {
            users: users.into_iter().map(|u| (u.user_key.clone(), u)).collect(),
            tokens,
            blocks,
        };
        *self.snap.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snap);
        self.registry.set_reserved(reserved);
        Ok(())
    }

    /// Commit one store mutation on the write connection, then refresh the snapshots.
    async fn mutate<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, Option<&AuditKey>, i64) -> Result<T, StoreError>
            + Send
            + 'static,
    {
        let now = (self.clock)();
        let out = self.db.run(move |c, k| f(c, k, now)).await?;
        self.reload().await?;
        Ok(out)
    }

    // ---- decisions -------------------------------------------------------------------

    fn register(&self, user_key: &str, auto_approve: bool) {
        let Some(ev) = &self.events else { return };
        let now = Instant::now();
        if self.recent.len() >= MAX_RECENT {
            self.recent
                .retain(|_, t| now.duration_since(*t) < REGISTER_DEDUP);
            if self.recent.len() >= MAX_RECENT {
                return;
            }
        }
        let fresh = match self.recent.entry(user_key.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(mut e) => {
                if now.duration_since(*e.get()) < REGISTER_DEDUP {
                    false
                } else {
                    e.insert(now);
                    true
                }
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(now);
                true
            }
        };
        if !fresh {
            return;
        }
        let display = user_key.split_once(':').map(|(_, s)| s.to_owned());
        ev.emit(Event::Register {
            user_key: Arc::from(user_key),
            display,
            auto_approve,
            ip: PEER_IP
                .try_with(|ip| *ip)
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            ts: (self.clock)(),
        });
    }

    /// The gate: `Ok` lets `user` open tunnels, `Err` carries the message for the client.
    /// `hint` is the identity provider's auto-approve verdict.
    pub fn admit(&self, user: &UserId, hint: Option<bool>) -> Result<(), String> {
        let key = user.as_str();
        let is_file = !key.contains(':');
        let now = (self.clock)();
        match self.snap().users.get(key) {
            Some(u) => match u.status {
                UserStatus::Blocked => Err(MSG_BLOCKED.to_owned()),
                UserStatus::Suspended => match u.suspended_until {
                    Some(t) if t > now => Err(format!("account suspended until {}", rfc3339(t))),
                    Some(_) => Ok(()),
                    None => Err("account suspended".to_owned()),
                },
                UserStatus::Pending | UserStatus::Rejected
                    if self.mode == RegistrationMode::Approval && !is_file && !u.source_file =>
                {
                    Err(MSG_PENDING.to_owned())
                }
                _ => Ok(()),
            },
            None if is_file => {
                // tokens.toml user: always allowed; mirror row so an admin can block it.
                self.register(key, true);
                Ok(())
            }
            None if self.mode == RegistrationMode::AllowList => Ok(()),
            None => match hint {
                Some(true) => {
                    self.register(key, true);
                    Ok(())
                }
                Some(false) => {
                    self.register(key, false);
                    Err(MSG_PENDING.to_owned())
                }
                None => Err(MSG_PENDING.to_owned()),
            },
        }
    }

    /// Quotas attached to `user`'s registrations.
    pub fn limits_for(&self, user: &UserId) -> UserLimits {
        let key = user.as_str();
        let snap = self.snap();
        let Some(u) = snap.users.get(key) else {
            return UserLimits::default();
        };
        let default_max = (self.mode == RegistrationMode::Approval
            && self.default_max_tunnels > 0
            && !u.source_file
            && key.contains(':'))
        .then_some(self.default_max_tunnels);
        UserLimits {
            max_tunnels: usize_pos(u.limits.max_tunnels).or(default_max),
            max_conns_per_tunnel: usize_pos(u.limits.max_conns_per_tunnel),
            requests_per_min: u
                .limits
                .requests_per_min
                .and_then(|v| u32::try_from(v).ok()),
            reserved_only: u.limits.reserved_only,
        }
    }

    /// Whether `ip` is covered by a live block that applies to `scope` traffic.
    pub fn ip_blocked(&self, ip: IpAddr, scope: BlockScope) -> bool {
        let snap = self.snap();
        if snap.blocks.is_empty() {
            return false;
        }
        let now = (self.clock)();
        snap.blocks.iter().any(|b| {
            b.scope.covers(scope) && b.expires_at.map_or(true, |t| t > now) && b.cidr.contains(ip)
        })
    }

    /// Owner of a live panel token, comparing every stored hash in constant time.
    fn find_token(&self, token: &str) -> Option<String> {
        let want: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let snap = self.snap();
        let mut found = None;
        for t in &snap.tokens {
            if bool::from(t.sha256.ct_eq(&want)) {
                found = Some(t.user_key.clone());
            }
        }
        found
    }

    // ---- mutations (A6 wires these to HTTP) ------------------------------------------

    pub async fn create_user(
        &self,
        actor: &str,
        user_key: &str,
        status: UserStatus,
        role: Role,
    ) -> Result<i64, StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::create_user(c, k, &actor, ts, &uk, status, role))
            .await
    }

    pub async fn approve(&self, actor: &str, user_key: &str) -> Result<(), StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::approve(c, k, &actor, ts, &uk))
            .await
    }

    pub async fn reject(
        &self,
        actor: &str,
        user_key: &str,
        reason: Option<&str>,
    ) -> Result<(), StoreError> {
        let (actor, uk, reason) = (
            actor.to_owned(),
            user_key.to_owned(),
            reason.map(str::to_owned),
        );
        self.mutate(move |c, k, ts| users::reject(c, k, &actor, ts, &uk, reason.as_deref()))
            .await
    }

    pub async fn reconsider(&self, actor: &str, user_key: &str) -> Result<(), StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::reconsider(c, k, &actor, ts, &uk))
            .await
    }

    /// Blocks the user, refuses their new logins and kicks their live tunnels now. Returns the
    /// number of tunnels kicked.
    pub async fn block_user(
        &self,
        actor: &str,
        user_key: &str,
        reason: Option<&str>,
    ) -> Result<usize, StoreError> {
        let (actor, uk, reason) = (
            actor.to_owned(),
            user_key.to_owned(),
            reason.map(str::to_owned),
        );
        let uk2 = uk.clone();
        self.mutate(move |c, k, ts| users::block(c, k, &actor, ts, &uk2, reason.as_deref()))
            .await?;
        Ok(self.registry.kick_user(&uk, MSG_BLOCKED))
    }

    pub async fn unblock_user(&self, actor: &str, user_key: &str) -> Result<(), StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::unblock(c, k, &actor, ts, &uk))
            .await
    }

    pub async fn set_role(
        &self,
        actor: &str,
        user_key: &str,
        role: Role,
    ) -> Result<(), StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::set_role(c, k, &actor, ts, &uk, role))
            .await
    }

    pub async fn set_limits(
        &self,
        actor: &str,
        user_key: &str,
        limits: LimitsPatch,
    ) -> Result<(), StoreError> {
        let (actor, uk) = (actor.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::set_limits(c, k, &actor, ts, &uk, &limits))
            .await
    }

    /// The plaintext in the result is the only copy; show it once.
    pub async fn create_token(
        &self,
        actor: &str,
        user_key: &str,
        label: &str,
    ) -> Result<NewToken, StoreError> {
        let (actor, uk, label) = (actor.to_owned(), user_key.to_owned(), label.to_owned());
        self.mutate(move |c, k, ts| users::create_token(c, k, &actor, ts, &uk, &label))
            .await
    }

    pub async fn revoke_token(&self, actor: &str, token_id: i64) -> Result<bool, StoreError> {
        let actor = actor.to_owned();
        self.mutate(move |c, k, ts| users::revoke_token(c, k, &actor, ts, token_id))
            .await
    }

    pub async fn add_ip_block(
        &self,
        actor: &str,
        cidr: &str,
        scope: BlockScope,
        reason: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<i64, StoreError> {
        let (actor, cidr, reason) = (actor.to_owned(), cidr.to_owned(), reason.map(str::to_owned));
        self.mutate(move |c, k, ts| {
            users::add_ip_block(
                c,
                k,
                &actor,
                ts,
                &cidr,
                scope,
                reason.as_deref(),
                expires_at,
            )
        })
        .await
    }

    pub async fn remove_ip_block(&self, actor: &str, id: i64) -> Result<bool, StoreError> {
        let actor = actor.to_owned();
        self.mutate(move |c, k, ts| users::remove_ip_block(c, k, &actor, ts, id))
            .await
    }

    pub async fn add_reserved(
        &self,
        actor: &str,
        name: &str,
        user_key: &str,
    ) -> Result<(), StoreError> {
        let (actor, name, uk) = (actor.to_owned(), name.to_owned(), user_key.to_owned());
        self.mutate(move |c, k, ts| users::add_reserved(c, k, &actor, ts, &name, &uk))
            .await
    }

    pub async fn remove_reserved(&self, actor: &str, name: &str) -> Result<bool, StoreError> {
        let (actor, name) = (actor.to_owned(), name.to_owned());
        self.mutate(move |c, k, ts| users::remove_reserved(c, k, &actor, ts, &name))
            .await
    }
}

/// Panel-issued `bx_` tokens, checked against the in-memory snapshot (SHA-256 only).
pub struct DbTokenAuth {
    access: Arc<Access>,
}

impl DbTokenAuth {
    pub fn new(access: Arc<Access>) -> Self {
        Self { access }
    }
}

impl Authenticator for DbTokenAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async move {
            if !token.starts_with(TOKEN_PREFIX) || token.len() > MAX_TOKEN_LEN {
                return Err(AuthError::InvalidToken);
            }
            self.access
                .find_token(token)
                .map(|k| UserId::from(k.as_str()))
                .ok_or(AuthError::InvalidToken)
        })
    }
}

/// Wraps the authenticator chain with the registration decision.
pub struct GatedAuth {
    inner: Arc<dyn Authenticator>,
    access: Arc<Access>,
}

impl GatedAuth {
    pub fn new(inner: Arc<dyn Authenticator>, access: Arc<Access>) -> Self {
        Self { inner, access }
    }
}

impl Authenticator for GatedAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async move {
            let user = self.inner.verify(token).await?;
            let hint = self.inner.auto_approve_hint(user.as_str());
            self.access.admit(&user, hint).map_err(AuthError::Denied)?;
            Ok(user)
        })
    }

    fn auto_approve_hint(&self, user: &str) -> Option<bool> {
        self.inner.auto_approve_hint(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_709_210_096_000), "2024-02-29T12:34:56Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(-1000), "1969-12-31T23:59:59Z");
    }
}
