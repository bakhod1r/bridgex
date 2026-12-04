//! GitHub authenticator.
//!
//! The client runs the OAuth device flow itself (public client id, no server-side secret) and
//! sends the resulting access token as `github:<token>`. The server verifies it with
//! `GET /user`, optionally checks org membership with `GET /user/orgs`, and caches the verdict
//! for a TTL keyed by a hash of the token (the token itself is never stored or logged).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use dashmap::DashMap;
use reqwest::{header, redirect, Client, Response, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::{AuthError, Authenticator, UserId, VerifyFuture};
use crate::config::GithubConfig;

/// Wire prefix that routes a token to this backend.
pub const TOKEN_PREFIX: &str = "github:";
/// GitHub tokens are short; anything longer is garbage and never leaves the process.
const MAX_GITHUB_TOKEN_LEN: usize = 255;
/// Cap on any GitHub response body we are willing to buffer.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_LOGIN_LEN: usize = 39;
/// Default global cap on outbound GitHub API calls per minute (audit L4).
pub const DEFAULT_OUTBOUND_PER_MIN: u32 = 30;

#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    #[error("cannot build GitHub HTTP client: {0}")]
    Client(reqwest::Error),
}

/// Runtime knobs, derived from [`GithubConfig`] (tests set sub-second values directly).
#[derive(Debug, Clone)]
pub struct GithubOptions {
    pub api_base: String,
    /// Lowercase logins.
    pub allowed_users: HashSet<String>,
    /// Lowercase org logins; membership is read from `/user/orgs` (needs `read:org`).
    pub allowed_orgs: HashSet<String>,
    pub allow_any_user: bool,
    pub cache_ttl: Duration,
    pub negative_ttl: Duration,
    pub request_timeout: Duration,
    pub max_cache_entries: usize,
    /// Global outbound GitHub API calls per minute; `0` disables the limit. An empty bucket
    /// fails fast with `AuthError::Backend` instead of queueing.
    pub outbound_per_min: u32,
}

impl From<&GithubConfig> for GithubOptions {
    fn from(c: &GithubConfig) -> Self {
        let lower = |v: &[String]| v.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
        Self {
            api_base: c.api_base.trim_end_matches('/').to_owned(),
            allowed_users: lower(&c.allowed_users),
            allowed_orgs: lower(&c.allowed_orgs),
            allow_any_user: c.allow_any_user,
            cache_ttl: Duration::from_secs(c.cache_ttl_secs),
            negative_ttl: Duration::from_secs(c.negative_cache_secs),
            request_timeout: Duration::from_secs(c.request_timeout_secs),
            max_cache_entries: 10_000,
            outbound_per_min: DEFAULT_OUTBOUND_PER_MIN,
        }
    }
}

/// A verified identity and whether it is on an auto-approve list.
type Verdict = (UserId, bool);

struct Cached {
    /// `None` = token rejected (invalid or not on the allow-list).
    user: Option<Verdict>,
    expires: Instant,
}

#[derive(Deserialize)]
struct GhUser {
    login: String,
}

#[derive(Deserialize)]
struct GhOrg {
    login: String,
}

/// Allow-lists that can be swapped on `SIGHUP`.
#[derive(Debug, Clone)]
struct Lists {
    users: HashSet<String>,
    orgs: HashSet<String>,
    any_user: bool,
}

impl Lists {
    fn from_opts(o: &GithubOptions) -> Self {
        Self {
            users: o.allowed_users.clone(),
            orgs: o.allowed_orgs.clone(),
            any_user: o.allow_any_user,
        }
    }
}

/// Global token bucket for outbound calls; never waits, a miss means "refuse now".
struct OutboundBucket {
    per_min: u32,
    state: Mutex<(f64, Instant)>,
}

impl OutboundBucket {
    fn new(per_min: u32) -> Self {
        Self {
            per_min,
            state: Mutex::new((f64::from(per_min), Instant::now())),
        }
    }

    fn try_take(&self) -> bool {
        if self.per_min == 0 {
            return true;
        }
        let cap = f64::from(self.per_min);
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + elapsed * cap / 60.0).min(cap);
        st.1 = now;
        if st.0 >= 1.0 {
            st.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct GithubAuth {
    http: Client,
    opts: GithubOptions,
    lists: RwLock<Arc<Lists>>,
    outbound: OutboundBucket,
    cache: DashMap<[u8; 32], Cached>,
    /// Registration gate mode: every valid GitHub account authenticates and the allow-lists
    /// only decide auto-approval (reported through `auto_approve_hint`).
    identity_mode: bool,
    hints: DashMap<String, bool>,
}

/// Most unconsumed auto-approve hints kept; beyond it new ones are skipped (fail closed).
const MAX_HINTS: usize = 10_000;

impl GithubAuth {
    pub fn new(opts: GithubOptions) -> Result<Self, GithubError> {
        let http = Client::builder()
            .timeout(opts.request_timeout)
            .connect_timeout(opts.request_timeout.min(Duration::from_secs(5)))
            // The token must only ever go to the configured host.
            .redirect(redirect::Policy::none())
            .user_agent(concat!("bridgex-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| GithubError::Client(e.without_url()))?;
        Ok(Self {
            http,
            lists: RwLock::new(Arc::new(Lists::from_opts(&opts))),
            outbound: OutboundBucket::new(opts.outbound_per_min),
            opts,
            cache: DashMap::new(),
            identity_mode: false,
            hints: DashMap::new(),
        })
    }

    /// Turns on identity mode (`registration.mode = "approval"`). Call before sharing.
    #[must_use]
    pub fn with_identity_mode(mut self, on: bool) -> Self {
        self.identity_mode = on;
        self
    }

    /// Swap in the allow-lists from `cfg` (SIGHUP) and drop cached verdicts so removed users
    /// lose access immediately. Other settings need a restart.
    pub fn reload_lists(&self, cfg: &GithubConfig) {
        let o = GithubOptions::from(cfg);
        *self.lists.write().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(Lists::from_opts(&o));
        self.cache.clear();
    }

    fn lists(&self) -> Arc<Lists> {
        Arc::clone(&self.lists.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn from_config(cfg: &GithubConfig) -> Result<Self, GithubError> {
        Self::new(GithubOptions::from(cfg))
    }

    async fn verify_inner(&self, token: &str) -> Result<UserId, AuthError> {
        let raw = token
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(AuthError::InvalidToken)?;
        if !plausible_token(raw) {
            return Err(AuthError::InvalidToken);
        }
        let key: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        if let Some(hit) = self.cache_get(&key) {
            return self.finish(hit);
        }
        // Backend failures (network, 5xx, rate limit) propagate and are not cached.
        let verdict = self.lookup(raw).await?;
        let ttl = if verdict.is_some() {
            self.opts.cache_ttl
        } else {
            self.opts.negative_ttl
        };
        self.cache_put(key, verdict.clone(), ttl);
        self.finish(verdict)
    }

    fn finish(&self, verdict: Option<Verdict>) -> Result<UserId, AuthError> {
        let (user, auto) = verdict.ok_or(AuthError::InvalidToken)?;
        if self.identity_mode
            && (self.hints.len() < MAX_HINTS || self.hints.contains_key(user.as_str()))
        {
            self.hints.insert(user.as_str().to_owned(), auto);
        }
        Ok(user)
    }

    fn cache_get(&self, key: &[u8; 32]) -> Option<Option<Verdict>> {
        let entry = self.cache.get(key)?;
        if entry.expires > Instant::now() {
            return Some(entry.user.clone());
        }
        drop(entry);
        self.cache
            .remove_if(key, |_, e| e.expires <= Instant::now());
        None
    }

    fn cache_put(&self, key: [u8; 32], user: Option<Verdict>, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        if self.cache.len() >= self.opts.max_cache_entries {
            let now = Instant::now();
            self.cache.retain(|_, e| e.expires > now);
            if self.cache.len() >= self.opts.max_cache_entries {
                return; // full of live entries: skip caching rather than grow unbounded
            }
        }
        self.cache.insert(
            key,
            Cached {
                user,
                expires: Instant::now() + ttl,
            },
        );
    }

    /// `Ok(None)` = GitHub rejected the token or the user is not allowed.
    async fn lookup(&self, token: &str) -> Result<Option<Verdict>, AuthError> {
        let resp = self.get(token, "/user").await?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => return Ok(None),
            s => return Err(backend(format!("GitHub /user returned {s}"))),
        }
        let user: GhUser = parse_json(resp).await?;
        let login = user.login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Err(backend("GitHub returned an invalid login"));
        }
        let listed = self.is_allowed(token, &login).await?;
        if !listed && !self.identity_mode {
            tracing::info!(login = %login, "github user not on allow-list");
            return Ok(None);
        }
        Ok(Some((
            UserId::from(format!("github:{login}").as_str()),
            listed,
        )))
    }

    async fn is_allowed(&self, token: &str, login: &str) -> Result<bool, AuthError> {
        let lists = self.lists();
        if lists.any_user || lists.users.contains(login) {
            return Ok(true);
        }
        if lists.orgs.is_empty() {
            return Ok(false);
        }
        let resp = self.get(token, "/user/orgs?per_page=100").await?;
        match resp.status() {
            StatusCode::OK => {}
            // Token lacks `read:org`: cannot prove membership, so deny.
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                tracing::warn!(login = %login, "cannot read org membership (token needs read:org)");
                return Ok(false);
            }
            s => return Err(backend(format!("GitHub /user/orgs returned {s}"))),
        }
        let orgs: Vec<GhOrg> = parse_json(resp).await?;
        Ok(orgs
            .iter()
            .any(|o| lists.orgs.contains(&o.login.to_ascii_lowercase())))
    }

    async fn get(&self, token: &str, path: &str) -> Result<Response, AuthError> {
        if !self.outbound.try_take() {
            return Err(backend("GitHub lookups rate limited; try again shortly"));
        }
        self.http
            .get(format!("{}{path}", self.opts.api_base))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|e| backend(format!("GitHub request failed: {}", e.without_url())))
    }
}

impl Authenticator for GithubAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(self.verify_inner(token))
    }

    fn auto_approve_hint(&self, user: &str) -> Option<bool> {
        self.hints.get(user).map(|v| *v)
    }
}

fn backend(msg: impl Into<String>) -> AuthError {
    AuthError::Backend(msg.into())
}

/// Visible-ASCII token characters only; blocks header injection and absurd input.
fn plausible_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_GITHUB_TOKEN_LEN
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn valid_login(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= MAX_LOGIN_LEN
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

async fn parse_json<T: serde::de::DeserializeOwned>(mut resp: Response) -> Result<T, AuthError> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| backend(format!("GitHub body read failed: {}", e.without_url())))?
    {
        if buf.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(backend("GitHub response too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|_| backend("GitHub returned malformed JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(per_min: u32) -> GithubOptions {
        GithubOptions {
            // Nothing listens here: any request that is sent fails with a connect error.
            api_base: "http://127.0.0.1:1".to_owned(),
            allowed_users: HashSet::new(),
            allowed_orgs: HashSet::new(),
            allow_any_user: true,
            cache_ttl: Duration::from_secs(60),
            negative_ttl: Duration::from_secs(60),
            request_timeout: Duration::from_secs(2),
            max_cache_entries: 100,
            outbound_per_min: per_min,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn empty_outbound_bucket_returns_backend_fast_and_refills() {
        let auth = GithubAuth::new(opts(2)).unwrap();
        let msg = |r: Result<UserId, AuthError>| match r {
            Err(AuthError::Backend(m)) => m,
            other => panic!("expected Backend, got {other:?}"),
        };
        // The first two calls spend the bucket (and fail at connect).
        assert!(!msg(auth.verify("github:tokenaaaa").await).contains("rate limited"));
        assert!(!msg(auth.verify("github:tokenbbbb").await).contains("rate limited"));
        let t0 = Instant::now();
        assert!(msg(auth.verify("github:tokencccc").await).contains("rate limited"));
        assert_eq!(Instant::now(), t0, "rate-limit miss must not wait");
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(!msg(auth.verify("github:tokendddd").await).contains("rate limited"));
    }

    #[test]
    fn reload_lists_swaps_lists_and_clears_cache() {
        let mut cfg = GithubConfig {
            enabled: true,
            allowed_users: vec!["Alice".into()],
            ..GithubConfig::default()
        };
        let auth = GithubAuth::from_config(&cfg).unwrap();
        auth.cache_put([1; 32], None, Duration::from_secs(60));
        assert!(auth.lists().users.contains("alice"));
        cfg.allowed_users = vec!["bob".into()];
        cfg.allowed_orgs = vec!["Acme".into()];
        auth.reload_lists(&cfg);
        let l = auth.lists();
        assert!(l.users.contains("bob") && !l.users.contains("alice"));
        assert!(l.orgs.contains("acme"));
        assert!(auth.cache.is_empty());
    }
}
