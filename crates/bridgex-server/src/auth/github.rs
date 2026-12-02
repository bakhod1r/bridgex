//! GitHub authenticator.
//!
//! The client runs the OAuth device flow itself (public client id, no server-side secret) and
//! sends the resulting access token as `github:<token>`. The server verifies it with
//! `GET /user`, optionally checks org membership with `GET /user/orgs`, and caches the verdict
//! for a TTL keyed by a hash of the token (the token itself is never stored or logged).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use reqwest::{header, redirect, Client, Response, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{AuthError, Authenticator, UserId, VerifyFuture};
use crate::config::GithubConfig;

/// Wire prefix that routes a token to this backend.
pub const TOKEN_PREFIX: &str = "github:";
/// GitHub tokens are short; anything longer is garbage and never leaves the process.
const MAX_GITHUB_TOKEN_LEN: usize = 255;
/// Cap on any GitHub response body we are willing to buffer.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_LOGIN_LEN: usize = 39;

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
        }
    }
}

struct Cached {
    /// `None` = token rejected (invalid or not on the allow-list).
    user: Option<UserId>,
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

pub struct GithubAuth {
    http: Client,
    opts: GithubOptions,
    cache: DashMap<[u8; 32], Cached>,
}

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
            opts,
            cache: DashMap::new(),
        })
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
            return hit.ok_or(AuthError::InvalidToken);
        }
        // Backend failures (network, 5xx, rate limit) propagate and are not cached.
        let verdict = self.lookup(raw).await?;
        let ttl = if verdict.is_some() {
            self.opts.cache_ttl
        } else {
            self.opts.negative_ttl
        };
        self.cache_put(key, verdict.clone(), ttl);
        verdict.ok_or(AuthError::InvalidToken)
    }

    fn cache_get(&self, key: &[u8; 32]) -> Option<Option<UserId>> {
        let entry = self.cache.get(key)?;
        if entry.expires > Instant::now() {
            return Some(entry.user.clone());
        }
        drop(entry);
        self.cache
            .remove_if(key, |_, e| e.expires <= Instant::now());
        None
    }

    fn cache_put(&self, key: [u8; 32], user: Option<UserId>, ttl: Duration) {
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
    async fn lookup(&self, token: &str) -> Result<Option<UserId>, AuthError> {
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
        if !self.is_allowed(token, &login).await? {
            tracing::info!(login = %login, "github user not on allow-list");
            return Ok(None);
        }
        Ok(Some(UserId::from(format!("github:{login}").as_str())))
    }

    async fn is_allowed(&self, token: &str, login: &str) -> Result<bool, AuthError> {
        if self.opts.allow_any_user || self.opts.allowed_users.contains(login) {
            return Ok(true);
        }
        if self.opts.allowed_orgs.is_empty() {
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
        Ok(orgs.iter().any(|o| {
            self.opts
                .allowed_orgs
                .contains(&o.login.to_ascii_lowercase())
        }))
    }

    async fn get(&self, token: &str, path: &str) -> Result<Response, AuthError> {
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

fn valid_login(l: &str) -> bool {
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
