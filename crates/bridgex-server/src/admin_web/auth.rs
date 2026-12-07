//! Console authentication: the OAuth login flow, sessions, CSRF/Origin checks, login rate
//! limits and the `/admin/api` authorization gate (ADMIN_PLAN sections 7, 7a, 7d, 7e).
//!
//! Security shape:
//! - `__Host-bx_session` is 32 random bytes; only `sha256(cookie)` is stored.
//! - The OAuth `state` and PKCE verifier live in a short-lived `__Host-bx_oauth` cookie and
//!   the state is also remembered server side (single use), so a callback cannot be replayed.
//! - Every non-GET API call needs the per-session CSRF token and an `Origin` equal to the
//!   console origin.
//! - Every API route is looked up in the static table in [`super::perm`]; unlisted is denied.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{
    HeaderMap, HeaderValue, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE, USER_AGENT,
};
use hyper::{Method, Request, Response, StatusCode};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::local::{self as localpw, LocalAuth};
use super::oidc::{GoogleWeb, GoogleWebOptions};
use super::perm::{self, Access, Role, RolePerms};
use super::provider::{
    GithubWeb, GithubWebOptions, Identity, LoginError, Secret, WebLoginProvider,
};
use super::{reply, text, Visitor};
use crate::config::{Config, IpMode};
use crate::ratelimit::RateLimiter;
use crate::store::admin::{self as db, AdminDb, AuditRow, NewSession};
use crate::store::local as creds;
use crate::store::truncate_ip;
use crate::store::writer::Clock;

pub const SESSION_COOKIE: &str = "__Host-bx_session";
pub const OAUTH_COOKIE: &str = "__Host-bx_oauth";
const CSRF_HEADER: &str = "x-csrf-token";
/// A console `Cookie` header larger than this is ignored entirely (M7 cookie-bomb defence).
const MAX_COOKIE_HEADER: usize = 8 * 1024;
const OAUTH_TTL_MS: i64 = 10 * 60 * 1000;
const MAX_PENDING: usize = 10_000;
/// `last_seen_at` moves at most this often.
const TOUCH_EVERY_MS: i64 = 60_000;
const SID_LEN: usize = 43;
/// Largest accepted JSON body on the sign-in and password endpoints.
pub(crate) const MAX_AUTH_BODY: usize = 4 * 1024;

const SESSION_SET_ATTRS: &str = "; Secure; HttpOnly; SameSite=Strict; Path=/";
const OAUTH_SET_ATTRS: &str = "; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600";

/// Unpadded base64url.
pub fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(char::from(A[(n >> 18) as usize & 63]));
        out.push(char::from(A[(n >> 12) as usize & 63]));
        if c.len() > 1 {
            out.push(char::from(A[(n >> 6) as usize & 63]));
        }
        if c.len() > 2 {
            out.push(char::from(A[n as usize & 63]));
        }
    }
    out
}

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b64url(&b)
}

fn sha(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

/// CSRF token of a session: derived from the cookie value, so it is bound to that session,
/// can be re-issued by `GET /session` and is never stored in clear (only its hash is).
pub fn csrf_token(session_cookie: &str) -> String {
    b64url(&sha(format!("bridgex-csrf-v1:{session_cookie}").as_bytes()))
}

fn valid_sid(s: &str) -> bool {
    s.len() == SID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The value of cookie `name`, or `None` when absent, duplicated, or the header is oversized.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for h in headers.get_all(COOKIE) {
        if h.len() > MAX_COOKIE_HEADER {
            return None;
        }
        let s = h.to_str().ok()?;
        for pair in s.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == name {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(v.to_owned());
                }
            }
        }
    }
    found
}

pub(super) fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_get(q: Option<&str>, key: &str) -> Option<String> {
    q?.split('&').find_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (k == key).then(|| pct_decode(v))
    })
}

pub(super) fn json(status: StatusCode, v: &serde_json::Value) -> Response<Full<Bytes>> {
    reply(status, "application/json", v.to_string())
}

pub(super) fn api_error(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
    json(
        status,
        &serde_json::json!({ "error": { "code": code, "message": message } }),
    )
}

fn with_cookie(mut r: Response<Full<Bytes>>, value: &str) -> Response<Full<Bytes>> {
    if let Ok(v) = HeaderValue::from_str(value) {
        r.headers_mut().append(SET_COOKIE, v);
    }
    r
}

fn clear_session() -> String {
    format!("{SESSION_COOKIE}={SESSION_SET_ATTRS}; Max-Age=0")
}

fn clear_oauth() -> String {
    format!("{OAUTH_COOKIE}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

/// Why `authenticate` said no.
pub(super) enum Denied {
    Unauthorized(Option<&'static str>),
    Internal,
}

pub(super) struct Authed {
    id_hash: [u8; 32],
    pub(super) identity: String,
    /// Provider-side login of the session's identity (GitHub login, Google email, username).
    pub(super) display: Option<String>,
    pub(super) role: Role,
    perms: RolePerms,
    csrf_hash: Vec<u8>,
    csrf_token: String,
    expires_at: i64,
    pub(super) must_change: bool,
}

impl Authed {
    /// Whether the session's role currently holds `p`.
    pub(super) fn can(&self, p: perm::Permission) -> bool {
        self.perms.has(self.role, p)
    }
}

/// Expiry (ms) and flow binding of a started OAuth flow.
type Pending = (i64, [u8; 32]);

/// The console's authentication runtime.
pub(crate) struct AdminAuth {
    pub(super) db: AdminDb,
    pub(super) clock: Clock,
    providers: HashMap<&'static str, Arc<dyn WebLoginProvider>>,
    /// Lowercase GitHub logins allowed to sign in; swapped on `SIGHUP`.
    admin_users: RwLock<Arc<HashSet<String>>>,
    /// Lowercase Google account emails allowed to sign in; swapped on `SIGHUP`.
    admin_emails: RwLock<Arc<HashSet<String>>>,
    /// `sha256(state)` to (expiry in ms, `sha256(verifier.nonce)`) of OAuth flows that were
    /// started and not yet finished; the cookie's verifier and nonce must match the binding.
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    /// Local sign-in; `None` unless `admin.local_login`.
    pub(super) local: Option<LocalAuth>,
    /// `admin.local_users`: admins may create and manage local console users.
    pub(super) local_users: bool,
    /// Signs pagination cursors; fresh per process, so a cursor never outlives a restart.
    pub(super) cursor_key: ring::hmac::Key,
    per_ip: RateLimiter,
    global: RateLimiter,
    idle_ms: i64,
    max_ms: i64,
    ip_mode: IpMode,
    domain: String,
}

impl AdminAuth {
    /// Builds the runtime from `cfg`. Loads and permission-checks the GitHub client secret
    /// (startup refuses on a missing file or one readable by group/others).
    pub(crate) fn new(cfg: &Config, db: AdminDb, clock: Clock) -> Result<Self, String> {
        let a = &cfg.admin;
        let host = a.effective_host(&cfg.domain);
        let scheme = if a.dev_insecure_http { "http" } else { "https" };
        let mut providers: HashMap<&'static str, Arc<dyn WebLoginProvider>> = HashMap::new();
        if a.sign_in_methods().github {
            let path = a
                .github_client_secret_file
                .as_ref()
                .ok_or("admin.github_client_secret_file is not set")?;
            let secret = Secret::load(path).map_err(|e| format!("github client secret: {e}"))?;
            let g = GithubWeb::new(GithubWebOptions {
                client_id: a.github_client_id.clone(),
                client_secret: secret,
                oauth_base: a.github_oauth_base.clone(),
                api_base: cfg.github.api_base.clone(),
                redirect_uri: format!("{scheme}://{host}/admin/auth/github/callback"),
            })
            .map_err(|e| format!("github http client: {e}"))?;
            providers.insert("github", Arc::new(g));
        }
        if a.sign_in_methods().google {
            let path = a
                .google_client_secret_file
                .as_ref()
                .ok_or("admin.google_client_secret_file is not set")?;
            let secret = Secret::load(path).map_err(|e| format!("google client secret: {e}"))?;
            let g = GoogleWeb::new(GoogleWebOptions {
                client_id: a.google_client_id.clone(),
                client_secret: secret,
                oauth_base: a.google_oauth_base.clone(),
                redirect_uri: format!("{scheme}://{host}/admin/auth/google/callback"),
            })
            .map_err(|e| format!("google http client: {e}"))?;
            providers.insert("google", Arc::new(g));
        }
        let local = if a.local_login {
            let path = a
                .super_admin_password_hash_file
                .as_ref()
                .ok_or("admin.super_admin_password_hash_file is not set")?;
            let phc = localpw::load_hash_file(path)
                .map_err(|e| format!("super admin password hash: {e}"))?;
            Some(LocalAuth::new(Some(phc)).map_err(|e| format!("local login: {e}"))?)
        } else {
            None
        };
        Ok(Self {
            db,
            clock,
            providers,
            admin_users: RwLock::new(Arc::new(lower_set(&a.admin_users))),
            admin_emails: RwLock::new(Arc::new(lower_set(&a.admin_emails))),
            local,
            local_users: a.local_users,
            cursor_key: {
                let mut k = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &k)
            },
            pending: Mutex::new(HashMap::new()),
            per_ip: RateLimiter::new(a.login_per_min),
            global: RateLimiter::new(a.login_global_per_min),
            idle_ms: i64::from(a.session_idle_mins) * 60_000,
            max_ms: i64::from(a.session_max_hours) * 3_600_000,
            ip_mode: cfg.request_log.ip_mode,
            domain: cfg.domain.clone(),
        })
    }

    /// Swaps in new GitHub and Google admin allow-lists (SIGHUP). Sessions of removed
    /// identities die on their next request.
    pub(crate) fn set_admin_users(&self, users: &[String], emails: &[String]) {
        *self
            .admin_users
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(lower_set(users));
        *self
            .admin_emails
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(lower_set(emails));
    }

    pub(crate) fn sweep(&self) {
        self.per_ip.sweep();
        self.global.sweep();
        let now = (self.clock)();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (exp, _)| *exp > now);
        if let Some(l) = &self.local {
            l.sweep(now);
        }
    }

    fn admin_emails(&self) -> Arc<HashSet<String>> {
        Arc::clone(
            &self
                .admin_emails
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn admin_users(&self) -> Arc<HashSet<String>> {
        Arc::clone(
            &self
                .admin_users
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub(super) fn audit_ip(&self, ip: IpAddr) -> Option<String> {
        truncate_ip(ip, self.ip_mode)
    }

    /// Per-IP then global login limit (the global bucket is only charged for admitted IPs).
    fn login_allowed(&self, ip: IpAddr) -> bool {
        self.per_ip.check(ip) && self.global.check(IpAddr::from([0, 0, 0, 0]))
    }

    async fn audit(
        &self,
        v: &Visitor,
        actor: String,
        action: &'static str,
        details: serde_json::Value,
    ) {
        let row = AuditRow {
            ts: (self.clock)(),
            actor,
            action,
            target: None,
            details,
            ip: self.audit_ip(v.ip),
        };
        if let Err(e) = self.db.run(move |c, k| db::audit_row(c, k, &row)).await {
            tracing::error!(error = %e, action, "console audit write failed");
        }
    }

    /// Entry point for `/admin/auth/*` and `/admin/api/*` (already past the HTTPS gate).
    pub(crate) async fn handle<B>(
        &self,
        sh: &crate::Shared,
        v: &Visitor,
        req: &Request<B>,
        body: Bytes,
    ) -> Response<Full<Bytes>> {
        let path = req.uri().path();
        if let Some(rest) = path.strip_prefix("/admin/auth/") {
            return self.auth_route(v, req, rest, &body).await;
        }
        let rest = path.strip_prefix("/admin/api").unwrap_or("");
        self.api_route(sh, v, req, rest, body).await
    }

    // ---------------------------------------------------------------- login flow

    async fn auth_route<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        rest: &str,
        body: &Bytes,
    ) -> Response<Full<Bytes>> {
        if rest == "methods" {
            return self.methods(req);
        }
        match rest {
            "local" if self.local.is_some() => return self.local_login(v, req, body).await,
            "password" if self.local.is_some() => return self.change_password(v, req, body).await,
            _ => {}
        }
        let Some((prov, action)) = rest.split_once('/') else {
            return text(StatusCode::NOT_FOUND, "not found\n");
        };
        let Some(provider) = self.providers.get(prov) else {
            return text(StatusCode::NOT_FOUND, "not found\n");
        };
        if !matches!(action, "start" | "callback") {
            return text(StatusCode::NOT_FOUND, "not found\n");
        }
        if req.method() != Method::GET {
            return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        }
        if !self.login_allowed(v.ip) {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many login attempts",
            );
        }
        if action == "start" {
            self.start(provider.as_ref())
        } else {
            self.callback(v, req, provider.as_ref()).await
        }
    }

    /// `GET /admin/auth/methods`: which sign-in methods are on. Unauthenticated, no secrets.
    fn methods<B>(&self, req: &Request<B>) -> Response<Full<Bytes>> {
        if req.method() != Method::GET {
            return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        }
        json(
            StatusCode::OK,
            &serde_json::json!({
                "github": self.providers.contains_key("github"),
                "google": self.providers.contains_key("google"),
                "local": self.local.is_some(),
            }),
        )
    }

    fn start(&self, provider: &dyn WebLoginProvider) -> Response<Full<Bytes>> {
        let state = random_b64(32);
        let verifier = random_b64(32);
        let challenge = b64url(&sha(verifier.as_bytes()));
        let nonce = if provider.uses_nonce() {
            random_b64(32)
        } else {
            String::new()
        };
        let now = (self.clock)();
        {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if p.len() >= MAX_PENDING {
                p.retain(|_, (exp, _)| *exp > now);
            }
            if p.len() >= MAX_PENDING {
                return api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "too many pending logins",
                );
            }
            p.insert(
                sha(state.as_bytes()),
                (now + OAUTH_TTL_MS, flow_binding(&verifier, &nonce)),
            );
        }
        let mut r = text(StatusCode::FOUND, "");
        if let Ok(loc) = HeaderValue::from_str(&provider.authorize_url(&state, &challenge, &nonce))
        {
            r.headers_mut().insert(LOCATION, loc);
        }
        let flow = if nonce.is_empty() {
            format!("{state}.{verifier}")
        } else {
            format!("{state}.{verifier}.{nonce}")
        };
        with_cookie(r, &format!("{OAUTH_COOKIE}={flow}{OAUTH_SET_ATTRS}"))
    }

    async fn callback<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        provider: &dyn WebLoginProvider,
    ) -> Response<Full<Bytes>> {
        let fail =
            |status: StatusCode, msg: &'static str| with_cookie(text(status, msg), &clear_oauth());
        let q = req.uri().query();
        let state = query_get(q, "state").filter(|s| s.len() <= 128);
        let code = query_get(q, "code").filter(|c| !c.is_empty() && c.len() <= 512);
        let flow = cookie(req.headers(), OAUTH_COOKIE).and_then(|c| {
            let mut it = c.splitn(3, '.');
            let (s, ver) = (it.next()?, it.next()?);
            Some((
                s.to_owned(),
                ver.to_owned(),
                it.next().unwrap_or("").to_owned(),
            ))
        });
        // State: cookie present and equal (constant time) and still pending server side.
        let state_ok = match (&state, &flow) {
            (Some(s), Some((cs, ver, nonce))) => {
                let eq: bool = s.as_bytes().ct_eq(cs.as_bytes()).into();
                let now = (self.clock)();
                let key = sha(s.as_bytes());
                let bind = flow_binding(ver, nonce);
                let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                // Only a flow whose cookie matches (state, verifier and nonce) is consumed,
                // so a forged callback cannot burn somebody else's pending state.
                eq && p
                    .get(&key)
                    .is_some_and(|(_, b)| bool::from(b.as_slice().ct_eq(&bind)))
                    && p.remove(&key).is_some_and(|(exp, _)| exp > now)
            }
            _ => false,
        };
        let (Some((_, verifier, nonce)), true) = (flow, state_ok) else {
            self.audit(
                v,
                "system".into(),
                "login_denied",
                serde_json::json!({ "reason": "state" }),
            )
            .await;
            return fail(StatusCode::BAD_REQUEST, "invalid login state\n");
        };
        let Some(code) = code else {
            self.audit(
                v,
                "system".into(),
                "login_denied",
                serde_json::json!({ "reason": "no_code" }),
            )
            .await;
            return fail(StatusCode::BAD_REQUEST, "login was not completed\n");
        };
        let ident = match provider.exchange(&code, &verifier, &nonce).await {
            Ok(i) => i,
            Err(LoginError::Rejected(why)) => {
                self.audit(
                    v,
                    "system".into(),
                    "login_denied",
                    serde_json::json!({ "reason": "exchange", "detail": why }),
                )
                .await;
                return fail(StatusCode::FORBIDDEN, "login failed\n");
            }
            Err(LoginError::Backend(why)) => {
                tracing::warn!(
                    provider = provider.name(),
                    why,
                    "console login backend error"
                );
                return fail(StatusCode::BAD_GATEWAY, "sign-in provider unavailable\n");
            }
        };
        let key = ident.key();
        if !self.is_admin(&ident) {
            self.audit(
                v,
                format!("admin:{key}"),
                "login_denied",
                serde_json::json!({ "reason": "not_allowed", "login": ident.display }),
            )
            .await;
            return fail(StatusCode::FORBIDDEN, "access denied\n");
        }
        self.finish_login(v, req.headers(), ident, Role::Admin, None)
            .await
    }

    fn is_admin(&self, ident: &Identity) -> bool {
        match ident.provider {
            "github" => self.admin_users().contains(&ident.display),
            "google" => self.admin_emails().contains(&ident.display),
            _ => false,
        }
    }

    async fn finish_login(
        &self,
        v: &Visitor,
        headers: &HeaderMap,
        ident: Identity,
        first_role: Role,
        // `Some(must_change)` answers the fetch-based local login with JSON; `None` is the
        // browser redirect of the OAuth flows.
        json_reply: Option<bool>,
    ) -> Response<Full<Bytes>> {
        let cookie_val = random_b64(32);
        let now = (self.clock)();
        let old = cookie(headers, SESSION_COOKIE)
            .filter(|c| valid_sid(c))
            .map(|c| sha(c.as_bytes()));
        let new = NewSession {
            ts: now,
            identity: ident.key(),
            provider: ident.provider.to_owned(),
            display: Some(ident.display.clone()),
            first_role,
            must_change: json_reply == Some(true),
            id_sha256: sha(cookie_val.as_bytes()),
            csrf_sha256: sha(csrf_token(&cookie_val).as_bytes()),
            expires_at: now + self.max_ms,
            bound_ip: None,
            ip: self.audit_ip(v.ip),
            user_agent: headers
                .get(USER_AGENT)
                .and_then(|h| crate::public_http::sanitize_ua(h.as_bytes())),
            rotate_from: old,
        };
        let actor = format!("admin:{}", new.identity);
        match self.db.run(move |c, k| db::login(c, k, &new, &actor)).await {
            Ok(_) => {
                let r = match json_reply {
                    Some(m) => json(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "must_change": m }),
                    ),
                    None => {
                        let mut r = text(StatusCode::SEE_OTHER, "");
                        r.headers_mut()
                            .insert(LOCATION, HeaderValue::from_static("/admin/"));
                        r
                    }
                };
                let r = with_cookie(
                    r,
                    &format!("{SESSION_COOKIE}={cookie_val}{SESSION_SET_ATTRS}"),
                );
                with_cookie(r, &clear_oauth())
            }
            Err(e) => {
                tracing::error!(error = %e, "console login failed to persist");
                with_cookie(
                    text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n"),
                    &clear_oauth(),
                )
            }
        }
    }

    // ---------------------------------------------------------------- local login

    /// `(PHC hash, must_change)` for `username`, or `None` for an unknown or disabled user.
    /// The super admin falls back to the bootstrap hash file until a database hash exists.
    async fn credential_for(&self, username: &str) -> Result<Option<(String, bool)>, ()> {
        let Some(local) = &self.local else {
            return Ok(None);
        };
        if !creds::valid_username(username) {
            return Ok(None);
        }
        let u = username.to_owned();
        let row = self
            .db
            .run(move |c, _| creds::get(c, &u))
            .await
            .map_err(|e| tracing::error!(error = %e, "local credential lookup failed"))?;
        Ok(match row {
            Some(r) if r.disabled => None,
            Some(r) => Some((r.phc, r.must_change)),
            None if username == creds::SUPER_USER => local.file_phc().map(|p| (p.to_owned(), true)),
            None => None,
        })
    }

    async fn local_login<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        body: &Bytes,
    ) -> Response<Full<Bytes>> {
        let Some(local) = &self.local else {
            return text(StatusCode::NOT_FOUND, "not found\n");
        };
        if req.method() != Method::POST {
            return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        }
        if !self.login_allowed(v.ip) {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many login attempts",
            );
        }
        if !Self::origin_ok(v, req.headers()) || !is_json(req.headers()) {
            self.audit(
                v,
                "system".into(),
                "login_denied",
                serde_json::json!({ "reason": "origin" }),
            )
            .await;
            return api_error(
                StatusCode::FORBIDDEN,
                "csrf",
                "missing or invalid Origin or content type",
            );
        }
        #[derive(serde::Deserialize)]
        struct Body {
            username: String,
            password: String,
        }
        let Ok(b) = serde_json::from_slice::<Body>(body) else {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "invalid JSON body");
        };
        let username = b.username.trim().to_ascii_lowercase();
        if username.len() > 64 || b.password.len() > localpw::MAX_PASSWORD_BYTES {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "value too long");
        }
        let shown = if creds::valid_username(&username) {
            username.as_str()
        } else {
            "invalid"
        };
        let now = (self.clock)();
        if local.is_locked(&username, now) {
            self.audit(
                v,
                "system".into(),
                "login_failed",
                serde_json::json!({ "reason": "locked", "username": shown }),
            )
            .await;
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "locked",
                "too many failed attempts, try again later",
            );
        }
        let Ok(cred) = self.credential_for(&username).await else {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            );
        };
        let ok = local
            .verify(cred.as_ref().map(|c| c.0.clone()), b.password)
            .await;
        let (true, Some((_, must_change))) = (ok, cred) else {
            let tripped = local.record_failure(&username, now);
            self.audit(
                v,
                "system".into(),
                "login_failed",
                serde_json::json!({ "reason": "bad_credentials", "username": shown }),
            )
            .await;
            if tripped {
                self.audit(
                    v,
                    "system".into(),
                    "login_locked",
                    serde_json::json!({ "username": shown, "minutes": localpw::LOCK_MS / 60_000 }),
                )
                .await;
            }
            return api_error(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "invalid username or password",
            );
        };
        local.clear(&username);
        let role = if username == creds::SUPER_USER {
            Role::Admin
        } else {
            Role::Viewer
        };
        let ident = Identity {
            provider: "local",
            subject: username.clone(),
            display: username,
        };
        self.finish_login(v, req.headers(), ident, role, Some(must_change))
            .await
    }

    async fn change_password<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        body: &Bytes,
    ) -> Response<Full<Bytes>> {
        let Some(local) = &self.local else {
            return text(StatusCode::NOT_FOUND, "not found\n");
        };
        if req.method() != Method::POST {
            return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        }
        let a = match self.authenticate(v, req).await {
            Ok(a) => a,
            Err(d) => return denied_response(d),
        };
        if !self.csrf_ok(v, req, &a) || !is_json(req.headers()) {
            return api_error(
                StatusCode::FORBIDDEN,
                "csrf",
                "missing or invalid CSRF token or Origin",
            );
        }
        if !self.login_allowed(v.ip) {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many login attempts",
            );
        }
        let Some(username) = a.identity.strip_prefix("local:") else {
            return forbidden();
        };
        #[derive(serde::Deserialize)]
        struct Body {
            current: String,
            new: String,
        }
        let Ok(b) = serde_json::from_slice::<Body>(body) else {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "invalid JSON body");
        };
        if b.current.len() > localpw::MAX_PASSWORD_BYTES
            || b.new.len() > localpw::MAX_PASSWORD_BYTES
        {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "value too long");
        }
        if b.new.chars().count() < localpw::MIN_PASSWORD_CHARS {
            return api_error(
                StatusCode::BAD_REQUEST,
                "weak_password",
                "new password must be at least 12 characters",
            );
        }
        if b.new == b.current {
            return api_error(
                StatusCode::BAD_REQUEST,
                "weak_password",
                "new password must differ from the current one",
            );
        }
        let now = (self.clock)();
        if local.is_locked(username, now) {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "locked",
                "too many failed attempts, try again later",
            );
        }
        let actor = format!("admin:{}", a.identity);
        let Ok(cred) = self.credential_for(username).await else {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            );
        };
        let ok = local
            .verify(cred.as_ref().map(|c| c.0.clone()), b.current)
            .await;
        if !ok || cred.is_none() {
            let tripped = local.record_failure(username, now);
            self.audit(
                v,
                actor.clone(),
                "password.change_failed",
                serde_json::json!({ "reason": "bad_current" }),
            )
            .await;
            if tripped {
                self.audit(
                    v,
                    actor,
                    "login_locked",
                    serde_json::json!({ "minutes": localpw::LOCK_MS / 60_000 }),
                )
                .await;
            }
            return api_error(
                StatusCode::FORBIDDEN,
                "invalid_credentials",
                "current password is wrong",
            );
        }
        local.clear(username);
        let new = b.new;
        let Ok(Ok(phc)) = tokio::task::spawn_blocking(move || localpw::hash_password(&new)).await
        else {
            tracing::error!("password hashing failed");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            );
        };
        let (user, keep, ip) = (username.to_owned(), a.id_hash, self.audit_ip(v.ip));
        match self
            .db
            .run(move |c, k| creds::change_password(c, k, &user, &phc, &keep, now, ip.as_deref()))
            .await
        {
            Ok(ended) => json(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "sessions_ended": ended }),
            ),
            Err(e) => {
                tracing::error!(error = %e, "password change failed to persist");
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                )
            }
        }
    }

    // ---------------------------------------------------------------- sessions

    async fn authenticate<B>(&self, v: &Visitor, req: &Request<B>) -> Result<Authed, Denied> {
        self.authenticate_headers(v, req.headers(), true).await
    }

    /// Validates the session named by `headers`. `touch` refreshes the idle timer; the live
    /// stream re-validates with `false` so an open stream alone never keeps a session alive.
    pub(super) async fn authenticate_headers(
        &self,
        v: &Visitor,
        headers: &HeaderMap,
        touch: bool,
    ) -> Result<Authed, Denied> {
        let Some(sid) = cookie(headers, SESSION_COOKIE).filter(|c| valid_sid(c)) else {
            return Err(Denied::Unauthorized(None));
        };
        let id_hash = sha(sid.as_bytes());
        let looked = self
            .db
            .run(move |c, _| db::lookup(c, &id_hash))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "console session lookup failed");
                Denied::Internal
            })?;
        let Some((row, perms)) = looked else {
            return Err(Denied::Unauthorized(Some("session")));
        };
        let now = (self.clock)();
        let actor = format!("admin:{}", row.identity);
        let ip = self.audit_ip(v.ip);
        let end = |action: &'static str, details: serde_json::Value| {
            let r = AuditRow {
                ts: now,
                actor: actor.clone(),
                action,
                target: None,
                details,
                ip: ip.clone(),
            };
            async move {
                if let Err(e) = self
                    .db
                    .run(move |c, k| db::end_session(c, k, &id_hash, Some(&r)))
                    .await
                {
                    tracing::error!(error = %e, action, "console session end failed");
                }
            }
        };
        let idle = now - row.last_seen_at >= self.idle_ms;
        if now >= row.expires_at || idle {
            let reason = if idle { "idle" } else { "absolute" };
            end("session.expired", serde_json::json!({ "reason": reason })).await;
            return Err(Denied::Unauthorized(Some("session")));
        }
        let provider = row.identity.split(':').next().unwrap_or("");
        let revoked = match (row.role, provider) {
            (None, _) => true,
            (Some(_), "github") => !row
                .display
                .as_deref()
                .is_some_and(|l| self.admin_users().contains(l)),
            (Some(_), "google") => !row
                .display
                .as_deref()
                .is_some_and(|e| self.admin_emails().contains(e)),
            (Some(_), "local") => self.local.is_none(),
            _ => false,
        };
        if revoked {
            end(
                "session.revoked",
                serde_json::json!({ "reason": "identity_removed" }),
            )
            .await;
            return Err(Denied::Unauthorized(Some("session")));
        }
        if let Some(bound) = &row.bound_ip {
            if self.audit_ip(v.ip).as_deref() != Some(bound.as_str()) {
                return Err(Denied::Unauthorized(None));
            }
        }
        if touch && now - row.last_seen_at >= TOUCH_EVERY_MS {
            let _ = self.db.run(move |c, _| db::touch(c, &id_hash, now)).await;
        }
        Ok(Authed {
            id_hash,
            identity: row.identity,
            display: row.display,
            role: row.role.unwrap_or(Role::Viewer),
            perms,
            csrf_hash: row.csrf_sha256,
            csrf_token: csrf_token(&sid),
            expires_at: row.expires_at.min(now + self.idle_ms),
            must_change: row.must_change,
        })
    }

    /// `Origin` is present and equals the console origin.
    fn origin_ok(v: &Visitor, h: &HeaderMap) -> bool {
        let Some(host) = h.get(HOST).and_then(|x| x.to_str().ok()) else {
            return false;
        };
        let expected = format!(
            "{}://{}",
            if v.https { "https" } else { "http" },
            host.trim()
        );
        h.get(ORIGIN)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|o| o.eq_ignore_ascii_case(&expected))
    }

    /// Mutating requests need `Origin` equal to the console origin and the session's CSRF token.
    fn csrf_ok<B>(&self, v: &Visitor, req: &Request<B>, a: &Authed) -> bool {
        let h = req.headers();
        let origin_ok = Self::origin_ok(v, h);
        let token_ok = h
            .get(CSRF_HEADER)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|t| bool::from(sha(t.as_bytes()).as_slice().ct_eq(&a.csrf_hash)));
        origin_ok && token_ok
    }

    async fn api_route<B>(
        &self,
        sh: &crate::Shared,
        v: &Visitor,
        req: &Request<B>,
        path: &str,
        body: Bytes,
    ) -> Response<Full<Bytes>> {
        // The sidebar badge poll sends `X-Bridgex-No-Touch: 1` so it never extends the idle
        // timer. Honored only for the GET pending-approvals read.
        let no_touch = req.method() == Method::GET
            && path == "/users"
            && req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == "status=pending"))
            && req
                .headers()
                .get("x-bridgex-no-touch")
                .is_some_and(|x| x.as_bytes() == b"1");
        let a = match self.authenticate_headers(v, req.headers(), !no_touch).await {
            Ok(a) => a,
            Err(d) => return denied_response(d),
        };
        let m = req.method();
        if *m != Method::GET && *m != Method::HEAD && !self.csrf_ok(v, req, &a) {
            return api_error(
                StatusCode::FORBIDDEN,
                "csrf",
                "missing or invalid CSRF token or Origin",
            );
        }
        if a.must_change
            && !matches!(
                (m.as_str(), path),
                ("GET", "/session") | ("POST", "/logout")
            )
        {
            return api_error(
                StatusCode::FORBIDDEN,
                "password_change_required",
                "change your password first",
            );
        }
        match perm::lookup(m, path) {
            None => return forbidden(),
            Some(Access::Perm(p)) if !a.perms.has(a.role, p) => return forbidden(),
            Some(_) => {}
        }
        match (m.as_str(), path) {
            ("GET", "/session") => self.session_json(&a),
            ("POST", "/logout") => self.logout(v, &a).await,
            _ => {
                match tokio::time::timeout(
                    super::api::HANDLER_TIMEOUT,
                    self.api(sh, v, &a, req, path, body),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "timeout",
                        "request timed out",
                    ),
                }
            }
        }
    }

    fn session_json(&self, a: &Authed) -> Response<Full<Bytes>> {
        json(
            StatusCode::OK,
            &serde_json::json!({
                "identity": a.identity,
                "role": a.role.as_str(),
                "permissions": a.perms.list(a.role),
                "must_change": a.must_change,
                "csrf_token": a.csrf_token,
                "expires_at": a.expires_at,
                "server": { "version": env!("CARGO_PKG_VERSION"), "domain": self.domain },
            }),
        )
    }

    async fn logout(&self, v: &Visitor, a: &Authed) -> Response<Full<Bytes>> {
        let row = AuditRow {
            ts: (self.clock)(),
            actor: format!("admin:{}", a.identity),
            action: "logout",
            target: None,
            details: serde_json::json!({}),
            ip: self.audit_ip(v.ip),
        };
        let id = a.id_hash;
        if let Err(e) = self
            .db
            .run(move |c, k| db::end_session(c, k, &id, Some(&row)))
            .await
        {
            tracing::error!(error = %e, "console logout failed");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            );
        }
        with_cookie(text(StatusCode::NO_CONTENT, ""), &clear_session())
    }
}

/// Binds the cookie-borne PKCE verifier and nonce to the server-side pending state.
fn flow_binding(verifier: &str, nonce: &str) -> [u8; 32] {
    sha(format!("{verifier}.{nonce}").as_bytes())
}

pub(super) fn is_json(h: &HeaderMap) -> bool {
    h.get(hyper::header::CONTENT_TYPE)
        .and_then(|x| x.to_str().ok())
        .is_some_and(|c| {
            c.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        })
}

pub(super) fn denied_response(d: Denied) -> Response<Full<Bytes>> {
    match d {
        Denied::Unauthorized(clear) => {
            let r = super::api_unauthorized();
            if clear.is_some() {
                with_cookie(r, &clear_session())
            } else {
                r
            }
        }
        Denied::Internal => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        ),
    }
}

pub(super) fn forbidden() -> Response<Full<Bytes>> {
    api_error(StatusCode::FORBIDDEN, "forbidden", "not permitted")
}

fn lower_set(v: &[String]) -> HashSet<String> {
    v.iter().map(|s| s.trim().to_ascii_lowercase()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(b64url(&[0u8; 32]).len(), SID_LEN);
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_example() {
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            b64url(&sha(v.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn cookie_parsing_rules() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, "a=1; __Host-bx_session=abc; b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "bx_session"), None, "no prefix confusion");
        h.append(COOKIE, "__Host-bx_session=other".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE), None, "duplicates are ambiguous");
        let mut big = HeaderMap::new();
        big.append(
            COOKIE,
            format!("__Host-bx_session=x; pad={}", "a".repeat(9000))
                .parse()
                .unwrap(),
        );
        assert_eq!(
            cookie(&big, SESSION_COOKIE),
            None,
            "oversized header ignored"
        );
    }

    #[test]
    fn query_decoding() {
        assert_eq!(
            query_get(Some("a=1&code=x%2By&c"), "code").as_deref(),
            Some("x+y")
        );
        assert_eq!(query_get(Some("a=b%"), "a").as_deref(), Some("b%"));
        assert_eq!(query_get(None, "a"), None);
    }

    #[test]
    fn csrf_token_is_deterministic_and_session_bound() {
        assert_eq!(csrf_token("s1"), csrf_token("s1"));
        assert_ne!(csrf_token("s1"), csrf_token("s2"));
    }
}
