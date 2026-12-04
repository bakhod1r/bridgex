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

use super::perm::{self, Access, Role, RolePerms};
use super::provider::{
    GithubWeb, GithubWebOptions, Identity, LoginError, Secret, WebLoginProvider,
};
use super::{reply, text, Visitor};
use crate::config::{Config, IpMode};
use crate::ratelimit::RateLimiter;
use crate::store::admin::{self as db, AdminDb, AuditRow, NewSession};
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

fn pct_decode(s: &str) -> String {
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

fn json(status: StatusCode, v: &serde_json::Value) -> Response<Full<Bytes>> {
    reply(status, "application/json", v.to_string())
}

fn api_error(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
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
enum Denied {
    Unauthorized(Option<&'static str>),
    Internal,
}

struct Authed {
    id_hash: [u8; 32],
    identity: String,
    role: Role,
    perms: RolePerms,
    csrf_hash: Vec<u8>,
    csrf_token: String,
    expires_at: i64,
}

/// The console's authentication runtime.
pub(crate) struct AdminAuth {
    db: AdminDb,
    clock: Clock,
    providers: HashMap<&'static str, Arc<dyn WebLoginProvider>>,
    /// Lowercase GitHub logins allowed to sign in; swapped on `SIGHUP`.
    admin_users: RwLock<Arc<HashSet<String>>>,
    /// `sha256(state)` to expiry (ms) of OAuth flows that were started and not yet finished.
    pending: Mutex<HashMap<[u8; 32], i64>>,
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
        Ok(Self {
            db,
            clock,
            providers,
            admin_users: RwLock::new(Arc::new(lower_set(&a.admin_users))),
            pending: Mutex::new(HashMap::new()),
            per_ip: RateLimiter::new(a.login_per_min),
            global: RateLimiter::new(a.login_global_per_min),
            idle_ms: i64::from(a.session_idle_mins) * 60_000,
            max_ms: i64::from(a.session_max_hours) * 3_600_000,
            ip_mode: cfg.request_log.ip_mode,
            domain: cfg.domain.clone(),
        })
    }

    /// Swaps in a new GitHub admin allow-list (SIGHUP). Sessions of removed logins die on
    /// their next request.
    pub(crate) fn set_admin_users(&self, users: &[String]) {
        *self
            .admin_users
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(lower_set(users));
    }

    pub(crate) fn sweep(&self) {
        self.per_ip.sweep();
        self.global.sweep();
        let now = (self.clock)();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, exp| *exp > now);
    }

    fn admin_users(&self) -> Arc<HashSet<String>> {
        Arc::clone(
            &self
                .admin_users
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn audit_ip(&self, ip: IpAddr) -> Option<String> {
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
    pub(crate) async fn handle<B>(&self, v: &Visitor, req: &Request<B>) -> Response<Full<Bytes>> {
        let path = req.uri().path();
        if let Some(rest) = path.strip_prefix("/admin/auth/") {
            return self.auth_route(v, req, rest).await;
        }
        let rest = path.strip_prefix("/admin/api").unwrap_or("");
        self.api_route(v, req, rest).await
    }

    // ---------------------------------------------------------------- login flow

    async fn auth_route<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        rest: &str,
    ) -> Response<Full<Bytes>> {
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

    fn start(&self, provider: &dyn WebLoginProvider) -> Response<Full<Bytes>> {
        let state = random_b64(32);
        let verifier = random_b64(32);
        let challenge = b64url(&sha(verifier.as_bytes()));
        let now = (self.clock)();
        {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if p.len() >= MAX_PENDING {
                p.retain(|_, exp| *exp > now);
            }
            if p.len() >= MAX_PENDING {
                return api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "too many pending logins",
                );
            }
            p.insert(sha(state.as_bytes()), now + OAUTH_TTL_MS);
        }
        let mut r = text(StatusCode::FOUND, "");
        if let Ok(loc) = HeaderValue::from_str(&provider.authorize_url(&state, &challenge)) {
            r.headers_mut().insert(LOCATION, loc);
        }
        with_cookie(
            r,
            &format!("{OAUTH_COOKIE}={state}.{verifier}{OAUTH_SET_ATTRS}"),
        )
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
            c.split_once('.')
                .map(|(s, ver)| (s.to_owned(), ver.to_owned()))
        });
        // State: cookie present and equal (constant time) and still pending server side.
        let state_ok = match (&state, &flow) {
            (Some(s), Some((cs, _))) => {
                let eq: bool = s.as_bytes().ct_eq(cs.as_bytes()).into();
                let now = (self.clock)();
                // Only a flow whose cookie matches is consumed, so a forged callback cannot
                // burn somebody else's pending state.
                eq && self
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&sha(s.as_bytes()))
                    .is_some_and(|exp| exp > now)
            }
            _ => false,
        };
        let (Some((_, verifier)), true) = (flow, state_ok) else {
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
        let ident = match provider.exchange(&code, &verifier).await {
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
        self.finish_login(v, req.headers(), ident).await
    }

    fn is_admin(&self, ident: &Identity) -> bool {
        match ident.provider {
            "github" => self.admin_users().contains(&ident.display),
            _ => false,
        }
    }

    async fn finish_login(
        &self,
        v: &Visitor,
        headers: &HeaderMap,
        ident: Identity,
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
            first_role: Role::Admin,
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
                let mut r = text(StatusCode::SEE_OTHER, "");
                r.headers_mut()
                    .insert(LOCATION, HeaderValue::from_static("/admin/"));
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

    // ---------------------------------------------------------------- sessions

    async fn authenticate<B>(&self, v: &Visitor, req: &Request<B>) -> Result<Authed, Denied> {
        let Some(sid) = cookie(req.headers(), SESSION_COOKIE).filter(|c| valid_sid(c)) else {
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
        if now - row.last_seen_at >= TOUCH_EVERY_MS {
            let _ = self.db.run(move |c, _| db::touch(c, &id_hash, now)).await;
        }
        Ok(Authed {
            id_hash,
            identity: row.identity,
            role: row.role.unwrap_or(Role::Viewer),
            perms,
            csrf_hash: row.csrf_sha256,
            csrf_token: csrf_token(&sid),
            expires_at: row.expires_at.min(now + self.idle_ms),
        })
    }

    /// Mutating requests need `Origin` equal to the console origin and the session's CSRF token.
    fn csrf_ok<B>(&self, v: &Visitor, req: &Request<B>, a: &Authed) -> bool {
        let h = req.headers();
        let Some(host) = h.get(HOST).and_then(|x| x.to_str().ok()) else {
            return false;
        };
        let expected = format!(
            "{}://{}",
            if v.https { "https" } else { "http" },
            host.trim()
        );
        let origin_ok = h
            .get(ORIGIN)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|o| o.eq_ignore_ascii_case(&expected));
        let token_ok = h
            .get(CSRF_HEADER)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|t| bool::from(sha(t.as_bytes()).as_slice().ct_eq(&a.csrf_hash)));
        origin_ok && token_ok
    }

    async fn api_route<B>(
        &self,
        v: &Visitor,
        req: &Request<B>,
        path: &str,
    ) -> Response<Full<Bytes>> {
        let a = match self.authenticate(v, req).await {
            Ok(a) => a,
            Err(Denied::Unauthorized(clear)) => {
                let r = super::api_unauthorized();
                return if clear.is_some() {
                    with_cookie(r, &clear_session())
                } else {
                    r
                };
            }
            Err(Denied::Internal) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                );
            }
        };
        let m = req.method();
        if *m != Method::GET && *m != Method::HEAD && !self.csrf_ok(v, req, &a) {
            return api_error(
                StatusCode::FORBIDDEN,
                "csrf",
                "missing or invalid CSRF token or Origin",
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
            _ => api_error(
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
                "not implemented yet",
            ),
        }
    }

    fn session_json(&self, a: &Authed) -> Response<Full<Bytes>> {
        json(
            StatusCode::OK,
            &serde_json::json!({
                "identity": a.identity,
                "role": a.role.as_str(),
                "permissions": a.perms.list(a.role),
                "must_change": false,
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

fn forbidden() -> Response<Full<Bytes>> {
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
