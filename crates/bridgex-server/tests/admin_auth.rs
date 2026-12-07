//! Console authentication (ADMIN_PLAN sections 7, 7a, 7d, 7e; phase A4, GitHub path): OAuth
//! round trip against a mock GitHub, sessions, cookies, CSRF/Origin, rate limits, the role
//! table and secret hygiene. The browser is simulated with raw HTTP over the public listener,
//! behind a "trusted proxy" so the requests count as HTTPS and carry a chosen client IP.
//! Phase A4b adds local username/password login and Google OIDC (mock token, discovery and
//! JWKS endpoints; ID tokens are signed with RSA keys generated offline in `tests/fixtures`).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use bridgex_server::store::{admin as sdb, Store};
use bridgex_server::{Config, RunningServer, TokenFileAuth};
use common::{raw_request, status, DOMAIN};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const CLIENT_SECRET: &str = "the-secret";
const SESSION: &str = "__Host-bx_session";
const OAUTH: &str = "__Host-bx_oauth";
const IP: &str = "203.0.113.9";
const BOOT_PW: &str = "bootstrap-password-1";
const GOOGLE_ID: &str = "gcid";
const GOOGLE_EMAIL: &str = "gadmin@example.com";
const KEY1: &[u8] = include_bytes!("fixtures/google_test_key_1.pk8");
const KEY2: &[u8] = include_bytes!("fixtures/google_test_key_2.pk8");

// ------------------------------------------------------------------ helpers

fn sha(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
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

/// The documented CSRF derivation: a token bound to the session cookie value.
fn csrf_of(sid: &str) -> String {
    b64(&sha(format!("bridgex-csrf-v1:{sid}").as_bytes()))
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), pct_decode(v)))
        .collect()
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

// ------------------------------------------------------------------ RSA test keys

fn rsa_pair(der: &[u8]) -> ring::signature::RsaKeyPair {
    ring::signature::RsaKeyPair::from_pkcs8(der).unwrap()
}

/// `(n, e)` big-endian.
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let kp = rsa_pair(der);
    let c: ring::signature::RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
    (c.n, c.e)
}

/// A compact RS256 JWT over `claims` signed with `der`.
fn jwt(der: &[u8], kid: &str, claims: &serde_json::Value) -> String {
    let h = b64(serde_json::json!({"alg":"RS256","typ":"JWT","kid":kid})
        .to_string()
        .as_bytes());
    let p = b64(claims.to_string().as_bytes());
    let input = format!("{h}.{p}");
    let kp = rsa_pair(der);
    let mut sig = vec![0u8; kp.public().modulus_len()];
    kp.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut sig,
    )
    .unwrap();
    format!("{input}.{}", b64(&sig))
}

fn unix_secs() -> i64 {
    now_ms() / 1000
}

// ------------------------------------------------------------------ mock GitHub

struct Grant {
    login: String,
    id: u64,
    challenge: String,
}

struct Mock {
    base: String,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
    forms: Arc<Mutex<Vec<HashMap<String, String>>>>,
    exchanges: Arc<AtomicUsize>,
    /// Google: code -> (PKCE challenge, finished id_token).
    ggrants: Arc<Mutex<HashMap<String, (String, String)>>>,
    gforms: Arc<Mutex<Vec<HashMap<String, String>>>>,
    token_calls: Arc<AtomicUsize>,
}

impl Mock {
    fn google_grant(&self, code: &str, challenge: &str, id_token: &str) {
        self.ggrants
            .lock()
            .unwrap()
            .insert(code.to_owned(), (challenge.to_owned(), id_token.to_owned()));
    }

    fn grant(&self, code: &str, login: &str, id: u64, challenge: &str) {
        self.grants.lock().unwrap().insert(
            code.to_owned(),
            Grant {
                login: login.to_owned(),
                id,
                challenge: challenge.to_owned(),
            },
        );
    }
}

async fn spawn_mock() -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let grants: Arc<Mutex<HashMap<String, Grant>>> = Arc::default();
    let tokens: Arc<Mutex<HashMap<String, (String, u64)>>> = Arc::default();
    let forms: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::default();
    let exchanges = Arc::new(AtomicUsize::new(0));
    let ggrants: Arc<Mutex<HashMap<String, (String, String)>>> = Arc::default();
    let gforms: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::default();
    let token_calls = Arc::new(AtomicUsize::new(0));
    let base = format!("http://{addr}");
    let jwks = {
        let c = rsa_components(KEY1);
        format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":"{}","e":"{}"}}]}}"#,
            b64(&c.0),
            b64(&c.1)
        )
    };
    let (gg, gf, tc) = (
        Arc::clone(&ggrants),
        Arc::clone(&gforms),
        Arc::clone(&token_calls),
    );
    let gbase = base.clone();
    let (g, t, f, x) = (
        Arc::clone(&grants),
        Arc::clone(&tokens),
        Arc::clone(&forms),
        Arc::clone(&exchanges),
    );
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (g, t, f, x) = (
                Arc::clone(&g),
                Arc::clone(&t),
                Arc::clone(&f),
                Arc::clone(&x),
            );
            let (gg, gf, tc) = (Arc::clone(&gg), Arc::clone(&gf), Arc::clone(&tc));
            let (gbase, jwks) = (gbase.clone(), jwks.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let head_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + len {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                let mut parts = head.split_whitespace();
                let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                let (status, reply) = match (method, path) {
                    ("POST", "/login/oauth/access_token") => {
                        x.fetch_add(1, Ordering::SeqCst);
                        let fm = form(&body);
                        f.lock().unwrap().push(fm.clone());
                        let grant = fm.get("code").and_then(|c| g.lock().unwrap().remove(c));
                        let ok = fm.get("client_id").map(String::as_str) == Some("cid")
                            && fm.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
                        match grant {
                            Some(gr)
                                if ok
                                    && fm.get("code_verifier").is_some_and(|v| {
                                        b64(&sha(v.as_bytes())) == gr.challenge
                                    }) =>
                            {
                                let tok = format!("tok-{}", fm["code"]);
                                t.lock().unwrap().insert(tok.clone(), (gr.login, gr.id));
                                (
                                    200,
                                    format!(r#"{{"access_token":"{tok}","token_type":"bearer"}}"#),
                                )
                            }
                            _ => (200, r#"{"error":"bad_verification_code"}"#.to_owned()),
                        }
                    }
                    ("GET", "/.well-known/openid-configuration") => (
                        200,
                        format!(
                            r#"{{"issuer":"{gbase}","token_endpoint":"{gbase}/token","jwks_uri":"{gbase}/jwks"}}"#
                        ),
                    ),
                    ("GET", "/jwks") => (200, jwks.clone()),
                    ("POST", "/token") => {
                        tc.fetch_add(1, Ordering::SeqCst);
                        let fm = form(&body);
                        gf.lock().unwrap().push(fm.clone());
                        let grant = fm.get("code").and_then(|c| gg.lock().unwrap().remove(c));
                        let ok = fm.get("client_id").map(String::as_str) == Some(GOOGLE_ID)
                            && fm.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
                            && fm.get("grant_type").map(String::as_str)
                                == Some("authorization_code");
                        match grant {
                            Some((ch, tok))
                                if ok
                                    && fm
                                        .get("code_verifier")
                                        .is_some_and(|v| b64(&sha(v.as_bytes())) == ch) =>
                            {
                                (
                                    200,
                                    format!(r#"{{"id_token":"{tok}","token_type":"Bearer"}}"#),
                                )
                            }
                            _ => (400, r#"{"error":"invalid_grant"}"#.to_owned()),
                        }
                    }
                    ("GET", "/user") => {
                        let bearer = head.lines().find_map(|l| {
                            l.to_ascii_lowercase()
                                .starts_with("authorization: bearer ")
                                .then(|| l[22..].trim().to_owned())
                        });
                        match bearer.and_then(|b| t.lock().unwrap().get(&b).cloned()) {
                            Some((login, id)) => {
                                (200, format!(r#"{{"login":"{login}","id":{id}}}"#))
                            }
                            None => (401, r#"{"message":"Bad credentials"}"#.to_owned()),
                        }
                    }
                    _ => (404, "{}".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Mock {
        base,
        grants,
        forms,
        exchanges,
        ggrants,
        gforms,
        token_calls,
    }
}

// ------------------------------------------------------------------ environment

struct Env {
    http: SocketAddr,
    dir: tempfile::TempDir,
    mock: Mock,
    off: Arc<AtomicI64>,
    shutdown: CancellationToken,
    server: Arc<RunningServer>,
}

impl Env {
    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn advance_mins(&self, m: i64) {
        self.off.fetch_add(m * 60_000, Ordering::SeqCst);
    }

    fn console_now(&self) -> i64 {
        now_ms() + self.off.load(Ordering::SeqCst)
    }
}

fn write_secret(dir: &Path, mode: u32) -> PathBuf {
    let p = dir.join("secret");
    std::fs::write(&p, format!("{CLIENT_SECRET}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
    p
}

fn base_config(dir: &Path, mock_base: &str) -> Config {
    let mut cfg = Config::new(DOMAIN, "unused.toml");
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.private_port_range = [0, 0];
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_tcp_port_range = [0, 0];
    cfg.limits.shutdown_grace_secs = 2;
    cfg.state = Some(toml::from_str(&format!("dir = {:?}", dir.join("state"))).unwrap());
    cfg.admin.enabled = true;
    cfg.admin.admin_users = vec!["alice".into()];
    cfg.admin.github_client_id = "cid".into();
    cfg.admin.github_client_secret_file = Some(write_secret(dir, 0o600));
    cfg.admin.github_oauth_base = mock_base.to_owned();
    cfg.github.api_base = mock_base.to_owned();
    cfg.admin.google_client_id = GOOGLE_ID.into();
    cfg.admin.google_client_secret_file = Some(dir.join("secret"));
    cfg.admin.google_oauth_base = mock_base.to_owned();
    cfg.admin.admin_emails = vec![GOOGLE_EMAIL.into()];
    cfg.admin.local_login = true;
    cfg.admin.super_admin_password_hash_file = Some(write_hash(dir, BOOT_PW));
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    cfg
}

/// A deliberately cheap Argon2id hash (the server verifies with the parameters in the string).
fn cheap_hash(pw: &str) -> String {
    let salt = SaltString::encode_b64(&[7u8; 16]).unwrap();
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(1024, 1, 1, None).unwrap(),
    )
    .hash_password(pw.as_bytes(), &salt)
    .unwrap()
    .to_string()
}

fn write_hash(dir: &Path, pw: &str) -> PathBuf {
    let p = dir.join("super.hash");
    std::fs::write(&p, format!("{}\n", cheap_hash(pw))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

fn token_auth() -> Arc<TokenFileAuth> {
    let hash = hex::encode(sha(b"unused-token"));
    Arc::new(
        TokenFileAuth::from_toml_str(&format!(
            "[[user]]\nid = \"alice\"\ntoken_sha256 = \"{hash}\"\n"
        ))
        .unwrap(),
    )
}

async fn env(tweak: impl FnOnce(&mut Config)) -> Env {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let mock = spawn_mock().await;
    let mut cfg = base_config(dir.path(), &mock.base);
    tweak(&mut cfg);
    let off = Arc::new(AtomicI64::new(0));
    let (o2, base) = (Arc::clone(&off), now_ms());
    let clock: bridgex_server::store::writer::Clock =
        Arc::new(move || base + o2.load(Ordering::SeqCst));
    let shutdown = CancellationToken::new();
    let server = bridgex_server::start_with_clock(cfg, token_auth(), shutdown.clone(), clock)
        .await
        .unwrap();
    let http = server.http_addr;
    let server = Arc::new(server);
    let s2 = Arc::clone(&server);
    tokio::spawn(async move { s2.wait().await });
    Env {
        http,
        dir,
        mock,
        off,
        shutdown,
        server,
    }
}

// ------------------------------------------------------------------ http helpers

fn request(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let has = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let mut s = format!("{method} {path} HTTP/1.1\r\nHost: {DOMAIN}\r\n");
    if !has("x-forwarded-proto") {
        s.push_str("X-Forwarded-Proto: https\r\n");
    }
    if !has("x-forwarded-for") {
        s.push_str(&format!("X-Forwarded-For: {IP}\r\n"));
    }
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("Connection: close\r\n\r\n");
    s.into_bytes()
}

async fn send(e: &Env, method: &str, path: &str, headers: &[(&str, &str)]) -> String {
    raw_request(e.http, &[&request(method, path, headers)]).await
}

fn hdrs_all(resp: &str, name: &str) -> Vec<String> {
    resp.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
        .collect()
}

fn hdr(resp: &str, name: &str) -> Option<String> {
    hdrs_all(resp, name).into_iter().next()
}

fn body_json(resp: &str) -> serde_json::Value {
    let b = resp.split_once("\r\n\r\n").map_or("", |x| x.1);
    serde_json::from_str(b).unwrap_or(serde_json::Value::Null)
}

fn set_cookie(resp: &str, name: &str) -> Option<String> {
    hdrs_all(resp, "set-cookie")
        .into_iter()
        .find(|c| c.starts_with(&format!("{name}=")))
}

fn cookie_value(set: &str) -> String {
    set.split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned()
}

struct Flow {
    state: String,
    challenge: String,
    oauth_cookie: String,
}

async fn start(e: &Env, ip: &str) -> (String, Flow) {
    let r = send(
        e,
        "GET",
        "/admin/auth/github/start",
        &[("X-Forwarded-For", ip)],
    )
    .await;
    assert_eq!(status(&r), 302, "{r}");
    let loc = hdr(&r, "location").unwrap();
    let q: HashMap<String, String> = form(loc.split_once('?').unwrap().1);
    let oauth = set_cookie(&r, OAUTH).unwrap();
    let flow = Flow {
        state: q["state"].clone(),
        challenge: q["code_challenge"].clone(),
        oauth_cookie: format!("{OAUTH}={}", cookie_value(&oauth)),
    };
    (r, flow)
}

async fn callback(e: &Env, code: &str, state: &str, cookie: Option<&str>) -> String {
    let path = format!("/admin/auth/github/callback?code={code}&state={state}");
    match cookie {
        Some(c) => send(e, "GET", &path, &[("Cookie", c)]).await,
        None => send(e, "GET", &path, &[]).await,
    }
}

/// Full browser login; returns the callback response and the session cookie value.
async fn login_as(
    e: &Env,
    login: &str,
    id: u64,
    code: &str,
    old_session: Option<&str>,
) -> (String, Option<String>) {
    let (_, f) = start(e, IP).await;
    e.mock.grant(code, login, id, &f.challenge);
    let cookie = match old_session {
        Some(s) => format!("{}; {SESSION}={s}", f.oauth_cookie),
        None => f.oauth_cookie.clone(),
    };
    let r = callback(e, code, &f.state, Some(&cookie)).await;
    let sid = set_cookie(&r, SESSION).map(|c| cookie_value(&c));
    (r, sid)
}

async fn get_session(e: &Env, sid: &str) -> String {
    send(
        e,
        "GET",
        "/admin/api/session",
        &[("Cookie", &format!("{SESSION}={sid}"))],
    )
    .await
}

async fn mutate(
    e: &Env,
    method: &str,
    path: &str,
    sid: &str,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> String {
    let cookie = format!("{SESSION}={sid}");
    let mut h = vec![("Cookie", cookie.as_str())];
    if let Some(c) = csrf {
        h.push(("X-CSRF-Token", c));
    }
    if let Some(o) = origin {
        h.push(("Origin", o));
    }
    send(e, method, path, &h).await
}

fn origin() -> String {
    format!("https://{DOMAIN}")
}

type Row = (String, String, Option<String>, String);

async fn audit_rows(e: &Env) -> Vec<Row> {
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .read(|c| {
            let mut s =
                c.prepare("SELECT actor, action, ip, details FROM audit_log ORDER BY id")?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok(rows.map(Result::unwrap).collect())
        })
        .await
        .unwrap()
}

fn actions(rows: &[Row], action: &str) -> Vec<Row> {
    rows.iter().filter(|r| r.1 == action).cloned().collect()
}

async fn count_sessions(e: &Env) -> i64 {
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM admin_sessions", [], |r| r.get(0))?))
        .await
        .unwrap()
}

// ------------------------------------------------------------------ log capture

static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> Arc<Mutex<Vec<u8>>> {
    Arc::clone(LOGS.get_or_init(|| {
        let buf: Arc<Mutex<Vec<u8>>> = Arc::default();
        let b2 = Arc::clone(&buf);
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogWriter(Arc::clone(&b2)))
            .try_init();
        buf
    }))
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn login_happy_path_cookies_and_audit() {
    let e = env(|_| {}).await;
    let (r, f) = start(&e, IP).await;
    // Authorize redirect: exact cookie attributes and PKCE/state parameters.
    let loc = hdr(&r, "location").unwrap();
    assert!(
        loc.starts_with(&format!("{}/login/oauth/authorize?", e.mock.base)),
        "{loc}"
    );
    let q = form(loc.split_once('?').unwrap().1);
    assert_eq!(q["client_id"], "cid");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["scope"], "read:user");
    assert_eq!(q["allow_signup"], "false");
    assert_eq!(
        q["redirect_uri"],
        format!("https://{DOMAIN}/admin/auth/github/callback")
    );
    assert_eq!(q["state"], f.state);
    let oauth = set_cookie(&r, OAUTH).unwrap();
    let (st, ver) = cookie_value(&oauth)
        .split_once('.')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap();
    assert_eq!(st, f.state);
    assert_eq!(
        oauth,
        format!("{OAUTH}={st}.{ver}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600")
    );
    assert_eq!(
        b64(&sha(ver.as_bytes())),
        f.challenge,
        "challenge is S256(verifier)"
    );

    e.mock.grant("code1", "Alice", 1001, &f.challenge);
    let r = callback(&e, "code1", &f.state, Some(&f.oauth_cookie)).await;
    assert_eq!(status(&r), 303, "{r}");
    assert_eq!(hdr(&r, "location").as_deref(), Some("/admin/"));
    let sess = set_cookie(&r, SESSION).unwrap();
    let sid = cookie_value(&sess);
    assert_eq!(sid.len(), 43);
    assert_eq!(
        sess,
        format!("{SESSION}={sid}; Secure; HttpOnly; SameSite=Strict; Path=/")
    );
    for forbidden in ["Domain", "Max-Age", "Expires"] {
        assert!(!sess.contains(forbidden), "{sess}");
    }
    assert_eq!(
        set_cookie(&r, OAUTH).unwrap(),
        format!("{OAUTH}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    );
    // GitHub saw the secret, the code and the verifier; redirects are never followed.
    let forms = e.mock.forms.lock().unwrap().clone();
    assert_eq!(forms.len(), 1);
    assert_eq!(forms[0]["code_verifier"], ver);
    assert_eq!(forms[0]["code"], "code1");
    assert_eq!(
        forms[0]["redirect_uri"],
        format!("https://{DOMAIN}/admin/auth/github/callback")
    );

    let s = get_session(&e, &sid).await;
    assert_eq!(status(&s), 200, "{s}");
    let j = body_json(&s);
    assert_eq!(j["identity"], "github:1001");
    assert_eq!(j["role"], "admin");
    assert_eq!(j["permissions"].as_array().unwrap().len(), 8);
    assert_eq!(j["must_change"], false);
    assert_eq!(j["csrf_token"], csrf_of(&sid));
    assert_eq!(j["server"]["domain"], DOMAIN);
    assert_eq!(hdr(&s, "cache-control").as_deref(), Some("no-store"));

    let rows = audit_rows(&e).await;
    let logins = actions(&rows, "login");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].0, "admin:github:1001");
    assert_eq!(
        logins[0].2.as_deref(),
        Some("203.0.113.0"),
        "truncated address"
    );
    e.shutdown.cancel();
}

#[tokio::test]
async fn state_checks_and_replay() {
    let e = env(|_| {}).await;
    let (_, f) = start(&e, IP).await;
    e.mock.grant("c-a", "alice", 1, &f.challenge);
    // Wrong state, missing cookie, tampered cookie, missing state: all 400, never an exchange.
    let r = callback(&e, "c-a", "WRONG", Some(&f.oauth_cookie)).await;
    assert_eq!(status(&r), 400, "{r}");
    let r = callback(&e, "c-a", &f.state, None).await;
    assert_eq!(status(&r), 400);
    let r = callback(
        &e,
        "c-a",
        &f.state,
        Some(&format!("{OAUTH}=other.verifier")),
    )
    .await;
    assert_eq!(status(&r), 400);
    let r = send(
        &e,
        "GET",
        "/admin/auth/github/callback?code=c-a",
        &[("Cookie", &f.oauth_cookie)],
    )
    .await;
    assert_eq!(status(&r), 400);
    assert_eq!(e.mock.exchanges.load(Ordering::SeqCst), 0);
    assert!(set_cookie(&r, SESSION).is_none());

    // Failed attempts do not burn the pending state; the genuine callback works once, then never.
    let r = callback(&e, "c-a", &f.state, Some(&f.oauth_cookie)).await;
    assert_eq!(status(&r), 303, "{r}");
    e.mock.grant("c-a", "alice", 1, &f.challenge);
    let r = callback(&e, "c-a", &f.state, Some(&f.oauth_cookie)).await;
    assert_eq!(
        status(&r),
        400,
        "replayed callback must fail even with a valid cookie"
    );
    assert_eq!(count_sessions(&e).await, 1);
    let denied = actions(&audit_rows(&e).await, "login_denied");
    assert!(denied.len() >= 5, "{denied:?}");
    assert!(denied
        .iter()
        .all(|d| d.0 == "system" && d.3.contains("state")));
    e.shutdown.cancel();
}

#[tokio::test]
async fn pkce_verifier_is_checked_and_code_reuse_is_rejected() {
    let e = env(|_| {}).await;
    // A grant bound to someone else's challenge fails the verifier check at GitHub.
    let (_, f) = start(&e, IP).await;
    e.mock.grant("c-bad", "alice", 1, "not-this-challenge");
    let r = callback(&e, "c-bad", &f.state, Some(&f.oauth_cookie)).await;
    assert_eq!(status(&r), 403, "{r}");
    assert!(set_cookie(&r, SESSION).is_none());
    assert_eq!(e.mock.exchanges.load(Ordering::SeqCst), 1);

    // First use of a code works, a second flow with the same code does not.
    let (r, sid) = login_as(&e, "alice", 1, "c-once", None).await;
    assert_eq!(status(&r), 303);
    assert!(sid.is_some());
    let (_, f2) = start(&e, IP).await;
    let r = callback(&e, "c-once", &f2.state, Some(&f2.oauth_cookie)).await;
    assert_eq!(status(&r), 403, "{r}");
    assert!(set_cookie(&r, SESSION).is_none());
    assert_eq!(count_sessions(&e).await, 1);
    e.shutdown.cancel();
}

#[tokio::test]
async fn non_allow_listed_login_is_denied_and_audited() {
    let e = env(|_| {}).await;
    let (r, sid) = login_as(&e, "mallory", 2002, "c-m", None).await;
    assert_eq!(status(&r), 403, "{r}");
    assert!(sid.is_none());
    assert_eq!(count_sessions(&e).await, 0);
    let rows = audit_rows(&e).await;
    let denied = actions(&rows, "login_denied");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].0, "admin:github:2002");
    assert!(denied[0].3.contains("not_allowed") && denied[0].3.contains("mallory"));
    assert!(actions(&rows, "login").is_empty());
    e.shutdown.cancel();
}

#[tokio::test]
async fn session_idle_expiry_audited_and_cookie_cleared() {
    let e = env(|_| {}).await;
    let (_, sid) = login_as(&e, "alice", 1, "c1", None).await;
    let sid = sid.unwrap();
    e.advance_mins(29);
    assert_eq!(status(&get_session(&e, &sid).await), 200);
    // Activity at minute 29 pushes the idle deadline to minute 59.
    e.advance_mins(29);
    assert_eq!(status(&get_session(&e, &sid).await), 200);
    e.advance_mins(31);
    let r = get_session(&e, &sid).await;
    assert_eq!(status(&r), 401, "{r}");
    assert_eq!(
        set_cookie(&r, SESSION).unwrap(),
        format!("{SESSION}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    );
    assert_eq!(count_sessions(&e).await, 0);
    let ex = actions(&audit_rows(&e).await, "session.expired");
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0].0, "admin:github:1");
    assert!(ex[0].3.contains("idle"));
    assert_eq!(status(&get_session(&e, &sid).await), 401);
    e.shutdown.cancel();
}

#[tokio::test]
async fn session_absolute_expiry_even_when_active() {
    let e = env(|c| c.admin.session_max_hours = 1).await;
    let (_, sid) = login_as(&e, "alice", 1, "c1", None).await;
    let sid = sid.unwrap();
    for _ in 0..2 {
        e.advance_mins(25);
        assert_eq!(status(&get_session(&e, &sid).await), 200);
    }
    e.advance_mins(25); // minute 75, last activity 25 minutes ago: only the absolute limit applies
    let r = get_session(&e, &sid).await;
    assert_eq!(status(&r), 401, "{r}");
    let ex = actions(&audit_rows(&e).await, "session.expired");
    assert_eq!(ex.len(), 1);
    assert!(ex[0].3.contains("absolute"), "{ex:?}");
    e.shutdown.cancel();
}

#[tokio::test]
async fn csrf_and_origin_matrix_and_logout() {
    let e = env(|_| {}).await;
    let (_, sid) = login_as(&e, "alice", 1, "c1", None).await;
    let sid = sid.unwrap();
    let (_, sid2) = login_as(&e, "alice", 1, "c2", None).await;
    let sid2 = sid2.unwrap();
    let good = csrf_of(&sid);
    let o = origin();
    let path = "/admin/api/logout";
    let cases: [(&str, Option<&str>, Option<&str>); 8] = [
        ("no token, no origin", None, None),
        ("origin only", None, Some(&o)),
        ("token only", Some(&good), None),
        ("foreign origin", Some(&good), Some("https://evil.example")),
        ("null origin", Some(&good), Some("null")),
        ("http scheme origin", Some(&good), Some("http://test.local")),
        ("wrong token", Some("nope"), Some(&o)),
        ("other session's token", Some(&csrf_of(&sid2)), Some(&o)),
    ];
    for (name, tok, org) in cases {
        let r = mutate(&e, "POST", path, &sid, tok, org).await;
        assert_eq!(status(&r), 403, "{name}: {r}");
        assert_eq!(body_json(&r)["error"]["code"], "csrf", "{name}");
    }
    // Rejections did not end the session; a mutation without any session is 401, not 403.
    assert_eq!(status(&get_session(&e, &sid).await), 200);
    let r = send(&e, "POST", path, &[("Origin", &o)]).await;
    assert_eq!(status(&r), 401);

    let r = mutate(&e, "POST", path, &sid, Some(&good), Some(&o)).await;
    assert_eq!(status(&r), 204, "{r}");
    assert!(set_cookie(&r, SESSION).unwrap().contains("Max-Age=0"));
    assert_eq!(
        status(&get_session(&e, &sid).await),
        401,
        "logout invalidates the session"
    );
    assert_eq!(
        status(&get_session(&e, &sid2).await),
        200,
        "other sessions stay"
    );
    let rows = audit_rows(&e).await;
    let lo = actions(&rows, "logout");
    assert_eq!(lo.len(), 1);
    assert_eq!(lo[0].0, "admin:github:1");
    e.shutdown.cancel();
}

#[tokio::test]
async fn login_rotation_replaces_the_presented_session() {
    let e = env(|_| {}).await;
    let (_, old) = login_as(&e, "alice", 1, "c1", None).await;
    let old = old.unwrap();
    let (_, new) = login_as(&e, "alice", 1, "c2", Some(&old)).await;
    let new = new.unwrap();
    assert_ne!(old, new);
    assert_eq!(
        status(&get_session(&e, &old).await),
        401,
        "fixation: old id is dead"
    );
    assert_eq!(status(&get_session(&e, &new).await), 200);
    assert_eq!(count_sessions(&e).await, 1);
    e.shutdown.cancel();
}

#[tokio::test]
async fn per_ip_limit_uses_v6_slash_64_and_a_global_limit_exists() {
    let e = env(|c| c.admin.login_per_min = 2).await;
    let start_from = |ip: &'static str| {
        let e = &e;
        async move {
            status(
                &send(
                    e,
                    "GET",
                    "/admin/auth/github/start",
                    &[("X-Forwarded-For", ip)],
                )
                .await,
            )
        }
    };
    assert_eq!(start_from(IP).await, 302);
    assert_eq!(start_from(IP).await, 302);
    assert_eq!(start_from(IP).await, 429);
    assert_eq!(
        start_from("198.51.100.1").await,
        302,
        "other address, own bucket"
    );
    // IPv6: three addresses in one /64 share a bucket, another /64 does not.
    assert_eq!(start_from("2001:db8:1:2::1").await, 302);
    assert_eq!(start_from("2001:db8:1:2:ffff::2").await, 302);
    assert_eq!(start_from("2001:db8:1:2::99").await, 429);
    assert_eq!(start_from("2001:db8:1:3::1").await, 302);
    // The callback shares the same buckets.
    let r = send(&e, "GET", "/admin/auth/github/callback?code=x&state=y", &[]).await;
    assert_eq!(status(&r), 429);
    assert_eq!(body_json(&r)["error"]["code"], "rate_limited");
    e.shutdown.cancel();

    let e = env(|c| {
        c.admin.login_per_min = 100;
        c.admin.login_global_per_min = 3;
    })
    .await;
    for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        assert_eq!(
            status(
                &send(
                    &e,
                    "GET",
                    "/admin/auth/github/start",
                    &[("X-Forwarded-For", ip)]
                )
                .await
            ),
            302
        );
    }
    let r = send(
        &e,
        "GET",
        "/admin/auth/github/start",
        &[("X-Forwarded-For", "192.0.2.4")],
    )
    .await;
    assert_eq!(status(&r), 429, "global cap across addresses");
    e.shutdown.cancel();
}

/// (method, concrete path, permission) straight from ADMIN_PLAN section 7a.
const ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "/stats/overview", "view_dashboard"),
    ("GET", "/anomalies", "view_dashboard"),
    ("GET", "/system", "view_dashboard"),
    ("GET", "/tunnels", "view_tunnels"),
    ("GET", "/tunnels/history", "view_tunnels"),
    ("GET", "/activity", "view_activity"),
    ("POST", "/tunnels/abc/kick", "kick"),
    ("POST", "/tunnels/abc/pause", "pause"),
    ("POST", "/tunnels/abc/resume", "pause"),
    ("GET", "/users", "manage_users"),
    ("GET", "/users/7", "manage_users"),
    ("GET", "/roles", "manage_users"),
    ("POST", "/users", "manage_users"),
    ("PATCH", "/users/7", "manage_users"),
    ("POST", "/users/7/approve", "manage_users"),
    ("POST", "/users/7/reject", "manage_users"),
    ("POST", "/users/7/reconsider", "manage_users"),
    ("POST", "/users/7/block", "manage_users"),
    ("POST", "/users/7/unblock", "manage_users"),
    ("POST", "/users/7/disable", "manage_users"),
    ("POST", "/users/7/enable", "manage_users"),
    ("POST", "/users/7/reset-password", "manage_users"),
    ("POST", "/users/7/tokens", "manage_users"),
    ("DELETE", "/users/7/tokens/9", "manage_users"),
    ("PUT", "/roles/member", "manage_users"),
    ("GET", "/audit", "view_audit"),
    ("GET", "/audit/verify", "view_audit"),
    ("GET", "/reserved-names", "manage_setup"),
    ("POST", "/reserved-names", "manage_setup"),
    ("DELETE", "/reserved-names/name", "manage_setup"),
    ("GET", "/ipblocks", "manage_setup"),
    ("POST", "/ipblocks", "manage_setup"),
    ("DELETE", "/ipblocks/3", "manage_setup"),
    ("GET", "/rules", "manage_setup"),
    ("POST", "/rules", "manage_setup"),
    ("PATCH", "/rules/3", "manage_setup"),
    ("DELETE", "/rules/3", "manage_setup"),
];

const UNLISTED: &[(&str, &str)] = &[
    ("GET", "/nope"),
    ("POST", "/session"),
    ("GET", "/logout"),
    ("PUT", "/users"),
    ("GET", "/users/7/unknown"),
    ("GET", "/users/7/tokens"),
    ("POST", "/live/pause"),
    ("DELETE", "/tunnels/abc"),
    ("DELETE", "/audit"),
    ("GET", "/"),
];

fn role_perms(role: &str) -> &'static [&'static str] {
    match role {
        "member" => &["view_dashboard", "view_tunnels", "view_activity"],
        "viewer" => &["view_dashboard", "view_tunnels"],
        _ => &[
            "view_dashboard",
            "view_tunnels",
            "view_activity",
            "pause",
            "kick",
            "manage_users",
            "view_audit",
            "manage_setup",
        ],
    }
}

/// Inserts a ready session for `identity` with `role`; returns the cookie value.
fn plant_session(e: &Env, identity: &str, role: &str) -> String {
    let store = Store::open(&e.state_dir()).unwrap();
    let mut conn = store.writer_connection().unwrap();
    let provider = identity.split(':').next().unwrap();
    sdb::set_identity(&mut conn, identity, provider, None, role, now_ms()).unwrap();
    let sid = b64(&sha(format!("sid-{identity}").as_bytes()));
    let now = e.console_now();
    sdb::insert_session(
        &mut conn,
        identity,
        &sha(sid.as_bytes()),
        &sha(csrf_of(&sid).as_bytes()),
        now,
        now + 3_600_000,
    )
    .unwrap();
    sid
}

#[tokio::test]
async fn authorization_table_401_vs_403_per_role_per_route() {
    let e = env(|_| {}).await;
    let o = origin();
    // No session: 401 on everything, listed or not.
    for (m, p, _) in ROUTES {
        let r = send(&e, m, &format!("/admin/api{p}"), &[("Origin", &o)]).await;
        assert_eq!(status(&r), 401, "{m} {p}");
    }
    for (m, p) in UNLISTED {
        let r = send(&e, m, &format!("/admin/api{p}"), &[("Origin", &o)]).await;
        assert_eq!(status(&r), 401, "{m} {p}");
    }
    for role in ["admin", "member", "viewer"] {
        let sid = plant_session(&e, &format!("local:{role}"), role);
        let csrf = csrf_of(&sid);
        let s = get_session(&e, &sid).await;
        assert_eq!(status(&s), 200, "{role}: {s}");
        let j = body_json(&s);
        assert_eq!(j["identity"], format!("local:{role}"));
        assert_eq!(j["role"], role);
        let want: Vec<&str> = role_perms(role).to_vec();
        let got: Vec<String> = j["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(got.len(), want.len(), "{role}");
        for p in want {
            assert!(got.iter().any(|g| g == p), "{role} lacks {p}");
        }
        for (m, p, perm) in ROUTES {
            let r = mutate(
                &e,
                m,
                &format!("/admin/api{p}"),
                &sid,
                Some(&csrf),
                Some(&o),
            )
            .await;
            let allowed = perm.is_empty() || role_perms(role).contains(perm);
            // Past the gate the handler answers (200/400/404/501 for these bare requests);
            // only the gate itself says `forbidden` or 401.
            let code = body_json(&r)["error"]["code"].clone();
            if allowed {
                assert!(
                    status(&r) != 401 && code != "forbidden",
                    "{role} {m} {p}: {r}"
                );
            } else {
                assert_eq!(status(&r), 403, "{role} {m} {p}: {r}");
                assert_eq!(code, "forbidden");
            }
        }
        for (m, p) in UNLISTED {
            let r = mutate(
                &e,
                m,
                &format!("/admin/api{p}"),
                &sid,
                Some(&csrf),
                Some(&o),
            )
            .await;
            assert_eq!(status(&r), 403, "unlisted {role} {m} {p}");
        }
    }
    e.shutdown.cancel();
}

#[tokio::test]
async fn pause_stays_admin_only_even_if_the_stored_map_grants_it() {
    let e = env(|_| {}).await;
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .writer_connection()
        .unwrap()
        .execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('role_perms', ?1)",
            [r#"{"member":["view_dashboard","pause","kick"],"viewer":[]}"#],
        )
        .unwrap();
    let sid = plant_session(&e, "local:m", "member");
    let csrf = csrf_of(&sid);
    let o = origin();
    let r = mutate(
        &e,
        "POST",
        "/admin/api/tunnels/x/pause",
        &sid,
        Some(&csrf),
        Some(&o),
    )
    .await;
    assert_eq!(status(&r), 403);
    let r = mutate(
        &e,
        "POST",
        "/admin/api/tunnels/x/kick",
        &sid,
        Some(&csrf),
        Some(&o),
    )
    .await;
    assert_eq!(status(&r), 404, "kick granted by the persisted map: {r}");
    let r = mutate(&e, "GET", "/admin/api/tunnels", &sid, None, None).await;
    assert_eq!(status(&r), 403, "view_tunnels removed by the persisted map");
    let perms = body_json(&get_session(&e, &sid).await)["permissions"].clone();
    assert_eq!(perms, serde_json::json!(["view_dashboard", "kick"]));
    e.shutdown.cancel();
}

#[tokio::test]
async fn identities_never_collide_and_revocation_follows_the_reloaded_list() {
    let e = env(|_| {}).await;
    // GitHub login `alice` (id 1001) and a token-file style user `alice` are distinct identities.
    let (_, gh) = login_as(&e, "alice", 1001, "c1", None).await;
    let gh = gh.unwrap();
    let file = plant_session(&e, "file:alice", "member");
    let local = plant_session(&e, "local:alice", "viewer");
    let (jg, jf, jl) = (
        body_json(&get_session(&e, &gh).await),
        body_json(&get_session(&e, &file).await),
        body_json(&get_session(&e, &local).await),
    );
    assert_eq!(
        (jg["identity"].as_str(), jg["role"].as_str()),
        (Some("github:1001"), Some("admin"))
    );
    assert_eq!(
        (jf["identity"].as_str(), jf["role"].as_str()),
        (Some("file:alice"), Some("member"))
    );
    assert_eq!(
        (jl["identity"].as_str(), jl["role"].as_str()),
        (Some("local:alice"), Some("viewer"))
    );
    // A session cookie only ever resolves to its own identity.
    assert_ne!(gh, file);

    e.shutdown.cancel();

    // Same scenario with a config file behind the server.
    let dir = tempfile::tempdir().unwrap();
    let cfg_file = dir.path().join("server.toml");
    let e2 = env_with_source(&cfg_file).await;
    let (_, gh) = login_as(&e2, "alice", 1001, "c1", None).await;
    let gh = gh.unwrap();
    let file = plant_session(&e2, "file:alice", "member");
    std::fs::write(&cfg_file, config_text(&e2, "\"bob\"")).unwrap();
    e2.server.reload_admin_users().await.unwrap();
    let r = get_session(&e2, &gh).await;
    assert_eq!(
        status(&r),
        401,
        "removed admin's session dies on the next request: {r}"
    );
    assert_eq!(
        status(&get_session(&e2, &file).await),
        200,
        "file:alice is another identity"
    );
    let revoked = actions(&audit_rows(&e2).await, "session.revoked");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].0, "admin:github:1001");
    // alice can no longer sign in; a broken file keeps the previous list.
    let (r, sid) = login_as(&e2, "alice", 1001, "c2", None).await;
    assert_eq!(status(&r), 403);
    assert!(sid.is_none());
    std::fs::write(&cfg_file, "this is not toml = = =").unwrap();
    assert!(e2.server.reload_admin_users().await.is_err());
    let (r, _) = login_as(&e2, "alice", 1001, "c3", None).await;
    assert_eq!(status(&r), 403, "failed reload keeps the previous list");
    let (r, sid) = login_as(&e2, "bob", 2, "c4", None).await;
    assert_eq!(status(&r), 303, "{r}");
    assert!(sid.is_some());
    e2.shutdown.cancel();
}

fn config_text(e: &Env, users: &str) -> String {
    format!(
        "domain = \"{DOMAIN}\"\ncontrol_addr = \"127.0.0.1:0\"\ntokens_file = \"t.toml\"\ntrusted_proxies = [\"127.0.0.1/32\"]\n\
         [state]\ndir = {:?}\n[admin]\nenabled = true\nadmin_users = [{users}]\ngithub_client_id = \"cid\"\ngithub_client_secret_file = {:?}\n",
        e.state_dir(),
        e.dir.path().join("secret")
    )
}

async fn env_with_source(cfg_file: &Path) -> Env {
    let p = cfg_file.to_owned();
    // `source_path` is only needed for reload; the server itself is configured in code.
    env(move |c| c.source_path = Some(p)).await
}

#[tokio::test]
async fn cookie_hygiene_prefix_and_size() {
    let e = env(|_| {}).await;
    let (_, sid) = login_as(&e, "alice", 1, "c1", None).await;
    let sid = sid.unwrap();
    // A cookie without the __Host- prefix (settable by a sibling tunnel host) is ignored.
    let r = send(
        &e,
        "GET",
        "/admin/api/session",
        &[("Cookie", &format!("bx_session={sid}"))],
    )
    .await;
    assert_eq!(status(&r), 401);
    // An oversized Cookie header is ignored entirely.
    let big = format!("{SESSION}={sid}; pad={}", "a".repeat(9000));
    let r = send(&e, "GET", "/admin/api/session", &[("Cookie", &big)]).await;
    assert_eq!(status(&r), 401);
    // Duplicate session cookies are ambiguous and refused.
    let dup = format!("{SESSION}={sid}; {SESSION}={sid}");
    let r = send(&e, "GET", "/admin/api/session", &[("Cookie", &dup)]).await;
    assert_eq!(status(&r), 401);
    // Malformed ids never reach the database.
    let r = send(
        &e,
        "GET",
        "/admin/api/session",
        &[("Cookie", &format!("{SESSION}=short"))],
    )
    .await;
    assert_eq!(status(&r), 401);
    assert_eq!(status(&get_session(&e, &sid).await), 200);
    e.shutdown.cancel();
}

#[tokio::test]
async fn secrets_never_reach_logs_or_the_database() {
    let logs = capture_logs();
    let e = env(|_| {}).await;
    let (r, sid) = login_as(&e, "alice", 1001, "code-MARKER-77", None).await;
    assert_eq!(status(&r), 303, "{r}");
    let sid = sid.unwrap();
    let csrf = csrf_of(&sid);
    // Session id and CSRF token are stored hashed.
    let store = Store::open(&e.state_dir()).unwrap();
    let (id_hash, csrf_hash): (Vec<u8>, Vec<u8>) = store
        .read(|c| {
            Ok(c.query_row(
                "SELECT id_sha256, csrf_sha256 FROM admin_sessions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(id_hash, sha(sid.as_bytes()).to_vec());
    assert_eq!(csrf_hash, sha(csrf.as_bytes()).to_vec());
    let _ = mutate(
        &e,
        "POST",
        "/admin/api/logout",
        &sid,
        Some(&csrf),
        Some(&origin()),
    )
    .await;
    let (_, sid2) = login_as(&e, "mallory", 5, "code-MARKER-88", None).await;
    assert!(sid2.is_none());

    e.shutdown.cancel();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut hay = logs.lock().unwrap().clone();
    for f in ["bridgex.db", "bridgex.db-wal"] {
        if let Ok(b) = std::fs::read(e.state_dir().join(f)) {
            hay.extend(b);
        }
    }
    let has = |needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    for secret in [
        CLIENT_SECRET,
        "tok-code-MARKER",
        "code-MARKER-77",
        "code-MARKER-88",
        sid.as_str(),
        csrf.as_str(),
    ] {
        assert!(
            !has(secret),
            "secret {secret:?} leaked into logs or the database"
        );
    }
}

#[tokio::test]
async fn dev_insecure_http_gate_is_unchanged() {
    let e = env(|c| {
        c.trusted_proxies.clear();
        c.admin.dev_insecure_http = true;
    })
    .await;
    let plain = |extra: &str| {
        format!("GET /admin/auth/github/start HTTP/1.1\r\nHost: {DOMAIN}\r\n{extra}Connection: close\r\n\r\n").into_bytes()
    };
    let r = raw_request(e.http, &[&plain("")]).await;
    assert_eq!(
        status(&r),
        302,
        "loopback plain HTTP works in dev mode: {r}"
    );
    let loc = hdr(&r, "location").unwrap();
    assert!(form(loc.split_once('?').unwrap().1)["redirect_uri"]
        .starts_with(&format!("http://{DOMAIN}/")));
    for h in [
        "X-Forwarded-For: 198.51.100.7\r\n",
        "X-Forwarded-Proto: http\r\n",
    ] {
        let r = raw_request(e.http, &[&plain(h)]).await;
        assert_eq!(status(&r), 403, "{h}: {r}");
        let r = raw_request(
            e.http,
            &[format!(
                "GET /admin/api/session HTTP/1.1\r\nHost: {DOMAIN}\r\n{h}Connection: close\r\n\r\n"
            )
            .as_bytes()],
        )
        .await;
        assert_eq!(status(&r), 403, "{h}");
    }
    e.shutdown.cancel();

    // Without the flag, plain HTTP is refused for the auth and API paths too.
    let e = env(|c| c.trusted_proxies.clear()).await;
    for path in ["/admin/auth/github/start", "/admin/api/session"] {
        let r = raw_request(
            e.http,
            &[
                format!("GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            ],
        )
        .await;
        assert_eq!(status(&r), 403, "{path}");
        assert!(r.contains("requires HTTPS"));
    }
    e.shutdown.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn client_secret_file_permissions_are_enforced_at_startup() {
    for (mode, ok) in [
        (0o600, true),
        (0o400, true),
        (0o640, false),
        (0o644, false),
        (0o604, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = base_config(dir.path(), "http://127.0.0.1:1");
        write_secret(dir.path(), mode);
        cfg.admin.dev_insecure_http = false;
        let sd = CancellationToken::new();
        let r = bridgex_server::start(cfg, token_auth(), sd.clone()).await;
        match (r, ok) {
            (Ok(s), true) => {
                sd.cancel();
                s.wait().await;
            }
            (Err(err), false) => assert!(err.to_string().contains("too open"), "{mode:o}: {err}"),
            (Ok(_), false) => panic!("mode {mode:o} must be refused"),
            (Err(err), true) => panic!("mode {mode:o} must work: {err}"),
        }
    }
    // Missing and empty files are refused too.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(dir.path(), "http://127.0.0.1:1");
    cfg.admin.github_client_secret_file = Some(dir.path().join("absent"));
    let r = bridgex_server::start(cfg, token_auth(), CancellationToken::new()).await;
    assert!(r
        .err()
        .is_some_and(|e| e.to_string().contains("github client secret")));
}

// ------------------------------------------------------------------ A4b: local login

async fn post_json(e: &Env, path: &str, headers: &[(&str, &str)], body: &str) -> String {
    let has = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let mut s = format!("POST {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nX-Forwarded-Proto: https\r\n");
    if !has("x-forwarded-for") {
        s.push_str(&format!("X-Forwarded-For: {IP}\r\n"));
    }
    if !has("content-type") {
        s.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    raw_request(e.http, &[s.as_bytes()]).await
}

async fn local_login_from(e: &Env, user: &str, pw: &str, ip: &str) -> String {
    let o = origin();
    post_json(
        e,
        "/admin/auth/local",
        &[("Origin", &o), ("X-Forwarded-For", ip)],
        &serde_json::json!({ "username": user, "password": pw }).to_string(),
    )
    .await
}

async fn local_login(e: &Env, user: &str, pw: &str) -> String {
    local_login_from(e, user, pw, IP).await
}

fn sid_of(r: &str) -> String {
    cookie_value(&set_cookie(r, SESSION).expect("session cookie"))
}

async fn change_pw(e: &Env, sid: &str, current: &str, new: &str) -> String {
    let (cookie, csrf, o) = (format!("{SESSION}={sid}"), csrf_of(sid), origin());
    post_json(
        e,
        "/admin/auth/password",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf), ("Origin", &o)],
        &serde_json::json!({ "current": current, "new": new }).to_string(),
    )
    .await
}

async fn api_get(e: &Env, sid: &str, path: &str) -> String {
    send(e, "GET", path, &[("Cookie", &format!("{SESSION}={sid}"))]).await
}

/// Many sign-ins from one address in one test: lift the per-IP and global caps.
fn roomy_limits(c: &mut Config) {
    c.admin.login_per_min = 1000;
    c.admin.login_global_per_min = 100_000;
}

const NEW_PW: &str = "a-brand-new-passphrase";

#[tokio::test]
async fn local_bootstrap_login_forces_password_change_then_db_hash_wins() {
    let logs = capture_logs();
    let e = env(|_| {}).await;
    let r = local_login(&e, "Super", BOOT_PW).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(
        body_json(&r),
        serde_json::json!({"ok": true, "must_change": true})
    );
    let sess = set_cookie(&r, SESSION).unwrap();
    let sid = cookie_value(&sess);
    assert_eq!(
        sess,
        format!("{SESSION}={sid}; Secure; HttpOnly; SameSite=Strict; Path=/")
    );
    // A second bootstrap session, to prove a password change ends the others.
    let other = sid_of(&local_login(&e, "super", BOOT_PW).await);

    let s = body_json(&get_session(&e, &sid).await);
    assert_eq!(s["identity"], "local:super");
    assert_eq!(s["role"], "admin");
    assert_eq!(s["must_change"], true);

    // Gate: every console API call except session/logout/password answers 403.
    for (m, p) in [
        ("GET", "/admin/api/tunnels"),
        ("GET", "/admin/api/stats/summary"),
    ] {
        let r = api_get(&e, &sid, p).await;
        assert_eq!(status(&r), 403, "{m} {p}");
        assert_eq!(body_json(&r)["error"]["code"], "password_change_required");
    }
    let r = mutate(
        &e,
        "POST",
        "/admin/api/tunnels/x/pause",
        &sid,
        Some(&csrf_of(&sid)),
        Some(&origin()),
    )
    .await;
    assert_eq!(body_json(&r)["error"]["code"], "password_change_required");

    // Change endpoint: CSRF, origin, current password and strength are all enforced.
    let (cookie, o) = (format!("{SESSION}={sid}"), origin());
    let body = serde_json::json!({"current": BOOT_PW, "new": NEW_PW}).to_string();
    let r = post_json(
        &e,
        "/admin/auth/password",
        &[("Cookie", &cookie), ("Origin", &o)],
        &body,
    )
    .await;
    assert_eq!(status(&r), 403, "no csrf token: {r}");
    let r = post_json(
        &e,
        "/admin/auth/password",
        &[
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf_of(&sid)),
            ("Origin", "https://evil.example"),
        ],
        &body,
    )
    .await;
    assert_eq!(status(&r), 403, "foreign origin");
    let r = change_pw(&e, &sid, "not-the-password", NEW_PW).await;
    assert_eq!(status(&r), 403, "{r}");
    assert_eq!(body_json(&r)["error"]["code"], "invalid_credentials");
    let r = change_pw(&e, &sid, BOOT_PW, "short").await;
    assert_eq!(body_json(&r)["error"]["code"], "weak_password");
    let r = change_pw(&e, &sid, BOOT_PW, BOOT_PW).await;
    assert_eq!(
        body_json(&r)["error"]["code"],
        "weak_password",
        "equal to old"
    );
    assert!(
        !get_session(&e, &sid).await.contains("401 Unauthorized"),
        "failed attempts keep the session"
    );
    let r = change_pw(&e, &sid, BOOT_PW, NEW_PW).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(body_json(&r)["sessions_ended"], 1);

    // This session is free now; the other one is gone.
    assert_eq!(
        body_json(&get_session(&e, &sid).await)["must_change"],
        false
    );
    let r = api_get(&e, &sid, "/admin/api/tunnels").await;
    assert_eq!(status(&r), 200, "past the gate: {r}");
    assert_eq!(status(&get_session(&e, &other).await), 401);
    assert_eq!(count_sessions(&e).await, 1);

    // The database hash replaced the file hash: the bootstrap password is dead.
    assert_eq!(status(&local_login(&e, "super", BOOT_PW).await), 401);
    let r = local_login(&e, "super", NEW_PW).await;
    assert_eq!(body_json(&r)["must_change"], false);

    let rows = audit_rows(&e).await;
    assert_eq!(actions(&rows, "password.change").len(), 1);
    assert_eq!(actions(&rows, "password.change")[0].0, "admin:local:super");
    assert_eq!(actions(&rows, "password.change_failed").len(), 1);
    assert_eq!(actions(&rows, "login").len(), 3);
    assert_eq!(actions(&rows, "login_failed").len(), 1);
    // No password material anywhere: logs or audit.
    let log = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    for secret in [BOOT_PW, NEW_PW, "not-the-password", "$argon2id$"] {
        assert!(!log.contains(secret), "log leaks {secret}");
        assert!(
            !rows
                .iter()
                .any(|r| r.3.contains(secret) || r.0.contains(secret)),
            "audit leaks {secret}"
        );
    }
    e.shutdown.cancel();
}

#[tokio::test]
async fn local_wrong_password_and_unknown_user_look_identical_and_are_audited() {
    let e = env(|_| {}).await;
    let wrong = local_login(&e, "super", "wrong-password-here").await;
    let unknown = local_login(&e, "nobody", "wrong-password-here").await;
    let weird = local_login(&e, "Bad Name!", "x").await;
    for r in [&wrong, &unknown, &weird] {
        assert_eq!(status(r), 401, "{r}");
        assert!(set_cookie(r, SESSION).is_none());
    }
    assert_eq!(body_json(&wrong), body_json(&unknown));
    assert_eq!(body_json(&wrong), body_json(&weird));
    assert_eq!(body_json(&wrong)["error"]["code"], "invalid_credentials");
    let rows = audit_rows(&e).await;
    let failed = actions(&rows, "login_failed");
    assert_eq!(failed.len(), 3);
    assert!(failed.iter().all(|r| r.3.contains("bad_credentials")));
    assert!(failed[1].3.contains("nobody"));
    assert!(failed[2].3.contains("invalid"), "{}", failed[2].3);
    assert_eq!(failed[0].2.as_deref(), Some("203.0.113.0"));
    assert_eq!(count_sessions(&e).await, 0);
    // Bad JSON.
    let o = origin();
    let r = post_json(&e, "/admin/auth/local", &[("Origin", &o)], "{nope").await;
    assert_eq!(status(&r), 400);
    e.shutdown.cancel();
}

#[tokio::test]
async fn local_lockout_after_five_failures_applies_to_known_and_unknown_names() {
    let e = env(roomy_limits).await;
    for user in ["super", "ghost"] {
        for _ in 0..5 {
            assert_eq!(
                status(&local_login(&e, user, "wrong-password-here").await),
                401
            );
        }
        let pw = if user == "super" { BOOT_PW } else { "x" };
        let r = local_login(&e, user, pw).await;
        assert_eq!(status(&r), 429, "{user}: {r}");
        assert_eq!(body_json(&r)["error"]["code"], "locked");
        assert!(set_cookie(&r, SESSION).is_none(), "even the right password");
        // Still locked just before the 15 minutes pass.
    }
    e.advance_mins(14);
    assert_eq!(
        status(&local_login_from(&e, "super", BOOT_PW, "198.51.100.7").await),
        429
    );
    e.advance_mins(2);
    let r = local_login_from(&e, "super", BOOT_PW, "198.51.100.7").await;
    assert_eq!(status(&r), 200, "lock expired: {r}");
    let rows = audit_rows(&e).await;
    assert_eq!(actions(&rows, "login_locked").len(), 2);
    assert!(actions(&rows, "login_failed")
        .iter()
        .any(|r| r.3.contains("locked")));
    e.shutdown.cancel();
}

#[tokio::test]
async fn local_login_is_rate_limited_per_ip_and_globally() {
    let e = env(|c| c.admin.login_per_min = 3).await;
    for _ in 0..3 {
        assert_eq!(status(&local_login(&e, "ghost", "x").await), 401);
    }
    let r = local_login(&e, "super", BOOT_PW).await;
    assert_eq!(status(&r), 429, "{r}");
    assert_eq!(body_json(&r)["error"]["code"], "rate_limited");
    assert_eq!(
        status(&local_login_from(&e, "super", BOOT_PW, "198.51.100.1").await),
        200,
        "another address has its own bucket"
    );
    e.shutdown.cancel();

    let e = env(|c| {
        c.admin.login_per_min = 100;
        c.admin.login_global_per_min = 2;
    })
    .await;
    for ip in ["192.0.2.1", "192.0.2.2"] {
        assert_eq!(status(&local_login_from(&e, "ghost", "x", ip).await), 401);
    }
    let r = local_login_from(&e, "super", BOOT_PW, "192.0.2.3").await;
    assert_eq!(status(&r), 429, "global cap: {r}");
    e.shutdown.cancel();
}

#[tokio::test]
async fn local_login_requires_origin_json_and_post_and_a_small_body() {
    let e = env(|_| {}).await;
    let body = serde_json::json!({"username": "super", "password": BOOT_PW}).to_string();
    let o = origin();
    for (name, headers) in [
        ("no origin", vec![]),
        ("foreign origin", vec![("Origin", "https://evil.example")]),
        ("http origin", vec![("Origin", "http://test.local")]),
        (
            "form content type",
            vec![("Origin", o.as_str()), ("Content-Type", "text/plain")],
        ),
    ] {
        let r = post_json(&e, "/admin/auth/local", &headers, &body).await;
        assert_eq!(status(&r), 403, "{name}: {r}");
        assert!(set_cookie(&r, SESSION).is_none(), "{name}");
    }
    assert!(!actions(&audit_rows(&e).await, "login_denied").is_empty());
    let r = send(&e, "GET", "/admin/auth/local", &[]).await;
    assert_eq!(status(&r), 405);
    let big = format!(
        r#"{{"username":"super","password":"{}"}}"#,
        "a".repeat(5000)
    );
    let r = post_json(&e, "/admin/auth/local", &[("Origin", &o)], &big).await;
    assert_eq!(status(&r), 413, "{r}");
    // Password endpoint needs a session at all.
    let r = post_json(&e, "/admin/auth/password", &[("Origin", &o)], "{}").await;
    assert_eq!(status(&r), 401);
    e.shutdown.cancel();

    // Disabled by config: the routes do not exist.
    let e = env(|c| {
        c.admin.local_login = false;
        c.admin.super_admin_password_hash_file = None;
    })
    .await;
    let r = post_json(&e, "/admin/auth/local", &[("Origin", &o)], &body).await;
    assert_eq!(status(&r), 404);
    e.shutdown.cancel();
}

#[tokio::test]
async fn local_hash_file_must_be_argon2id_and_private() {
    for (content, mode, needle) in [
        ("not-a-hash\n", 0o600, "PHC"),
        (
            "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG\n",
            0o600,
            "argon2id",
        ),
        ("x\n", 0o644, "too open"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = base_config(dir.path(), "http://127.0.0.1:1");
        let p = dir.path().join("super.hash");
        std::fs::write(&p, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        cfg.admin.super_admin_password_hash_file = Some(p);
        let r = bridgex_server::start(cfg, token_auth(), CancellationToken::new()).await;
        let msg = r.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains(needle), "{content:?}: {msg}");
    }
}

// ------------------------------------------------------------------ A4b: Google OIDC

struct GFlow {
    state: String,
    nonce: String,
    challenge: String,
    verifier: String,
    cookie: String,
}

async fn g_start(e: &Env) -> GFlow {
    let r = send(e, "GET", "/admin/auth/google/start", &[]).await;
    assert_eq!(status(&r), 302, "{r}");
    let loc = hdr(&r, "location").unwrap();
    assert!(
        loc.starts_with(&format!("{}/o/oauth2/v2/auth?", e.mock.base)),
        "{loc}"
    );
    let q = form(loc.split_once('?').unwrap().1);
    let oauth = set_cookie(&r, OAUTH).unwrap();
    assert!(oauth.ends_with("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"));
    let val = cookie_value(&oauth);
    let parts: Vec<&str> = val.split('.').collect();
    assert_eq!(parts.len(), 3, "state.verifier.nonce");
    assert_eq!(q["state"], parts[0]);
    assert_eq!(q["nonce"], parts[2]);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["scope"], "openid email");
    assert_eq!(q["client_id"], GOOGLE_ID);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(
        q["redirect_uri"],
        format!("https://{DOMAIN}/admin/auth/google/callback")
    );
    assert_eq!(b64(&sha(parts[1].as_bytes())), q["code_challenge"]);
    GFlow {
        state: q["state"].clone(),
        nonce: q["nonce"].clone(),
        challenge: q["code_challenge"].clone(),
        verifier: parts[1].to_owned(),
        cookie: format!("{OAUTH}={val}"),
    }
}

fn good_claims(nonce: &str) -> serde_json::Value {
    let now = unix_secs();
    serde_json::json!({
        "iss": "MOCK", "aud": GOOGLE_ID, "sub": "g-sub-1", "email": GOOGLE_EMAIL,
        "email_verified": true, "nonce": nonce, "iat": now - 5, "exp": now + 3600,
    })
}

async fn g_callback(e: &Env, code: &str, f: &GFlow) -> String {
    send(
        e,
        "GET",
        &format!("/admin/auth/google/callback?code={code}&state={}", f.state),
        &[("Cookie", &f.cookie)],
    )
    .await
}

/// Runs a full flow where the mock returns `token`; `claims` builder gets the real nonce.
async fn g_flow_with(e: &Env, code: &str, token: impl FnOnce(&GFlow) -> String) -> (GFlow, String) {
    let f = g_start(e).await;
    let t = token(&f);
    e.mock.google_grant(code, &f.challenge, &t);
    let r = g_callback(e, code, &f).await;
    (f, r)
}

fn signed(e: &Env, mutate: impl FnOnce(&mut serde_json::Value)) -> impl FnOnce(&GFlow) -> String {
    let base = e.mock.base.clone();
    move |f: &GFlow| {
        let mut c = good_claims(&f.nonce);
        c["iss"] = base.into();
        mutate(&mut c);
        jwt(KEY1, "k1", &c)
    }
}

#[tokio::test]
async fn google_login_happy_path() {
    let e = env(roomy_limits).await;
    let (f, r) = g_flow_with(
        &e,
        "gc1",
        signed(&e, |c| c["email"] = "GAdmin@Example.COM".into()),
    )
    .await;
    assert_eq!(status(&r), 303, "{r}");
    assert_eq!(hdr(&r, "location").as_deref(), Some("/admin/"));
    let sid = sid_of(&r);
    assert_eq!(
        set_cookie(&r, OAUTH).unwrap(),
        format!("{OAUTH}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    );
    let forms = e.mock.gforms.lock().unwrap().clone();
    assert_eq!(forms.len(), 1);
    assert_eq!(forms[0]["code_verifier"], f.verifier);
    assert_eq!(forms[0]["grant_type"], "authorization_code");
    assert_eq!(
        forms[0]["redirect_uri"],
        format!("https://{DOMAIN}/admin/auth/google/callback")
    );
    let s = body_json(&get_session(&e, &sid).await);
    assert_eq!(s["identity"], "google:g-sub-1");
    assert_eq!(s["role"], "admin");
    assert_eq!(s["must_change"], false);
    let rows = audit_rows(&e).await;
    assert_eq!(actions(&rows, "login")[0].0, "admin:google:g-sub-1");
    e.shutdown.cancel();
}

#[tokio::test]
async fn google_rejects_every_invalid_id_token() {
    let e = env(roomy_limits).await;
    let now = unix_secs();
    type M = Box<dyn FnOnce(&mut serde_json::Value)>;
    let cases: Vec<(&str, M)> = vec![
        ("wrong aud", Box::new(|c| c["aud"] = "someone-else".into())),
        (
            "aud array without us",
            Box::new(|c| c["aud"] = serde_json::json!(["a", "b"])),
        ),
        (
            "wrong iss",
            Box::new(|c| c["iss"] = "https://evil.example".into()),
        ),
        (
            "wrong nonce",
            Box::new(|c| c["nonce"] = "not-the-nonce".into()),
        ),
        (
            "no nonce",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("nonce");
            }),
        ),
        (
            "expired",
            Box::new(move |c| {
                c["exp"] = (now - 3600).into();
                c["iat"] = (now - 7200).into();
            }),
        ),
        (
            "iat in the future",
            Box::new(move |c| c["iat"] = (now + 3600).into()),
        ),
        (
            "email unverified",
            Box::new(|c| c["email_verified"] = false.into()),
        ),
        (
            "email_verified missing",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("email_verified");
            }),
        ),
        (
            "email not allowed",
            Box::new(|c| c["email"] = "intruder@example.com".into()),
        ),
        (
            "no email",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("email");
            }),
        ),
        ("no sub", Box::new(|c| c["sub"] = "".into())),
    ];
    for (i, (name, m)) in cases.into_iter().enumerate() {
        let (_, r) = g_flow_with(&e, &format!("gc-{i}"), signed(&e, m)).await;
        assert_eq!(status(&r), 403, "{name}: {r}");
        assert!(set_cookie(&r, SESSION).is_none(), "{name}");
    }
    // Signed by a key the JWKS does not publish (same kid), unknown kid, alg none, HS256 with
    // the public modulus as secret, truncated token, garbage.
    let base = e.mock.base.clone();
    let wrong_key = move |f: &GFlow| {
        let mut c = good_claims(&f.nonce);
        c["iss"] = base.clone().into();
        jwt(KEY2, "k1", &c)
    };
    let (_, r) = g_flow_with(&e, "gc-sig", wrong_key).await;
    assert_eq!(status(&r), 403, "bad signature: {r}");
    let base = e.mock.base.clone();
    let unknown_kid = move |f: &GFlow| {
        let mut c = good_claims(&f.nonce);
        c["iss"] = base.clone().into();
        jwt(KEY1, "k-unknown", &c)
    };
    let (_, r) = g_flow_with(&e, "gc-kid", unknown_kid).await;
    assert_eq!(status(&r), 403, "unknown kid: {r}");
    let base = e.mock.base.clone();
    let alg_none = move |f: &GFlow| {
        let mut c = good_claims(&f.nonce);
        c["iss"] = base.clone().into();
        let h = b64(br#"{"alg":"none","kid":"k1"}"#);
        format!("{h}.{}.", b64(c.to_string().as_bytes()))
    };
    let (_, r) = g_flow_with(&e, "gc-none", alg_none).await;
    assert_eq!(status(&r), 403, "alg none: {r}");
    let base = e.mock.base.clone();
    let hs256 = move |f: &GFlow| {
        let mut c = good_claims(&f.nonce);
        c["iss"] = base.clone().into();
        let h = b64(br#"{"alg":"HS256","kid":"k1"}"#);
        format!("{h}.{}.{}", b64(c.to_string().as_bytes()), b64(&[1u8; 32]))
    };
    let (_, r) = g_flow_with(&e, "gc-hs", hs256).await;
    assert_eq!(status(&r), 403, "alg confusion: {r}");
    for (i, junk) in ["garbage", "a.b", "a.b.c.d", ""].into_iter().enumerate() {
        let (_, r) = g_flow_with(&e, &format!("gc-j{i}"), |_| junk.to_owned()).await;
        assert!(matches!(status(&r), 403 | 400), "{junk}: {r}");
        assert!(set_cookie(&r, SESSION).is_none());
    }
    let rows = audit_rows(&e).await;
    assert!(actions(&rows, "login_denied").len() >= 12);
    assert_eq!(count_sessions(&e).await, 0);
    e.shutdown.cancel();
}

#[tokio::test]
async fn google_state_nonce_pkce_and_code_replay() {
    let e = env(roomy_limits).await;
    let tok = |f: &GFlow| signed(&e, |_| {})(f);
    let f = g_start(&e).await;
    e.mock.google_grant("gc-a", &f.challenge, &tok(&f));
    // Wrong state, no cookie, no state, tampered verifier, tampered nonce: 400, no exchange.
    let bad = send(
        &e,
        "GET",
        "/admin/auth/google/callback?code=gc-a&state=WRONG",
        &[("Cookie", &f.cookie)],
    )
    .await;
    assert_eq!(status(&bad), 400);
    let no_cookie = send(
        &e,
        "GET",
        &format!("/admin/auth/google/callback?code=gc-a&state={}", f.state),
        &[],
    )
    .await;
    assert_eq!(status(&no_cookie), 400);
    let no_state = send(
        &e,
        "GET",
        "/admin/auth/google/callback?code=gc-a",
        &[("Cookie", &f.cookie)],
    )
    .await;
    assert_eq!(status(&no_state), 400);
    let tampered_nonce = format!("{OAUTH}={}.{}.forged-nonce", f.state, f.verifier);
    let r = send(
        &e,
        "GET",
        &format!("/admin/auth/google/callback?code=gc-a&state={}", f.state),
        &[("Cookie", &tampered_nonce)],
    )
    .await;
    assert_eq!(status(&r), 400, "nonce is bound server side: {r}");
    let tampered_ver = format!("{OAUTH}={}.forged-verifier.{}", f.state, f.nonce);
    let r = send(
        &e,
        "GET",
        &format!("/admin/auth/google/callback?code=gc-a&state={}", f.state),
        &[("Cookie", &tampered_ver)],
    )
    .await;
    assert_eq!(status(&r), 400, "verifier is bound server side: {r}");
    assert_eq!(e.mock.token_calls.load(Ordering::SeqCst), 0);

    // None of that burned the pending state; the genuine callback works once.
    let r = g_callback(&e, "gc-a", &f).await;
    assert_eq!(status(&r), 303, "{r}");
    // Same state again (cookie replay) and the same code in a fresh flow both fail.
    let r = g_callback(&e, "gc-a", &f).await;
    assert_eq!(status(&r), 400, "replayed callback");
    let f2 = g_start(&e).await;
    let r = g_callback(&e, "gc-a", &f2).await;
    assert_eq!(
        status(&r),
        403,
        "replayed code is refused by the provider: {r}"
    );

    // PKCE: the provider holds a challenge for a different verifier.
    let f3 = g_start(&e).await;
    e.mock
        .google_grant("gc-b", &b64(&sha(b"another-verifier")), &tok(&f3));
    let r = g_callback(&e, "gc-b", &f3).await;
    assert_eq!(status(&r), 403, "PKCE mismatch: {r}");
    assert!(set_cookie(&r, SESSION).is_none());
    e.shutdown.cancel();
}

#[tokio::test]
async fn google_identity_is_keyed_by_sub_not_email() {
    let e = env(roomy_limits).await;
    let (_, r) = g_flow_with(&e, "gc-r", signed(&e, |_| {})).await;
    let sid = sid_of(&r);
    assert_eq!(status(&get_session(&e, &sid).await), 200);
    // Different subject, same email: separate identity (email is never a key).
    let (_, r) = g_flow_with(&e, "gc-r2", signed(&e, |c| c["sub"] = "g-sub-2".into())).await;
    let sid2 = sid_of(&r);
    assert_eq!(
        body_json(&get_session(&e, &sid2).await)["identity"],
        "google:g-sub-2"
    );
    e.shutdown.cancel();
}
