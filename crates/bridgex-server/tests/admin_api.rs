//! Console JSON API (ADMIN_PLAN sections 7a and 8; phase A6): the auth/CSRF/Origin/permission
//! matrix, every route's happy path, pagination, self/last-admin/role protections, the effect
//! of kick and pause on a live tunnel, one audit row per mutation, no secret in any response,
//! body caps and malformed input. The browser is simulated with raw HTTP over the public
//! listener behind a "trusted proxy" (so requests count as HTTPS); sessions are planted in the
//! database with known cookie values.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use bridgex_server::store::users::UserStatus;
use bridgex_server::store::{admin as sdb, Store};
use bridgex_server::{Config, RunningServer, TokenFileAuth};
use common::{forward_loop, http_get, open, raw_request, spawn_http_hello, status, DOMAIN, TOKEN};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

const BOOT_PW: &str = "bootstrap-password-1";
const TEMP_PW: &str = "temporary-password-9";
const RESET_PW: &str = "reset-password-for-bob-3";
const SESSION: &str = "__Host-bx_session";
const ORIGIN: &str = "https://test.local";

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

fn csrf_of(sid: &str) -> String {
    b64(&sha(format!("bridgex-csrf-v1:{sid}").as_bytes()))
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

fn write_hash(dir: &Path) -> PathBuf {
    let p = dir.join("super.hash");
    std::fs::write(&p, format!("{}\n", cheap_hash(BOOT_PW))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

struct Env {
    http: SocketAddr,
    control: SocketAddr,
    dir: tempfile::TempDir,
    server: Arc<RunningServer>,
    shutdown: CancellationToken,
    /// Every API response body, for the secret scan.
    bodies: Mutex<Vec<(String, String)>>,
}

impl Env {
    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    async fn sql<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> T {
        let store = Store::open(&self.state_dir()).unwrap();
        store.read(move |c| f(c).map_err(Into::into)).await.unwrap()
    }

    async fn audit_count(&self) -> i64 {
        // Rows of the event writer (`system`, e.g. auto-approved registrations) arrive on
        // their own schedule; only console actions are counted.
        self.sql(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE actor <> 'system'",
                [],
                |r| r.get(0),
            )
        })
        .await
    }

    async fn audit_actions(&self) -> Vec<String> {
        self.sql(|c| {
            let mut s = c.prepare("SELECT action FROM audit_log ORDER BY id")?;
            let v = s
                .query_map([], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(v)
        })
        .await
    }

    async fn add_user(&self, key: &str, status: UserStatus, role: bridgex_server::Role) -> i64 {
        self.server
            .access()
            .unwrap()
            .create_user("admin:test", key, status, role)
            .await
            .unwrap()
    }

    /// Plants an identity with `role` and a ready session; returns the session.
    fn plant(&self, identity: &str, role: &str) -> Sess {
        let store = Store::open(&self.state_dir()).unwrap();
        let mut conn = store.writer_connection().unwrap();
        let provider = identity.split(':').next().unwrap();
        sdb::set_identity(&mut conn, identity, provider, None, role, now_ms()).unwrap();
        let sid = b64(&sha(format!("sid-{identity}").as_bytes()));
        sdb::insert_session(
            &mut conn,
            identity,
            &sha(sid.as_bytes()),
            &sha(csrf_of(&sid).as_bytes()),
            now_ms(),
            now_ms() + 3_600_000,
        )
        .unwrap();
        Sess {
            csrf: csrf_of(&sid),
            sid,
        }
    }

    /// Lets `member` hold `perms` (the persisted role map).
    fn grant_member(&self, perms: &[&str]) {
        let store = Store::open(&self.state_dir()).unwrap();
        store
            .writer_connection()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('role_perms', ?1)",
                [json!({"member": perms, "viewer": ["view_dashboard"]}).to_string()],
            )
            .unwrap();
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn env(local_users: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::new(DOMAIN, "unused.toml");
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.private_port_range = [0, 0];
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_tcp_port_range = [0, 0];
    cfg.limits.shutdown_grace_secs = 2;
    cfg.limits.name_hold_secs = 0;
    let mut state: bridgex_server::config::StateConfig =
        toml::from_str(&format!("dir = {:?}", dir.path().join("state"))).unwrap();
    state.writer_flush_ms = 20;
    cfg.state = Some(state);
    cfg.admin.enabled = true;
    cfg.admin.local_login = true;
    cfg.admin.local_users = local_users;
    cfg.admin.super_admin_password_hash_file = Some(write_hash(dir.path()));
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let hash = hex::encode(Sha256::digest(TOKEN.as_bytes()));
    let auth = TokenFileAuth::from_toml_str(&format!(
        "[[user]]\nid = \"alice\"\ntoken_sha256 = \"{hash}\"\n"
    ))
    .unwrap();
    let shutdown = CancellationToken::new();
    let server = bridgex_server::start(cfg, Arc::new(auth), shutdown.clone())
        .await
        .unwrap();
    let (http, control) = (server.http_addr, server.control_addr);
    let server = Arc::new(server);
    let s2 = Arc::clone(&server);
    tokio::spawn(async move { s2.wait().await });
    Env {
        http,
        control,
        dir,
        server,
        shutdown,
        bodies: Mutex::new(Vec::new()),
    }
}

struct Sess {
    sid: String,
    csrf: String,
}

struct Out {
    status: u16,
    json: Value,
    raw: String,
}

impl Out {
    fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap_or("")
    }

    fn header(&self, name: &str) -> Option<String> {
        self.raw.split("\r\n\r\n").next()?.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

/// One request with exactly the given extra headers (the proxy headers and `Host` are added).
async fn raw_call(
    e: &Env,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
) -> Out {
    let mut s = format!(
        "{method} {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nX-Forwarded-Proto: https\r\n\
         X-Forwarded-For: 203.0.113.9\r\n"
    );
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        s.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    s.push_str("Connection: close\r\n\r\n");
    if let Some(b) = body {
        s.push_str(b);
    }
    let raw = raw_request(e.http, &[s.as_bytes()]).await;
    let text = raw.split_once("\r\n\r\n").map_or("", |x| x.1).to_owned();
    e.bodies
        .lock()
        .unwrap()
        .push((format!("{method} {path}"), text.clone()));
    Out {
        status: status(&raw),
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        raw,
    }
}

/// A well-formed call as `who` (cookie, CSRF token, Origin and JSON content type).
async fn call(e: &Env, method: &str, path: &str, who: &Sess, body: Option<Value>) -> Out {
    let mut h = vec![
        ("Cookie", format!("{SESSION}={}", who.sid)),
        ("X-CSRF-Token", who.csrf.clone()),
        ("Origin", ORIGIN.to_owned()),
    ];
    let body = body.map(|b| b.to_string());
    if body.is_some() {
        h.push(("Content-Type", "application/json".to_owned()));
    }
    raw_call(e, method, &format!("/admin/api{path}"), &h, body.as_deref()).await
}

async fn get(e: &Env, path: &str, who: &Sess) -> Out {
    call(e, "GET", path, who, None).await
}

/// A mutation that must succeed with `want` and add exactly `rows` audit rows.
async fn mutate(
    e: &Env,
    method: &str,
    path: &str,
    who: &Sess,
    body: Option<Value>,
    want: u16,
    rows: i64,
) -> Out {
    let before = e.audit_count().await;
    let r = call(e, method, path, who, body).await;
    assert_eq!(r.status, want, "{method} {path}: {}", r.raw);
    let added = e.audit_count().await - before;
    assert_eq!(added, rows, "{method} {path}: audit rows added");
    r
}

/// A mutation that must be refused with `want` and write nothing.
async fn refused(
    e: &Env,
    method: &str,
    path: &str,
    who: &Sess,
    body: Option<Value>,
    want: u16,
    code: &str,
) {
    let before = e.audit_count().await;
    let r = call(e, method, path, who, body).await;
    assert_eq!(
        (r.status, r.code()),
        (want, code),
        "{method} {path}: {}",
        r.raw
    );
    assert_eq!(
        e.audit_count().await,
        before,
        "{method} {path}: refused but audited"
    );
}

async fn wait_for<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + Duration::from_secs(5);
    while !f().await {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Every key anywhere in a JSON value.
fn keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                out.push(k.clone());
                keys(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| keys(v, out)),
        _ => {}
    }
}

fn items(o: &Out) -> Vec<Value> {
    o.json["items"].as_array().cloned().unwrap_or_default()
}

// ------------------------------------------------------------------ tests

/// (method, concrete path, permission, a body that passes the gate).
fn matrix() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("GET", "/tunnels", "view_tunnels"),
        ("POST", "/tunnels/nope/kick", "kick"),
        ("POST", "/tunnels/nope/pause", "pause"),
        ("POST", "/tunnels/nope/resume", "pause"),
        ("GET", "/users", "manage_users"),
        ("GET", "/users/999", "manage_users"),
        ("POST", "/users", "manage_users"),
        ("PATCH", "/users/999", "manage_users"),
        ("POST", "/users/999/approve", "manage_users"),
        ("POST", "/users/999/reject", "manage_users"),
        ("POST", "/users/999/reconsider", "manage_users"),
        ("POST", "/users/999/block", "manage_users"),
        ("POST", "/users/999/unblock", "manage_users"),
        ("POST", "/users/999/disable", "manage_users"),
        ("POST", "/users/999/enable", "manage_users"),
        ("POST", "/users/999/reset-password", "manage_users"),
        ("POST", "/users/999/tokens", "manage_users"),
        ("DELETE", "/users/999/tokens/1", "manage_users"),
        ("GET", "/activity", "view_activity"),
        ("GET", "/audit", "view_audit"),
        ("GET", "/audit/verify", "view_audit"),
        ("GET", "/ipblocks", "manage_setup"),
        ("POST", "/ipblocks", "manage_setup"),
        ("DELETE", "/ipblocks/999", "manage_setup"),
        ("GET", "/reserved-names", "manage_setup"),
        ("POST", "/reserved-names", "manage_setup"),
        ("DELETE", "/reserved-names/nothere", "manage_setup"),
    ]
}

fn role_has(role: &str, perm: &str) -> bool {
    match role {
        "admin" => true,
        "member" => ["view_dashboard", "view_tunnels", "view_activity"].contains(&perm),
        _ => ["view_dashboard", "view_tunnels"].contains(&perm),
    }
}

#[tokio::test]
async fn every_route_enforces_session_csrf_origin_and_permission() {
    let e = env(false).await;
    let sessions: Vec<(&str, Sess)> = ["admin", "member", "viewer"]
        .into_iter()
        .map(|r| (r, e.plant(&format!("local:{r}"), r)))
        .collect();
    for (m, p, perm) in matrix() {
        let path = format!("/admin/api{p}");
        // No session at all: 401 for every method, with or without CSRF headers.
        let r = raw_call(&e, m, &path, &[("Origin", ORIGIN.to_owned())], None).await;
        assert_eq!(r.status, 401, "{m} {p} anonymous: {}", r.raw);
        assert_eq!(r.code(), "unauthorized");
        assert_eq!(
            r.header("cache-control").as_deref(),
            Some("no-store"),
            "{m} {p}"
        );
        // A garbage cookie is still 401.
        let r = raw_call(&e, m, &path, &[("Cookie", format!("{SESSION}=nope"))], None).await;
        assert_eq!(r.status, 401, "{m} {p} bad cookie");

        for (role, who) in &sessions {
            let cookie = format!("{SESSION}={}", who.sid);
            if m != "GET" && role_has(role, perm) {
                // CSRF token and Origin are both mandatory on non-GET, even for the right role.
                let cases: [(&str, Vec<(&str, String)>); 4] = [
                    (
                        "no csrf",
                        vec![("Cookie", cookie.clone()), ("Origin", ORIGIN.into())],
                    ),
                    (
                        "no origin",
                        vec![
                            ("Cookie", cookie.clone()),
                            ("X-CSRF-Token", who.csrf.clone()),
                        ],
                    ),
                    (
                        "foreign origin",
                        vec![
                            ("Cookie", cookie.clone()),
                            ("X-CSRF-Token", who.csrf.clone()),
                            ("Origin", "https://evil.example".into()),
                        ],
                    ),
                    (
                        "wrong csrf",
                        vec![
                            ("Cookie", cookie.clone()),
                            ("X-CSRF-Token", "nope".into()),
                            ("Origin", ORIGIN.into()),
                        ],
                    ),
                ];
                for (name, h) in cases {
                    let r = raw_call(&e, m, &path, &h, None).await;
                    assert_eq!((r.status, r.code()), (403, "csrf"), "{role} {m} {p} {name}");
                }
            }
            let r = call(&e, m, p, who, None).await;
            if role_has(role, perm) {
                assert!(
                    r.status != 401 && r.code() != "forbidden" && r.code() != "csrf",
                    "{role} {m} {p}: {}",
                    r.raw
                );
            } else {
                assert_eq!(
                    (r.status, r.code()),
                    (403, "forbidden"),
                    "{role} {m} {p}: {}",
                    r.raw
                );
                assert_eq!(r.json["error"]["message"], "not permitted");
            }
            assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
        }
    }
    // Unknown routes and wrong methods are denied, not 404 (nothing is probeable).
    let admin = &sessions[0].1;
    for (m, p) in [
        ("GET", "/nope"),
        ("DELETE", "/tunnels/x"),
        ("PUT", "/users"),
        ("GET", "/users/1/tokens"),
    ] {
        let r = call(&e, m, p, admin, None).await;
        assert_eq!((r.status, r.code()), (403, "forbidden"), "{m} {p}");
    }
    // The persisted role map can grant a member more (but never `pause`).
    e.grant_member(&["view_tunnels", "kick", "pause", "manage_users"]);
    let member = &sessions[1].1;
    assert_eq!(
        call(&e, "POST", "/tunnels/nope/kick", member, None)
            .await
            .status,
        404
    );
    assert_eq!(call(&e, "GET", "/users", member, None).await.status, 200);
    assert_eq!(
        call(&e, "POST", "/tunnels/nope/pause", member, None)
            .await
            .code(),
        "forbidden"
    );
    assert_eq!(
        call(&e, "GET", "/activity", member, None).await.code(),
        "forbidden"
    );
}

#[tokio::test]
async fn kick_pause_and_resume_act_on_a_live_tunnel() {
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o.clone(), backend);
    let host = format!("app.{DOMAIN}");

    let l = get(&e, "/tunnels", &admin).await;
    assert_eq!(l.status, 200, "{}", l.raw);
    let t = &items(&l)[0];
    assert_eq!(
        (
            t["host"].as_str(),
            t["owner"].as_str(),
            t["protocol"].as_str(),
            t["paused"].as_bool()
        ),
        (
            Some(host.as_str()),
            Some("alice"),
            Some("http"),
            Some(false)
        )
    );
    assert!(t["since"].as_i64().unwrap() > 0 && t["id"].as_str().is_some());
    assert!(t["conns"].is_number() && t["bytes_in"].is_number() && t["bytes_out"].is_number());

    let ok = http_get(e.http, &host, "/x").await;
    assert!(ok.contains("hello from /x"), "{ok}");

    // Validation: exactly one of duration/until, within range.
    for body in [
        json!({}),
        json!({"duration_secs": 5, "until": now_ms() + 60_000}),
        json!({"duration_secs": 0}),
        json!({"duration_secs": 604_801}),
        json!({"until": now_ms() - 1000}),
        json!({"until": now_ms() + 8 * 86_400_000}),
        json!({"duration_secs": "soon"}),
        json!({"minutes": 5}),
    ] {
        refused(
            &e,
            "POST",
            &format!("/tunnels/{host}/pause"),
            &admin,
            Some(body.clone()),
            400,
            if body["minutes"].is_null() && body["duration_secs"] != "soon" {
                "validation"
            } else {
                "bad_request"
            },
        )
        .await;
    }
    refused(
        &e,
        "POST",
        &format!("/tunnels/{host}/resume"),
        &admin,
        None,
        409,
        "conflict",
    )
    .await;

    // Pause: new public requests get 503 + Retry-After; the listing says so.
    let r = mutate(
        &e,
        "POST",
        &format!("/tunnels/{host}/pause"),
        &admin,
        Some(json!({"duration_secs": 120})),
        200,
        1,
    )
    .await;
    assert!(r.json["paused_until"].as_i64().unwrap() > now_ms());
    let paused = http_get(e.http, &host, "/x").await;
    assert_eq!(status(&paused), 503, "{paused}");
    let ra: u64 = paused
        .lines()
        .find_map(|l| l.strip_prefix("Retry-After: "))
        .expect("retry-after")
        .trim()
        .parse()
        .unwrap();
    assert!((1..=120).contains(&ra), "{ra}");
    let l = get(&e, "/tunnels", &admin).await;
    assert_eq!(items(&l)[0]["paused"], true);
    // The refusal is logged as such.
    wait_for("paused request row", || async {
        e.sql(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM request_log WHERE outcome='paused'",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .await
            >= 1
    })
    .await;

    // Resume lifts it at once.
    mutate(
        &e,
        "POST",
        &format!("/tunnels/{host}/resume"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    let again = http_get(e.http, &host, "/x").await;
    assert!(again.contains("hello from /x"), "{again}");

    // A short pause ends by itself.
    mutate(
        &e,
        "POST",
        &format!("/tunnels/{host}/pause"),
        &admin,
        Some(json!({"until": now_ms() + 1200})),
        200,
        1,
    )
    .await;
    assert_eq!(status(&http_get(e.http, &host, "/x").await), 503);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let auto = http_get(e.http, &host, "/x").await;
    assert!(auto.contains("hello from /x"), "auto-resume: {auto}");
    assert_eq!(
        items(&get(&e, "/tunnels", &admin).await)[0]["paused"],
        false
    );
    // The lapse is audited once, by the system, a moment after the deadline.
    wait_for("pause expiry audit", || async {
        e.sql(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'tunnel.resume' AND actor = 'system'",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .await
            == 1
    })
    .await;

    // Kick: reason is validated, recorded in the audit row and the session history.
    refused(
        &e,
        "POST",
        &format!("/tunnels/{host}/kick"),
        &admin,
        Some(json!({"reason": "bad\u{7}"})),
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/tunnels/{host}/kick"),
        &admin,
        Some(json!({"why": "x"})),
        400,
        "bad_request",
    )
    .await;
    refused(
        &e,
        "POST",
        "/tunnels/UPPER%2Fcase/kick",
        &admin,
        None,
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "POST",
        "/tunnels/nothere.test.local/kick",
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    let r = mutate(
        &e,
        "POST",
        &format!("/tunnels/{host}/kick"),
        &admin,
        Some(json!({"reason": "abuse report"})),
        200,
        1,
    )
    .await;
    assert_eq!(r.json["reason"], "abuse report");
    wait_for("tunnel gone", || async {
        items(&get(&e, "/tunnels", &admin).await).is_empty()
    })
    .await;
    assert_eq!(status(&http_get(e.http, &host, "/x").await), 404);
    wait_for("kicked session row", || async {
        e.sql(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM tunnel_sessions WHERE close_reason='kicked'",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .await
            == 1
    })
    .await;
    let rows = e
        .sql(|c| {
            let mut s = c.prepare("SELECT actor, action, target, details FROM audit_log WHERE action LIKE 'tunnel.%' ORDER BY id")?;
            let v = s
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .await;
    let acts: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(
        acts,
        [
            "tunnel.pause",
            "tunnel.resume",
            "tunnel.pause",
            "tunnel.resume",
            "tunnel.kick"
        ]
    );
    assert!(rows.iter().all(|r| (r.0 == "admin:local:boss"
        || (r.0 == "system" && r.1 == "tunnel.resume"))
        && r.2 == format!("tunnel:{host}")));
    assert!(rows[3].0 == "system" && rows[3].3.contains("pause_expired"));
    assert!(rows[4].3.contains("abuse report") && rows[4].3.contains(&o.tunnel_id));
}

#[tokio::test]
async fn user_lifecycle_limits_roles_tokens_and_audit() {
    use bridgex_server::Role;
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let bob = e
        .add_user("github:bob", UserStatus::Pending, Role::Viewer)
        .await;
    let carol = e
        .add_user("github:carol", UserStatus::Pending, Role::Viewer)
        .await;

    let u = get(&e, &format!("/users/{bob}"), &admin).await;
    assert_eq!(u.status, 200);
    assert_eq!(
        (u.json["user_key"].as_str(), u.json["status"].as_str()),
        (Some("github:bob"), Some("pending"))
    );
    assert!(
        u.json["tokens"].as_array().unwrap().is_empty()
            && u.json["tunnels"].as_array().unwrap().is_empty()
    );

    // Approve, then the transitions that do not apply are 409 and write nothing.
    mutate(
        &e,
        "POST",
        &format!("/users/{bob}/approve"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/approve"),
        &admin,
        None,
        409,
        "conflict",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/unblock"),
        &admin,
        None,
        409,
        "conflict",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/reject"),
        &admin,
        Some(json!({"reason": "x"})),
        409,
        "conflict",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/approve"),
        &admin,
        Some(json!({"reason": "x"})),
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/block"),
        &admin,
        Some(json!({"reason": "r".repeat(501)})),
        400,
        "validation",
    )
    .await;
    let r = mutate(
        &e,
        "POST",
        &format!("/users/{bob}/block"),
        &admin,
        Some(json!({"reason": "spam"})),
        200,
        1,
    )
    .await;
    assert_eq!(
        (
            r.json["user"]["status"].as_str(),
            r.json["user"]["status_reason"].as_str()
        ),
        (Some("blocked"), Some("spam"))
    );
    assert_eq!(r.json["kicked_tunnels"], 0);
    mutate(
        &e,
        "POST",
        &format!("/users/{bob}/unblock"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    mutate(
        &e,
        "POST",
        &format!("/users/{carol}/reject"),
        &admin,
        Some(json!({"reason": "not now"})),
        200,
        1,
    )
    .await;
    mutate(
        &e,
        "POST",
        &format!("/users/{carol}/reconsider"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    refused(
        &e,
        "POST",
        "/users/424242/approve",
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    refused(
        &e,
        "POST",
        "/users/abc/approve",
        &admin,
        None,
        400,
        "validation",
    )
    .await;
    refused(&e, "GET", "/users/0", &admin, None, 400, "validation").await;

    // PATCH: role and quotas, validated before anything is written.
    for (body, want, code) in [
        (json!({}), 400, "validation"),
        (json!({"role": "root"}), 400, "validation"),
        (json!({"role": "admin", "extra": 1}), 400, "bad_request"),
        (json!({"limits": {"max_tunnels": -1}}), 400, "validation"),
        (
            json!({"limits": {"max_tunnels": 100_001}}),
            400,
            "validation",
        ),
        (
            json!({"limits": {"requests_per_min": "many"}}),
            400,
            "bad_request",
        ),
        (json!({"limits": {"nope": 1}}), 400, "bad_request"),
    ] {
        refused(
            &e,
            "PATCH",
            &format!("/users/{bob}"),
            &admin,
            Some(body),
            want,
            code,
        )
        .await;
    }
    let r = mutate(
        &e,
        "PATCH",
        &format!("/users/{bob}"),
        &admin,
        Some(json!({"role": "member", "limits": {"max_tunnels": 3, "requests_per_min": 60, "reserved_only": true}})),
        200,
        2,
    )
    .await;
    assert_eq!(r.json["user"]["role"], "member");
    assert_eq!(
        r.json["user"]["limits"],
        json!({"max_tunnels": 3, "max_conns_per_tunnel": null, "requests_per_min": 60, "bytes_per_day": null, "reserved_only": true})
    );
    // Limits merge: absent = unchanged.
    let r = mutate(
        &e,
        "PATCH",
        &format!("/users/{bob}"),
        &admin,
        Some(json!({"limits": {"bytes_per_day": 1000}})),
        200,
        1,
    )
    .await;
    assert_eq!(
        r.json["user"]["limits"],
        json!({"max_tunnels": 3, "max_conns_per_tunnel": null, "requests_per_min": 60, "bytes_per_day": 1000, "reserved_only": true})
    );
    let details: String = e
        .sql(|c| {
            c.query_row(
                "SELECT details FROM audit_log WHERE action='user.limits' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
        })
        .await;
    let d: Value = serde_json::from_str(&details).unwrap();
    assert_eq!(
        (
            d["max_tunnels"].clone(),
            d["bytes_per_day"].clone(),
            d["reserved_only"].clone()
        ),
        (json!(3), json!(1000), json!(true))
    );
    // Explicit null clears one limit; reserved_only can be turned off.
    let r = mutate(
        &e,
        "PATCH",
        &format!("/users/{bob}"),
        &admin,
        Some(json!({"limits": {"max_tunnels": null, "reserved_only": false}})),
        200,
        1,
    )
    .await;
    assert_eq!(
        r.json["user"]["limits"],
        json!({"max_tunnels": null, "max_conns_per_tunnel": null, "requests_per_min": 60, "bytes_per_day": 1000, "reserved_only": false})
    );
    assert_eq!(
        r.json["user"]["role"], "member",
        "role untouched by a limits-only patch"
    );

    // Tokens: plaintext only in the create response.
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/tokens"),
        &admin,
        Some(json!({"label": "  "})),
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{bob}/tokens"),
        &admin,
        Some(json!({})),
        400,
        "bad_request",
    )
    .await;
    let t = mutate(
        &e,
        "POST",
        &format!("/users/{bob}/tokens"),
        &admin,
        Some(json!({"label": "ci"})),
        201,
        1,
    )
    .await;
    let token = t.json["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("bx_") && token.len() == 51, "{token}");
    let tid = t.json["id"].as_i64().unwrap();
    let detail = get(&e, &format!("/users/{bob}"), &admin).await;
    assert!(
        !detail.raw.contains(&token[3..]),
        "token plaintext leaked in detail"
    );
    let tok = &detail.json["tokens"][0];
    assert_eq!(
        (
            tok["label"].as_str(),
            tok["prefix"].as_str(),
            tok["revoked_at"].is_null()
        ),
        (Some("ci"), Some(&token[3..9]), true)
    );
    assert!(tok.get("token").is_none());
    // The issued token really opens tunnels (the snapshot was refreshed).
    let (_c, o) = open(e.control, Some("bobs-app"), &token).await.unwrap();
    assert!(o.hostname.starts_with("bobs-app."));
    let live = get(&e, &format!("/users/{bob}"), &admin).await;
    assert_eq!(live.json["tunnels"][0]["owner"], "github:bob");
    // Block ends that tunnel and reports it.
    let r = mutate(
        &e,
        "POST",
        &format!("/users/{bob}/block"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    assert_eq!(r.json["kicked_tunnels"], 1);
    mutate(
        &e,
        "POST",
        &format!("/users/{bob}/unblock"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    // Revoke: only the owner's live token, once.
    refused(
        &e,
        "DELETE",
        &format!("/users/{carol}/tokens/{tid}"),
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    refused(
        &e,
        "DELETE",
        &format!("/users/{bob}/tokens/999"),
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    mutate(
        &e,
        "DELETE",
        &format!("/users/{bob}/tokens/{tid}"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    refused(
        &e,
        "DELETE",
        &format!("/users/{bob}/tokens/{tid}"),
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    assert!(
        open(e.control, Some("bobs-app2"), &token).await.is_err(),
        "revoked token"
    );

    // Every mutation above left exactly the audit rows counted by `mutate`; the chain holds.
    let v = get(&e, "/audit/verify", &admin).await;
    assert_eq!(
        (v.json["ok"].as_bool(), v.status),
        (Some(true), 200),
        "{}",
        v.raw
    );
    let acts = e.audit_actions().await;
    for a in [
        "user.approve",
        "user.block",
        "user.unblock",
        "user.reject",
        "user.reconsider",
        "role.change",
        "user.limits",
        "token.create",
        "token.revoke",
    ] {
        assert!(acts.iter().any(|x| x == a), "missing {a} in {acts:?}");
    }
    // The token plaintext is in no audit row either.
    let details: String = e
        .sql(|c| {
            c.query_row("SELECT group_concat(details) FROM audit_log", [], |r| {
                r.get(0)
            })
        })
        .await;
    assert!(!details.contains(&token[3..]));
}

#[tokio::test]
async fn users_list_filters_and_stable_tamper_proof_pagination() {
    use bridgex_server::Role;
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let mut ids = Vec::new();
    for i in 0..7 {
        let st = if i % 2 == 0 {
            UserStatus::Pending
        } else {
            UserStatus::Active
        };
        ids.push(
            e.add_user(&format!("github:user{i}"), st, Role::Viewer)
                .await,
        );
    }
    // Walk the pages, adding a user between them: the walk neither repeats nor skips.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let path = match &cursor {
            Some(c) => format!("/users?limit=3&cursor={c}"),
            None => "/users?limit=3".to_owned(),
        };
        let r = get(&e, &path, &admin).await;
        assert_eq!(r.status, 200, "{}", r.raw);
        let page = items(&r);
        assert!(page.len() <= 3);
        seen.extend(page.iter().map(|u| u["id"].as_i64().unwrap()));
        pages += 1;
        if pages == 1 {
            e.add_user("github:late", UserStatus::Pending, Role::Viewer)
                .await;
        }
        match r.json["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let mut want = ids.clone();
    want.reverse();
    assert_eq!(
        seen, want,
        "newest first, no repeats, the late insert is not interleaved"
    );
    assert_eq!(pages, 3);
    // Filters.
    let r = get(&e, "/users?status=active", &admin).await;
    assert_eq!(items(&r).len(), 3);
    let r = get(&e, "/users?q=USER3", &admin).await;
    assert_eq!(items(&r).len(), 1);
    assert_eq!(
        get(&e, "/users?q=%25", &admin).await.json["items"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "LIKE wildcards are literal"
    );
    let long = format!("q={}", "a".repeat(65));
    for bad in [
        "status=nope",
        "limit=0",
        "limit=201",
        "limit=x",
        "q=a&q=b",
        "zzz=1",
        "cursor=garbage",
        long.as_str(),
    ] {
        let r = get(&e, &format!("/users?{bad}"), &admin).await;
        assert_eq!((r.status, r.code()), (400, "validation"), "{bad}");
    }
    // Cursors are signed: edited ones fail, and one cannot be replayed on another endpoint or
    // with other filters.
    let first = get(&e, "/users?limit=2", &admin).await;
    let c = first.json["next_cursor"].as_str().unwrap().to_owned();
    let (idpart, tag) = c.split_once('.').unwrap();
    let mut edited = idpart.to_owned();
    edited.replace_range(15..16, if &idpart[15..16] == "0" { "1" } else { "0" });
    for bad in [
        format!("{edited}.{tag}"),
        format!("{idpart}.{}", "0".repeat(64)),
        idpart.to_owned(),
    ] {
        assert_eq!(
            get(&e, &format!("/users?limit=2&cursor={bad}"), &admin)
                .await
                .status,
            400,
            "{bad}"
        );
    }
    assert_eq!(
        get(
            &e,
            &format!("/users?limit=2&cursor={c}&status=active"),
            &admin
        )
        .await
        .status,
        400
    );
    assert_eq!(
        get(&e, &format!("/audit?limit=2&cursor={c}"), &admin)
            .await
            .status,
        400
    );
    assert_eq!(
        get(&e, &format!("/users?limit=2&cursor={c}"), &admin)
            .await
            .status,
        200
    );
    assert!(!first.raw.contains("sha256") && !first.raw.contains("hash"));
}

#[tokio::test]
async fn protections_self_last_admin_and_role_above_your_own() {
    use bridgex_server::Role;
    let e = env(true).await;
    let boss = e.plant("local:boss", "admin");
    let boss_id = e
        .add_user("local:boss", UserStatus::Active, Role::Admin)
        .await;
    let other_admin = e
        .add_user("github:root2", UserStatus::Active, Role::Admin)
        .await;
    let viewer = e
        .add_user("github:vera", UserStatus::Active, Role::Viewer)
        .await;

    // Yourself: no role/quota change, block, disable or password reset.
    refused(
        &e,
        "PATCH",
        &format!("/users/{boss_id}"),
        &boss,
        Some(json!({"role": "viewer"})),
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "PATCH",
        &format!("/users/{boss_id}"),
        &boss,
        Some(json!({"limits": {}})),
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{boss_id}/block"),
        &boss,
        None,
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{boss_id}/disable"),
        &boss,
        None,
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{boss_id}/reset-password"),
        &boss,
        Some(json!({"password": TEMP_PW})),
        403,
        "protected",
    )
    .await;
    // Another admin is fine (equal rank) while one remains.
    mutate(
        &e,
        "PATCH",
        &format!("/users/{other_admin}"),
        &boss,
        Some(json!({"role": "member"})),
        200,
        1,
    )
    .await;
    mutate(
        &e,
        "PATCH",
        &format!("/users/{other_admin}"),
        &boss,
        Some(json!({"role": "admin"})),
        200,
        1,
    )
    .await;

    // A member who holds manage_users cannot touch admins or hand out roles above their own.
    e.grant_member(&["view_tunnels", "manage_users"]);
    let pm = e.plant("local:pm", "member");
    refused(
        &e,
        "PATCH",
        &format!("/users/{other_admin}"),
        &pm,
        Some(json!({"role": "viewer"})),
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{other_admin}/block"),
        &pm,
        None,
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        &format!("/users/{other_admin}/tokens"),
        &pm,
        Some(json!({"label": "x"})),
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "PATCH",
        &format!("/users/{viewer}"),
        &pm,
        Some(json!({"role": "admin"})),
        403,
        "protected",
    )
    .await;
    refused(
        &e,
        "POST",
        "/users",
        &pm,
        Some(json!({"username": "newadmin", "password": TEMP_PW, "role": "admin"})),
        403,
        "protected",
    )
    .await;
    mutate(
        &e,
        "PATCH",
        &format!("/users/{viewer}"),
        &pm,
        Some(json!({"role": "member"})),
        200,
        1,
    )
    .await;

    // Last admin: when the only other admin is not usable, taking this one out is refused.
    let lonely = e
        .add_user("github:lonely", UserStatus::Active, Role::Admin)
        .await;
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .writer_connection()
        .unwrap()
        .execute_batch(
            "UPDATE users SET status='suspended' WHERE user_key IN ('local:boss','github:root2'); \
             DELETE FROM admin_identities WHERE identity='local:pm';",
        )
        .unwrap();
    refused(
        &e,
        "POST",
        &format!("/users/{lonely}/block"),
        &boss,
        None,
        409,
        "last_admin",
    )
    .await;
    refused(
        &e,
        "PATCH",
        &format!("/users/{lonely}"),
        &boss,
        Some(json!({"role": "viewer"})),
        409,
        "last_admin",
    )
    .await;
    // Quota changes do not remove admin rights, so they pass.
    mutate(
        &e,
        "PATCH",
        &format!("/users/{lonely}"),
        &boss,
        Some(json!({"limits": {"max_tunnels": 2}})),
        200,
        1,
    )
    .await;
}

#[tokio::test]
async fn local_users_create_disable_enable_and_reset_password() {
    use bridgex_server::Role;
    let off = env(false).await;
    let a = off.plant("local:boss", "admin");
    refused(
        &off,
        "POST",
        "/users",
        &a,
        Some(json!({"username": "bob", "password": TEMP_PW})),
        403,
        "local_users_disabled",
    )
    .await;
    refused(
        &off,
        "POST",
        "/users/1/reset-password",
        &a,
        Some(json!({"password": TEMP_PW})),
        403,
        "local_users_disabled",
    )
    .await;
    drop(off);

    let e = env(true).await;
    let boss = e.plant("local:super", "admin");
    for (body, want, code) in [
        (
            json!({"username": "Bad Name", "password": TEMP_PW}),
            400,
            "validation",
        ),
        (
            json!({"username": "super", "password": TEMP_PW}),
            400,
            "validation",
        ),
        (
            json!({"username": "bob", "password": "short"}),
            400,
            "weak_password",
        ),
        (
            json!({"username": "bob", "password": "x".repeat(1025)}),
            400,
            "validation",
        ),
        (
            json!({"username": "bob", "password": TEMP_PW, "role": "root"}),
            400,
            "validation",
        ),
        (json!({"username": "bob"}), 400, "bad_request"),
    ] {
        refused(&e, "POST", "/users", &boss, Some(body), want, code).await;
    }
    // Create: a credential row plus a registry row (two audited changes).
    let r = mutate(
        &e,
        "POST",
        "/users",
        &boss,
        Some(json!({"username": "Bob", "password": TEMP_PW, "role": "member"})),
        201,
        2,
    )
    .await;
    let (id, key) = (
        r.json["user"]["id"].as_i64().unwrap(),
        r.json["user"]["user_key"].as_str().unwrap().to_owned(),
    );
    assert_eq!(
        (
            key.as_str(),
            r.json["user"]["role"].as_str(),
            r.json["user"]["status"].as_str()
        ),
        ("local:bob", Some("member"), Some("active"))
    );
    refused(
        &e,
        "POST",
        "/users",
        &boss,
        Some(json!({"username": "bob", "password": TEMP_PW})),
        409,
        "conflict",
    )
    .await;
    let d = get(&e, &format!("/users/{id}"), &boss).await;
    assert_eq!(
        d.json["local"],
        json!({"username": "bob", "must_change": true, "disabled": false})
    );

    let login = |pw: &str| {
        let body = json!({"username": "bob", "password": pw}).to_string();
        let h = [
            ("Origin", ORIGIN.to_owned()),
            ("Content-Type", "application/json".to_owned()),
        ];
        let (e, h) = (&e, h.to_vec());
        async move { raw_call(e, "POST", "/admin/auth/local", &h, Some(&body)).await }
    };
    let r = login(TEMP_PW).await;
    assert_eq!(
        (r.status, r.json["must_change"].as_bool()),
        (200, Some(true)),
        "{}",
        r.raw
    );
    let bob_sid = r
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let bob = Sess {
        csrf: csrf_of(&bob_sid),
        sid: bob_sid,
    };
    assert_eq!(get(&e, "/session", &bob).await.status, 200);

    // Disable ends sessions and blocks sign-in; enable restores it.
    mutate(
        &e,
        "POST",
        &format!("/users/{id}/disable"),
        &boss,
        None,
        200,
        1,
    )
    .await;
    assert_eq!(
        get(&e, "/session", &bob).await.status,
        401,
        "disable ends the session"
    );
    assert_eq!(login(TEMP_PW).await.status, 401);
    mutate(
        &e,
        "POST",
        &format!("/users/{id}/enable"),
        &boss,
        None,
        200,
        1,
    )
    .await;
    assert_eq!(login(TEMP_PW).await.status, 200);

    // Reset: new temporary password, must_change again, every session gone.
    refused(
        &e,
        "POST",
        &format!("/users/{id}/reset-password"),
        &boss,
        Some(json!({"password": "short"})),
        400,
        "weak_password",
    )
    .await;
    let r = mutate(
        &e,
        "POST",
        &format!("/users/{id}/reset-password"),
        &boss,
        Some(json!({"password": RESET_PW})),
        200,
        1,
    )
    .await;
    assert_eq!(
        (
            r.json["must_change"].as_bool(),
            r.json["sessions_ended"].as_u64()
        ),
        (Some(true), Some(1))
    );
    assert_eq!(login(TEMP_PW).await.status, 401, "old password is dead");
    let r = login(RESET_PW).await;
    assert_eq!(
        (r.status, r.json["must_change"].as_bool()),
        (200, Some(true))
    );
    // Non-local users are not local users.
    let gh = e
        .add_user("github:gus", UserStatus::Active, Role::Viewer)
        .await;
    refused(
        &e,
        "POST",
        &format!("/users/{gh}/disable"),
        &boss,
        None,
        409,
        "conflict",
    )
    .await;
    let acts = e.audit_actions().await;
    for a in [
        "local_user.create",
        "user.create",
        "local_user.disable",
        "local_user.enable",
        "password.reset",
    ] {
        assert!(acts.iter().any(|x| x == a), "missing {a}");
    }
    let det: String = e
        .sql(|c| {
            c.query_row(
                "SELECT group_concat(details || coalesce(target,'')) FROM audit_log",
                [],
                |r| r.get(0),
            )
        })
        .await;
    for pw in [TEMP_PW, RESET_PW] {
        assert!(!det.contains(pw));
    }
}

#[tokio::test]
async fn activity_and_audit_lists_page_filter_and_verify_the_chain() {
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    let host = format!("app.{DOMAIN}");
    for p in ["/a", "/b", "/c", "/d", "/e"] {
        assert!(http_get(e.http, &host, p).await.contains("hello"));
    }
    assert_eq!(
        status(&http_get(e.http, &format!("nobody.{DOMAIN}"), "/").await),
        404
    );
    wait_for("request rows", || async {
        e.sql(|c| {
            c.query_row("SELECT COUNT(*) FROM request_log", [], |r| {
                r.get::<_, i64>(0)
            })
        })
        .await
            >= 6
    })
    .await;

    let all = get(&e, "/activity?limit=200", &admin).await;
    assert_eq!(all.status, 200, "{}", all.raw);
    let rows = items(&all);
    assert!(rows.len() >= 6 && all.json["next_cursor"].is_null());
    let row = rows.iter().find(|r| r["path"] == "/e").unwrap();
    assert_eq!(
        (
            row["host"].as_str(),
            row["status"].as_i64(),
            row["user"].as_str(),
            row["kind"].as_str()
        ),
        (Some(host.as_str()), Some(200), Some("alice"), Some("http"))
    );
    // Truncated to /24 per the default config; never the full address.
    assert_eq!(row["client_ip"], "127.0.0.0", "{row}");
    assert!(rows
        .windows(2)
        .all(|w| w[0]["id"].as_i64() > w[1]["id"].as_i64()));
    // Filters.
    let n = |q: String| {
        let (e, admin) = (&e, &admin);
        async move { items(&get(e, &format!("/activity?{q}"), admin).await).len() }
    };
    assert_eq!(n(format!("host={host}")).await, 5);
    assert_eq!(
        n(format!("host={}", host.to_uppercase())).await,
        5,
        "host is normalised"
    );
    assert_eq!(n("status=404".into()).await, 1);
    assert_eq!(n("status=2xx".into()).await, 5);
    assert_eq!(n("status=5xx".into()).await, 0);
    assert_eq!(n("user=alice".into()).await, 5);
    assert_eq!(n("user=nobody".into()).await, 0);
    assert_eq!(n(format!("since={}", now_ms() + 60_000)).await, 0);
    assert_eq!(
        n("since=0&host=app.test.local&status=200&user=alice".into()).await,
        5
    );
    for bad in [
        "status=99",
        "status=6xx",
        "status=abc",
        "since=-1",
        "since=x",
        "host=a/b",
        "host=A%20B",
        "limit=0",
        "user=a&user=b",
    ] {
        let r = get(&e, &format!("/activity?{bad}"), &admin).await;
        assert_eq!((r.status, r.code()), (400, "validation"), "{bad}");
    }
    // Pagination over the host filter: 5 rows in pages of 2, exactly once each.
    let mut seen = Vec::new();
    let mut cursor = String::new();
    loop {
        let r = get(
            &e,
            &format!("/activity?host={host}&limit=2{cursor}"),
            &admin,
        )
        .await;
        seen.extend(items(&r).iter().map(|x| x["id"].as_i64().unwrap()));
        match r.json["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(seen.len(), 5);
    let mut sorted = seen.clone();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    sorted.dedup();
    assert_eq!(sorted, seen);
    // A cursor is bound to its filters.
    let c = get(&e, &format!("/activity?host={host}&limit=2"), &admin)
        .await
        .json["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        get(&e, &format!("/activity?limit=2&cursor={c}"), &admin)
            .await
            .status,
        400
    );

    // Audit: newest first, paged, details parsed, chain verifies.
    for i in 0..5 {
        mutate(
            &e,
            "POST",
            "/ipblocks",
            &admin,
            Some(json!({"cidr": format!("198.51.100.{i}")})),
            201,
            1,
        )
        .await;
    }
    let p1 = get(&e, "/audit?limit=3", &admin).await;
    assert_eq!(items(&p1).len(), 3);
    let first = &items(&p1)[0];
    assert_eq!(
        (first["action"].as_str(), first["actor"].as_str()),
        (Some("ip.block"), Some("admin:local:boss"))
    );
    assert_eq!(first["details"]["scope"], "all");
    let p2 = get(
        &e,
        &format!(
            "/audit?limit=3&cursor={}",
            p1.json["next_cursor"].as_str().unwrap()
        ),
        &admin,
    )
    .await;
    let (a, b): (Vec<i64>, Vec<i64>) = (
        items(&p1)
            .iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect(),
        items(&p2)
            .iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect(),
    );
    assert!(
        a.iter()
            .chain(&b)
            .collect::<std::collections::HashSet<_>>()
            .len()
            == 6
            && b[0] < a[2]
    );
    assert!(!p1.raw.contains("prev_hash") && !p1.raw.contains("\"hash\""));
    let v = get(&e, "/audit/verify", &admin).await;
    assert_eq!(
        (v.json["ok"].as_bool(), v.json["first_bad"].is_null()),
        (Some(true), true)
    );
    assert!(v.json["rows"].as_u64().unwrap() >= 5);
    // Tamper with a row behind the application's back: verification names it.
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .writer_connection()
        .unwrap()
        .execute_batch(
            "DROP TRIGGER audit_no_update; UPDATE audit_log SET actor='mallory' WHERE id=2;",
        )
        .unwrap();
    let v = get(&e, "/audit/verify", &admin).await;
    assert_eq!(
        (v.json["ok"].as_bool(), v.json["first_bad"].as_i64()),
        (Some(false), Some(2)),
        "{}",
        v.raw
    );
}

#[tokio::test]
async fn ip_blocks_and_reserved_names_crud() {
    use bridgex_server::Role;
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let uid = e
        .add_user("github:bob", UserStatus::Active, Role::Viewer)
        .await;

    for (body, code) in [
        (json!({"cidr": "nope"}), "validation"),
        (json!({"cidr": "1.2.3.4/99"}), "validation"),
        (
            json!({"cidr": "1.2.3.4", "scope": "everywhere"}),
            "validation",
        ),
        (json!({"cidr": "1.2.3.4", "expires_at": 5}), "validation"),
        (
            json!({"cidr": "1.2.3.4", "reason": "x".repeat(201)}),
            "validation",
        ),
        (json!({"cidr": "1.2.3.4", "color": "red"}), "bad_request"),
        (json!({}), "bad_request"),
    ] {
        refused(&e, "POST", "/ipblocks", &admin, Some(body), 400, code).await;
    }
    let r = mutate(&e, "POST", "/ipblocks", &admin, Some(json!({"cidr": "203.0.113.0/24", "scope": "public", "reason": "scanner", "expires_at": now_ms() + 3_600_000})), 201, 1).await;
    let id = r.json["id"].as_i64().unwrap();
    assert_eq!(
        (
            r.json["cidr"].as_str(),
            r.json["scope"].as_str(),
            r.json["created_by"].as_str()
        ),
        (
            Some("203.0.113.0/24"),
            Some("public"),
            Some("admin:local:boss")
        )
    );
    refused(
        &e,
        "POST",
        "/ipblocks",
        &admin,
        Some(json!({"cidr": "203.0.113.0/24"})),
        409,
        "conflict",
    )
    .await;
    let l = get(&e, "/ipblocks", &admin).await;
    assert_eq!(items(&l).len(), 1);
    assert_eq!(items(&l)[0]["reason"], "scanner");
    mutate(
        &e,
        "DELETE",
        &format!("/ipblocks/{id}"),
        &admin,
        None,
        200,
        1,
    )
    .await;
    refused(
        &e,
        "DELETE",
        &format!("/ipblocks/{id}"),
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    refused(
        &e,
        "DELETE",
        "/ipblocks/abc",
        &admin,
        None,
        400,
        "validation",
    )
    .await;
    assert!(items(&get(&e, "/ipblocks", &admin).await).is_empty());

    for (body, want, code) in [
        (json!({"name": "www", "user_id": uid}), 400, "validation"),
        (json!({"name": "a", "user_id": uid}), 400, "validation"),
        (
            json!({"name": "Bad_Name", "user_id": uid}),
            400,
            "validation",
        ),
        (
            json!({"name": "good-name", "user_id": 0}),
            400,
            "validation",
        ),
        (
            json!({"name": "good-name", "user_id": 99999}),
            404,
            "not_found",
        ),
        (json!({"name": "good-name"}), 400, "bad_request"),
    ] {
        refused(
            &e,
            "POST",
            "/reserved-names",
            &admin,
            Some(body),
            want,
            code,
        )
        .await;
    }
    let r = mutate(
        &e,
        "POST",
        "/reserved-names",
        &admin,
        Some(json!({"name": "Bobs-App", "user_id": uid})),
        201,
        1,
    )
    .await;
    assert_eq!(
        (r.json["name"].as_str(), r.json["user_key"].as_str()),
        (Some("bobs-app"), Some("github:bob"))
    );
    refused(
        &e,
        "POST",
        "/reserved-names",
        &admin,
        Some(json!({"name": "bobs-app", "user_id": uid})),
        409,
        "conflict",
    )
    .await;
    let l = get(&e, "/reserved-names", &admin).await;
    assert_eq!(items(&l)[0]["user_id"], uid);
    assert_eq!(
        get(&e, &format!("/users/{uid}"), &admin).await.json["reserved_names"][0]["name"],
        "bobs-app"
    );
    // The reservation is live: another user's claim on it is refused by the registry.
    let err = open(e.control, Some("bobs-app"), TOKEN)
        .await
        .err()
        .unwrap();
    assert_eq!(err.0, bridgex_proto::ErrorCode::SubdomainTaken);
    mutate(
        &e,
        "DELETE",
        "/reserved-names/BOBS-app",
        &admin,
        None,
        200,
        1,
    )
    .await;
    refused(
        &e,
        "DELETE",
        "/reserved-names/bobs-app",
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    refused(
        &e,
        "DELETE",
        "/reserved-names/bad_name",
        &admin,
        None,
        400,
        "validation",
    )
    .await;
    assert!(
        open(e.control, Some("bobs-app"), TOKEN).await.is_ok(),
        "freed name is usable"
    );
    let acts = e.audit_actions().await;
    for a in ["ip.block", "ip.unblock", "reserved.add", "reserved.remove"] {
        assert!(acts.iter().any(|x| x == a), "missing {a}");
    }
}

#[tokio::test]
async fn bodies_are_capped_typed_and_strictly_parsed() {
    let e = env(false).await;
    let admin = e.plant("local:boss", "admin");
    let h = |ct: Option<&str>| {
        let mut h = vec![
            ("Cookie", format!("{SESSION}={}", admin.sid)),
            ("X-CSRF-Token", admin.csrf.clone()),
            ("Origin", ORIGIN.to_owned()),
        ];
        if let Some(ct) = ct {
            h.push(("Content-Type", ct.to_owned()));
        }
        h
    };
    let p = "/admin/api/ipblocks";
    // 4 KiB is the cap: a bigger body is 413 before any parsing.
    let big = json!({"cidr": "1.2.3.4", "reason": "r".repeat(5000)}).to_string();
    let r = raw_call(&e, "POST", p, &h(Some("application/json")), Some(&big)).await;
    assert_eq!(r.status, 413, "{}", r.raw);
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    let r = raw_call(
        &e,
        "PATCH",
        "/admin/api/users/1",
        &h(Some("application/json")),
        Some(&big),
    )
    .await;
    assert_eq!(r.status, 413, "PATCH bodies are capped too");
    // Malformed, truncated, wrong-typed and empty-but-required JSON are 400.
    for body in [
        "{",
        "not json",
        "[]",
        "{\"cidr\": 5}",
        "{\"cidr\":\"1.2.3.4\"} trailing",
        "\u{0}",
    ] {
        let r = raw_call(&e, "POST", p, &h(Some("application/json")), Some(body)).await;
        assert_eq!(
            (r.status, r.code()),
            (400, "bad_request"),
            "{body:?}: {}",
            r.raw
        );
    }
    let r = raw_call(&e, "POST", p, &h(None), Some("")).await;
    assert_eq!(
        (r.status, r.code()),
        (400, "bad_request"),
        "empty body means {{}}: cidr is required"
    );
    // A body without a JSON content type is refused, even when it parses.
    let r = raw_call(
        &e,
        "POST",
        p,
        &h(Some("text/plain")),
        Some("{\"cidr\":\"1.2.3.4\"}"),
    )
    .await;
    assert_eq!((r.status, r.code()), (415, "unsupported_media_type"));
    let r = raw_call(&e, "POST", p, &h(None), Some("{\"cidr\":\"1.2.3.4\"}")).await;
    assert_eq!(r.status, 415);
    // A well-formed one passes (charset parameter allowed).
    let r = raw_call(
        &e,
        "POST",
        p,
        &h(Some("application/json; charset=utf-8")),
        Some("{\"cidr\":\"1.2.3.4\"}"),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.raw);
    // Errors always have the one shape.
    let r = get(&e, "/users/abc", &admin).await;
    assert_eq!(r.json["error"].as_object().unwrap().len(), 2);
    assert!(r.json["error"]["message"].as_str().unwrap().len() > 3);
}

#[tokio::test]
async fn no_response_ever_carries_a_secret() {
    use bridgex_server::Role;
    let e = env(true).await;
    let boss = e.plant("local:super", "admin");
    let bob = e
        .add_user("github:bob", UserStatus::Active, Role::Viewer)
        .await;
    let t = call(
        &e,
        "POST",
        &format!("/users/{bob}/tokens"),
        &boss,
        Some(json!({"label": "ci"})),
    )
    .await;
    let token = t.json["token"].as_str().unwrap().to_owned();
    let r = call(
        &e,
        "POST",
        "/users",
        &boss,
        Some(json!({"username": "lu", "password": TEMP_PW})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.raw);
    let lu = r.json["user"]["id"].as_i64().unwrap();
    call(
        &e,
        "POST",
        &format!("/users/{lu}/reset-password"),
        &boss,
        Some(json!({"password": RESET_PW})),
    )
    .await;
    call(
        &e,
        "POST",
        "/ipblocks",
        &boss,
        Some(json!({"cidr": "192.0.2.1"})),
    )
    .await;
    for p in [
        "/session".to_owned(),
        "/users?limit=200".to_owned(),
        format!("/users/{bob}"),
        format!("/users/{lu}"),
        "/audit?limit=200".to_owned(),
        "/audit/verify".to_owned(),
        "/activity?limit=200".to_owned(),
        "/ipblocks".to_owned(),
        "/reserved-names".to_owned(),
        "/tunnels".to_owned(),
    ] {
        let r = get(&e, &p, &boss).await;
        assert_eq!(r.status, 200, "{p}: {}", r.raw);
    }
    let bodies = e.bodies.lock().unwrap().clone();
    assert!(bodies.len() > 12);
    let secret = &token[3..];
    let mut shown = 0;
    for (what, body) in &bodies {
        if body.contains(secret) {
            assert_eq!(
                what,
                &format!("POST /admin/api/users/{bob}/tokens"),
                "token plaintext in {what}"
            );
            shown += 1;
        }
        for needle in [
            TEMP_PW,
            RESET_PW,
            BOOT_PW,
            "$argon2",
            boss.sid.as_str(),
            boss.csrf.as_str(),
        ] {
            // The session endpoint hands the SPA its own CSRF token by design.
            if needle == boss.csrf && what.ends_with("/session") {
                continue;
            }
            assert!(!body.contains(needle), "{what} leaks {needle}");
        }
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let mut ks = Vec::new();
        keys(&v, &mut ks);
        for k in ks {
            assert!(
                ![
                    "phc",
                    "password",
                    "password_hash",
                    "token_sha256",
                    "sha256",
                    "hash",
                    "prev_hash",
                    "id_sha256",
                    "csrf_sha256",
                    "secret",
                ]
                .contains(&k.as_str()),
                "{what} exposes key {k}"
            );
        }
    }
    assert_eq!(
        shown, 1,
        "plaintext token appears once, in the create response"
    );
    // Nor in the database in clear.
    let stored: i64 = e
        .sql(move |c| {
            c.query_row(
                "SELECT (SELECT COUNT(*) FROM api_tokens WHERE label LIKE ?1 OR prefix LIKE ?1) \
                 + (SELECT COUNT(*) FROM audit_log WHERE details LIKE ?1)",
                [format!("%{}%", &token[3..])],
                |r| r.get(0),
            )
        })
        .await;
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn only_super_manages_local_users() {
    let e = env(true).await;
    let sup = e.plant("local:super", "admin");
    let r = call(
        &e,
        "POST",
        "/users",
        &sup,
        Some(json!({"username": "ops", "password": TEMP_PW, "role": "admin"})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.raw);
    let ops = r.json["user"]["id"].as_i64().unwrap();
    // The gate runs before the lookup, so the target's id does not matter.
    let super_id = 999_999_i64;
    for who in ["local:boss", "local:ops"] {
        let a = e.plant(who, "admin");
        refused(
            &e,
            "POST",
            "/users",
            &a,
            Some(json!({"username": "x1", "password": TEMP_PW})),
            403,
            "protected",
        )
        .await;
        for target in [super_id, ops] {
            for op in ["disable", "enable"] {
                refused(
                    &e,
                    "POST",
                    &format!("/users/{target}/{op}"),
                    &a,
                    None,
                    403,
                    "protected",
                )
                .await;
            }
            refused(
                &e,
                "POST",
                &format!("/users/{target}/reset-password"),
                &a,
                Some(json!({"password": TEMP_PW})),
                403,
                "protected",
            )
            .await;
        }
    }
}
