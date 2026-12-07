//! Console statistics, system, anomaly and live-stream endpoints plus the daily byte budget
//! (ADMIN_PLAN sections 8, 9a and 10; phase A7). Same harness style as `admin_api.rs`:
//! raw HTTP over the public listener behind a trusted proxy, sessions planted in the database.

#![allow(dead_code)]

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use bridgex_server::store::audit::{self, AuditEntry};
use bridgex_server::store::rollup;
use bridgex_server::store::users::{LimitsPatch, UserStatus};
use bridgex_server::store::{admin as sdb, Store};
use bridgex_server::{Config, RunningServer, TokenFileAuth};
use common::{forward_loop, http_get, open, raw_request, spawn_http_hello, status, DOMAIN, TOKEN};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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
    join: Mutex<Option<tokio::task::JoinHandle<()>>>,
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

async fn env(tweak: impl FnOnce(&mut Config)) -> Env {
    let local_users = false;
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
    tweak(&mut cfg);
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
    let join = tokio::spawn(async move { s2.wait().await });
    Env {
        http,
        control,
        dir,
        server,
        shutdown,
        bodies: Mutex::new(Vec::new()),
        join: Mutex::new(Some(join)),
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

// ------------------------------------------------------------------ fixtures

fn cur_min() -> i64 {
    now_ms() / 60_000
}

fn hist_of(parts: &[(u32, u32)]) -> Vec<u8> {
    let mut h = [0u32; rollup::BUCKETS];
    for (ms, n) in parts {
        h[rollup::bucket_for(*ms)] += n;
    }
    rollup::encode(&h)
}

struct Row<'a> {
    slot: i64,
    user: &'a str,
    host: &'a str,
    requests: i64,
    s5xx: i64,
    s4xx: i64,
    bytes: (i64, i64),
}

impl Env {
    fn put(&self, table: &str, r: &Row<'_>) {
        let col = if table == "usage_minute" {
            "minute"
        } else {
            "hour"
        };
        let s2xx = r.requests - r.s5xx - r.s4xx;
        let store = Store::open(&self.state_dir()).unwrap();
        store
            .writer_connection()
            .unwrap()
            .execute(
                &format!(
                    "INSERT INTO {table} ({col}, user_key, host, requests, s2xx, s3xx, s4xx, s5xx, s_none, \
                     bytes_in, bytes_out, lat_hist) VALUES (?1,?2,?3,?4,?5,0,?6,?7,0,?8,?9,?10)"
                ),
                rusqlite::params![
                    r.slot,
                    r.user,
                    r.host,
                    r.requests,
                    s2xx,
                    r.s4xx,
                    r.s5xx,
                    r.bytes.0,
                    r.bytes.1,
                    hist_of(&[(10, r.requests as u32 / 2), (1000, r.requests as u32 - r.requests as u32 / 2)]),
                ],
            )
            .unwrap();
    }

    fn minute(&self, slot: i64, requests: i64, s5xx: i64) {
        self.put(
            "usage_minute",
            &Row {
                slot,
                user: "u",
                host: "h.test.local",
                requests,
                s5xx,
                s4xx: 0,
                bytes: (0, 0),
            },
        );
    }

    fn audit_rows(&self, action: &str, ip: &str, n: usize) {
        let store = Store::open(&self.state_dir()).unwrap();
        let conn = store.writer_connection().unwrap();
        for _ in 0..n {
            audit::append(
                &conn,
                None,
                now_ms(),
                &AuditEntry {
                    actor: "admin:local:x",
                    action,
                    target: None,
                    details: &json!({}),
                    ip: Some(ip),
                },
            )
            .unwrap();
        }
    }

    fn sessions(&self, user: &str, n: usize, closed: bool) {
        let store = Store::open(&self.state_dir()).unwrap();
        let conn = store.writer_connection().unwrap();
        for i in 0..n {
            conn.execute(
                "INSERT INTO tunnel_sessions (tunnel_id, user_key, hostname, protocol, client_ip, opened_at, \
                 closed_at, close_reason, conns, bytes_in, bytes_out) VALUES (?1,?2,?3,'http','198.51.100.7',?4,?5,?6,3,100,200)",
                rusqlite::params![
                    format!("{user}-{i:04}"),
                    user,
                    format!("{user}{i}.test.local"),
                    now_ms() - 60_000 + i as i64,
                    closed.then(|| now_ms() - 30_000 + i as i64),
                    closed.then_some("client"),
                ],
            )
            .unwrap();
        }
    }

    async fn count(&self, sql: &'static str) -> i64 {
        self.sql(move |c| c.query_row(sql, [], |r| r.get(0))).await
    }
}

async fn kinds(e: &Env, who: &Sess) -> Vec<String> {
    let r = get(e, "/anomalies", who).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    items(&r)
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_owned())
        .collect()
}

// ------------------------------------------------------------------ route x role matrix

fn role_has(role: &str, perm: &str) -> bool {
    match role {
        "admin" => true,
        "member" => ["view_dashboard", "view_tunnels", "view_activity"].contains(&perm),
        _ => ["view_dashboard", "view_tunnels"].contains(&perm),
    }
}

#[tokio::test]
async fn new_routes_enforce_session_and_permission() {
    let e = env(|_| {}).await;
    let sessions: Vec<(&str, Sess)> = ["admin", "member", "viewer"]
        .into_iter()
        .map(|r| (r, e.plant(&format!("local:{r}"), r)))
        .collect();
    let routes = [
        ("/stats/overview", "view_dashboard"),
        ("/stats/overview?range=1h", "view_dashboard"),
        ("/tunnels/history", "view_tunnels"),
        ("/system", "view_dashboard"),
        ("/anomalies", "view_dashboard"),
        ("/roles", "manage_users"),
        ("/rules", "manage_setup"),
    ];
    for (p, perm) in routes {
        let path = format!("/admin/api{p}");
        let r = raw_call(&e, "GET", &path, &[], None).await;
        assert_eq!((r.status, r.code()), (401, "unauthorized"), "{p} anonymous");
        for (role, who) in &sessions {
            let r = get(&e, p, who).await;
            if role_has(role, perm) {
                assert_eq!(r.status, 200, "{role} {p}: {}", r.raw);
            } else {
                assert_eq!((r.status, r.code()), (403, "forbidden"), "{role} {p}");
            }
            assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
            assert!(r.header("content-security-policy").is_some());
        }
    }
    // The retired placeholder paths are not routes any more.
    for p in ["/stats/summary", "/stats/top"] {
        assert_eq!(get(&e, p, &sessions[0].1).await.code(), "forbidden", "{p}");
    }
    // Writes: the permission is checked before the body (an empty body is a 400 for admins).
    let routes = [
        ("POST", "/rules", "manage_setup"),
        ("PUT", "/rules/1", "manage_setup"),
        ("PATCH", "/rules/1", "manage_setup"),
        ("DELETE", "/rules/1", "manage_setup"),
        ("PUT", "/roles/viewer", "manage_users"),
    ];
    for (m, p, perm) in routes {
        let r = raw_call(&e, m, &format!("/admin/api{p}"), &[], Some("{}")).await;
        assert_eq!(
            (r.status, r.code()),
            (401, "unauthorized"),
            "{m} {p} anonymous"
        );
        for (role, who) in &sessions {
            let r = call(&e, m, p, who, Some(json!({}))).await;
            if role_has(role, perm) {
                assert!(
                    r.status != 403 && r.status != 501,
                    "{role} {m} {p}: {}",
                    r.raw
                );
            } else {
                assert_eq!((r.status, r.code()), (403, "forbidden"), "{role} {m} {p}");
            }
        }
    }
}

// ------------------------------------------------------------------ overview

#[tokio::test]
async fn overview_validates_its_parameters() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    for q in [
        "?range=2h",
        "?range=",
        "?range=24h&range=1h",
        "?range=1h&x=1",
        "?bogus=1",
        "?range=24H",
    ] {
        let r = get(&e, &format!("/stats/overview{q}"), &admin).await;
        if q == "?range=" {
            assert_eq!(r.status, 200, "an empty value counts as absent");
            continue;
        }
        assert_eq!((r.status, r.code()), (400, "validation"), "{q}: {}", r.raw);
    }
    for (q, step, points) in [
        ("1h", 60_000, 60),
        ("24h", 900_000, 96),
        ("7d", 3_600_000, 168),
        ("30d", 21_600_000, 120),
    ] {
        let r = get(&e, &format!("/stats/overview?range={q}"), &admin).await;
        assert_eq!(r.status, 200, "{q}: {}", r.raw);
        assert_eq!(r.json["range"], q);
        assert_eq!(r.json["step_ms"], step, "{q}");
        assert_eq!(r.json["series"].as_array().unwrap().len(), points, "{q}");
        // Empty database: zeros, null rates and percentiles, no tops.
        assert_eq!(r.json["totals"]["requests"], 0);
        assert!(r.json["totals"]["error_rate"].is_null());
        assert!(r.json["latency_ms"]["p99"].is_null());
        assert_eq!(r.json["top_users"], json!([]));
        assert_eq!(r.json["active_users"], 0);
    }
    let d = get(&e, "/stats/overview", &admin).await;
    assert_eq!(d.json["range"], "24h", "24h is the default");
}

#[tokio::test]
async fn overview_aggregates_known_rows_and_is_cached_briefly() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let m = cur_min();
    e.put(
        "usage_minute",
        &Row {
            slot: m - 3,
            user: "alice",
            host: "a.test.local",
            requests: 100,
            s5xx: 10,
            s4xx: 10,
            bytes: (1000, 5000),
        },
    );
    e.put(
        "usage_minute",
        &Row {
            slot: m - 2,
            user: "bob",
            host: "b.test.local",
            requests: 50,
            s5xx: 0,
            s4xx: 0,
            bytes: (10, 20),
        },
    );
    // Unrouted traffic counts in the totals but is nobody's.
    e.put(
        "usage_minute",
        &Row {
            slot: m - 2,
            user: "",
            host: "nope.test.local",
            requests: 5,
            s5xx: 0,
            s4xx: 5,
            bytes: (0, 0),
        },
    );
    // The previous period of the 1 h range.
    e.put(
        "usage_minute",
        &Row {
            slot: m - 90,
            user: "alice",
            host: "a.test.local",
            requests: 40,
            s5xx: 4,
            s4xx: 0,
            bytes: (1, 1),
        },
    );
    let r = get(&e, "/stats/overview?range=1h", &admin).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let t = &r.json["totals"];
    assert_eq!(t["requests"], 155);
    assert_eq!(
        (t["s5xx"].as_i64(), t["s4xx"].as_i64(), t["s2xx"].as_i64()),
        (Some(10), Some(15), Some(130))
    );
    assert_eq!(
        (t["bytes_in"].as_i64(), t["bytes_out"].as_i64()),
        (Some(1010), Some(5020))
    );
    assert!((t["error_rate"].as_f64().unwrap() - 10.0 / 155.0).abs() < 1e-9);
    assert_eq!(r.json["previous"]["requests"], 40);
    assert_eq!(r.json["active_users"], 2);
    let series = r.json["series"].as_array().unwrap();
    assert_eq!(
        series
            .iter()
            .map(|p| p["requests"].as_i64().unwrap())
            .sum::<i64>(),
        155
    );
    assert_eq!(
        series
            .iter()
            .filter(|p| p["requests"].as_i64().unwrap() > 0)
            .count(),
        2
    );
    // Half the requests at ~10 ms, half at ~1000 ms: the median sits in the fast bucket and
    // the tail in the slow one, exactly as the stored histogram says.
    let mut h = [0u32; rollup::BUCKETS];
    for (ms, n) in [(10u32, 75u32), (1000, 80)] {
        h[rollup::bucket_for(ms)] += n;
    }
    // (155 requests: 50+25+2 at 10 ms... computed from the stored rows below instead)
    let lat = &r.json["latency_ms"];
    assert!(lat["p50"].as_f64().unwrap() <= lat["p95"].as_f64().unwrap());
    assert!(lat["p95"].as_f64().unwrap() <= lat["p99"].as_f64().unwrap());
    assert_eq!(lat["p99"].as_f64(), rollup::percentile(&h, 0.99));
    let users = r.json["top_users"].as_array().unwrap();
    assert_eq!(users.len(), 2, "unrouted traffic is not a user");
    assert_eq!(
        (
            users[0]["user"].as_str(),
            users[0]["requests"].as_i64(),
            users[0]["s5xx"].as_i64()
        ),
        (Some("alice"), Some(100), Some(10))
    );
    assert_eq!(users[1]["user"], "bob");
    let tunnels = r.json["top_tunnels"].as_array().unwrap();
    assert_eq!(tunnels[0]["host"], "a.test.local");
    assert_eq!(tunnels[0]["owner"], "alice");
    assert_eq!(r.json["live"]["tunnels"], 0);

    // Cached for a few seconds: a new row is invisible to the same range, visible to another.
    e.put(
        "usage_minute",
        &Row {
            slot: m - 1,
            user: "bob",
            host: "b.test.local",
            requests: 7,
            s5xx: 0,
            s4xx: 0,
            bytes: (0, 0),
        },
    );
    let again = get(&e, "/stats/overview?range=1h", &admin).await;
    assert_eq!(
        again.json["totals"]["requests"], 155,
        "served from the cache"
    );
    let other = get(&e, "/stats/overview?range=24h", &admin).await;
    assert_eq!(
        other.json["totals"]["requests"], 202,
        "24 h also holds the older rows"
    );
    assert_eq!(other.json["previous"]["requests"], 0);

    // Hour rollups serve 7 d.
    e.put(
        "usage_hour",
        &Row {
            slot: now_ms() / 3_600_000 - 5,
            user: "carol",
            host: "c.test.local",
            requests: 1000,
            s5xx: 100,
            s4xx: 0,
            bytes: (1, 2),
        },
    );
    let w = get(&e, "/stats/overview?range=7d", &admin).await;
    assert_eq!(w.json["totals"]["requests"], 1000);
    assert!((w.json["totals"]["error_rate"].as_f64().unwrap() - 0.1).abs() < 1e-9);
    assert_eq!(w.json["top_users"][0]["user"], "carol");
    assert!(
        w.json["top_paths"].is_null(),
        "paths only for the short ranges"
    );
}

#[tokio::test]
async fn top_paths_follow_log_paths() {
    for (log_paths, expect) in [(true, true), (false, false)] {
        let e = env(move |c| c.request_log.log_paths = log_paths).await;
        let admin = e.plant("local:boss", "admin");
        let backend = spawn_http_hello().await;
        let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
        let _fwd = forward_loop(c, o, backend);
        let r = http_get(e.http, &format!("app.{DOMAIN}"), "/one/two").await;
        assert_eq!(status(&r), 200, "{r}");
        wait_for("request row", || async {
            e.count("SELECT COUNT(*) FROM request_log").await >= 1
        })
        .await;
        let r = get(&e, "/stats/overview?range=1h", &admin).await;
        let paths = &r.json["top_paths"];
        if expect {
            assert_eq!(paths[0]["path"], "/one/two", "{}", r.raw);
            assert_eq!(paths[0]["requests"], 1);
        } else {
            assert!(paths.is_null(), "no path ranking when paths are not logged");
        }
    }
}

// ------------------------------------------------------------------ history, system, roles, rules

#[tokio::test]
async fn tunnel_history_lists_closed_tunnels_with_keyset_pages() {
    let e = env(|_| {}).await;
    let viewer = e.plant("local:v", "viewer");
    e.sessions("alice", 5, true);
    e.sessions("bob", 2, true);
    e.sessions("dave", 1, false);
    let r = get(&e, "/tunnels/history?limit=3", &viewer).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let first = items(&r);
    assert_eq!(first.len(), 3);
    assert_eq!(first[0]["owner"], "bob", "newest first");
    let t = &first[0];
    assert_eq!(t["close_reason"], "client");
    assert!(t["duration_ms"].as_i64().unwrap() >= 30_000);
    assert_eq!(
        (
            t["conns"].as_i64(),
            t["bytes_in"].as_i64(),
            t["bytes_out"].as_i64()
        ),
        (Some(3), Some(100), Some(200))
    );
    let mut ks = Vec::new();
    keys(&r.json, &mut ks);
    assert!(
        !ks.iter().any(|k| k == "client_ip"),
        "no addresses for view_tunnels"
    );
    // Walk the rest.
    let mut seen: Vec<String> = first
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    let mut cursor = r.json["next_cursor"].as_str().map(str::to_owned);
    while let Some(c) = cursor {
        let r = get(&e, &format!("/tunnels/history?limit=3&cursor={c}"), &viewer).await;
        assert_eq!(r.status, 200, "{}", r.raw);
        seen.extend(
            items(&r)
                .iter()
                .map(|v| v["id"].as_str().unwrap().to_owned()),
        );
        cursor = r.json["next_cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(seen.len(), 7, "open tunnels are not history: {seen:?}");
    assert!(!seen.iter().any(|i| i.starts_with("dave")));
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 7, "no duplicates across pages");
    // Filters, bound into the cursor.
    let r = get(&e, "/tunnels/history?user=alice&limit=2", &viewer).await;
    assert!(items(&r).iter().all(|v| v["owner"] == "alice") && items(&r).len() == 2);
    let c = r.json["next_cursor"].as_str().unwrap().to_owned();
    for bad in [
        format!("/tunnels/history?user=bob&limit=2&cursor={c}"),
        "/tunnels/history?cursor=forged.cursor".to_owned(),
        "/tunnels/history?limit=0".to_owned(),
        "/tunnels/history?limit=201".to_owned(),
        "/tunnels/history?host=BAD%20HOST".to_owned(),
        "/tunnels/history?nope=1".to_owned(),
    ] {
        let r = get(&e, &bad, &viewer).await;
        assert_eq!(
            (r.status, r.code()),
            (400, "validation"),
            "{bad}: {}",
            r.raw
        );
    }
    let r = get(&e, "/tunnels/history?host=alice3.test.local", &viewer).await;
    assert_eq!(items(&r).len(), 1);
}

#[tokio::test]
async fn system_reports_health_without_paths_or_secrets() {
    let e = env(|_| {}).await;
    let viewer = e.plant("local:v", "viewer");
    let r = get(&e, "/system", &viewer).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let j = &r.json;
    assert_eq!(j["version"], env!("CARGO_PKG_VERSION"));
    assert!(j["uptime_secs"].is_u64());
    assert!(j["db"]["size_bytes"].as_u64().unwrap() > 0);
    assert!(j["db"]["wal_bytes"].is_u64());
    assert!(j["events"]["queue_capacity"].as_u64().unwrap() > 0);
    assert_eq!(j["events"]["dropped_total"], 0);
    assert!(j["events"]["queue_depth"].is_u64());
    assert_eq!(j["retention"]["request_log_days"], 30);
    assert_eq!(j["retention"]["minute_rollup_days"], 7);
    assert_eq!(j["live"]["stream_clients"], 0);
    assert_eq!(j["audit"]["anchor_current"], true);
    assert_eq!(j["audit"]["keyed"], false);
    assert!(
        !r.raw.contains(e.dir.path().to_str().unwrap()),
        "no filesystem paths"
    );
    let mut ks = Vec::new();
    keys(j, &mut ks);
    assert!(
        ks.iter()
            .all(|k| !k.contains("hash") && !k.contains("path") && k != "key" && k != "secret"),
        "{ks:?}"
    );
    // Rollup and retention timestamps appear once the writer has done them.
    assert!(j["last_rollup_at"].is_null() && j["last_retention_at"].is_null());
}

#[tokio::test]
async fn roles_and_rules_views() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    e.plant("local:m", "member");
    e.grant_member(&["view_dashboard", "view_tunnels", "kick"]);
    let r = get(&e, "/roles", &admin).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let roles = r.json["roles"].as_array().unwrap();
    let find = |n: &str| roles.iter().find(|x| x["role"] == n).unwrap();
    assert_eq!(find("admin")["permissions"].as_array().unwrap().len(), 8);
    assert_eq!(find("admin")["editable"], false);
    assert_eq!(
        find("member")["permissions"],
        json!(["view_dashboard", "view_tunnels", "kick"])
    );
    assert_eq!(find("member")["identities"], 1);
    assert_eq!(r.json["admin_only"], json!(["pause"]));
    assert_eq!(r.json["permissions"].as_array().unwrap().len(), 8);

    e.add_user(
        "github:zed",
        bridgex_server::store::users::UserStatus::Active,
        bridgex_server::Role::Viewer,
    )
    .await;
    e.server
        .access()
        .unwrap()
        .set_limits(
            "admin:test",
            "github:zed",
            LimitsPatch {
                max_tunnels: Some(2),
                max_conns_per_tunnel: None,
                requests_per_min: None,
                bytes_per_day: Some(1_000_000),
                reserved_only: false,
            },
        )
        .await
        .unwrap();
    let r = get(&e, "/rules", &admin).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.json["registration"]["mode"], "allow_list");
    assert_eq!(r.json["limits"]["tunnels_per_user"], 3);
    let q = r.json["user_quotas"].as_array().unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(
        (q[0]["user"].as_str(), q[0]["bytes_per_day"].as_i64()),
        (Some("github:zed"), Some(1_000_000))
    );
    assert_eq!(r.json["abuse_engine"], "running");
    let rules = r.json["abuse_rules"].as_array().unwrap();
    assert!(rules.len() >= 5, "shipped defaults");
    assert!(rules.iter().all(|x| x["enabled"] == false), "all disabled");
    assert_eq!(r.json["abuse_recent_hits"], json!([]));
}

// ------------------------------------------------------------------ anomalies

#[tokio::test]
async fn anomalies_fire_at_their_thresholds() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let m = cur_min();
    // 25 of 100 is exactly the 0.25 threshold; 100 against a ~1/window baseline is a spike.
    e.minute(m - 1, 100, 25);
    e.minute(m - 10, 12, 0);
    e.audit_rows("login_denied", "203.0.113.0", 20);
    e.sessions("carol", 20, true);
    let r = get(&e, "/anomalies", &admin).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let found = items(&r);
    let by = |k: &str| {
        found
            .iter()
            .find(|f| f["kind"] == k)
            .unwrap_or_else(|| panic!("no {k}: {}", r.raw))
    };
    assert_eq!(found.len(), 4, "{}", r.raw);
    let spike = by("error_spike");
    assert_eq!(spike["severity"], "warning");
    assert_eq!(spike["evidence"]["s5xx"], 25);
    assert_eq!(spike["evidence"]["requests"], 100);
    assert!((spike["evidence"]["ratio"].as_f64().unwrap() - 0.25).abs() < 1e-9);
    assert_eq!(by("traffic_spike")["evidence"]["requests"], 100);
    let a = by("auth_failures");
    assert_eq!(
        (
            a["evidence"]["prefix"].as_str(),
            a["evidence"]["failures"].as_i64()
        ),
        (Some("203.0.113.0"), Some(20))
    );
    assert_eq!(by("tunnel_churn")["evidence"]["user"], "carol");
    assert!(found
        .iter()
        .all(|f| f["key"].is_string() && f["message"].is_string()));
    assert_eq!(r.json["thresholds"]["error_ratio"], 0.25);
}

#[tokio::test]
async fn anomalies_stay_quiet_just_below_thresholds() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let m = cur_min();
    // 24 of 100 is below 0.25; a 241-request trailing hour is ~20.1 per window, and 100 is
    // under five times that; 19 failures and 19 tunnels are one short.
    e.minute(m - 1, 100, 24);
    e.minute(m - 10, 241, 0);
    e.audit_rows("login_denied", "203.0.113.0", 19);
    e.sessions("carol", 19, true);
    assert_eq!(kinds(&e, &admin).await, Vec::<String>::new());
}

#[tokio::test]
async fn traffic_spike_is_exactly_the_configured_factor() {
    let hit = env(|_| {}).await;
    let who = hit.plant("local:boss", "admin");
    hit.minute(cur_min() - 1, 50, 0);
    hit.minute(cur_min() - 10, 120, 0);
    assert_eq!(kinds(&hit, &who).await, ["traffic_spike"], "50 >= 5 x 10");
    let miss = env(|_| {}).await;
    let who = miss.plant("local:boss", "admin");
    miss.minute(cur_min() - 1, 50, 0);
    miss.minute(cur_min() - 10, 121, 0);
    assert!(kinds(&miss, &who).await.is_empty(), "50 < 5 x 10.08");
}

#[tokio::test]
async fn error_spike_needs_the_minimum_volume_and_can_be_critical() {
    let quiet = env(|_| {}).await;
    let who = quiet.plant("local:boss", "admin");
    quiet.minute(cur_min() - 1, 49, 49);
    assert!(
        kinds(&quiet, &who).await.is_empty(),
        "49 requests are below the volume floor"
    );
    let loud = env(|_| {}).await;
    let who = loud.plant("local:boss", "admin");
    loud.minute(cur_min() - 1, 50, 50);
    let r = get(&loud, "/anomalies", &who).await;
    assert_eq!(items(&r)[0]["kind"], "error_spike");
    assert_eq!(items(&r)[0]["severity"], "critical");
    // Thresholds come from config.
    let tuned = env(|c| {
        c.admin.anomaly_5xx_ratio = 0.9;
        c.admin.anomaly_min_requests = 10;
    })
    .await;
    let who = tuned.plant("local:boss", "admin");
    tuned.minute(cur_min() - 1, 10, 8);
    assert!(kinds(&tuned, &who).await.is_empty(), "80% < 90%");
}

// ------------------------------------------------------------------ pause expiry audit

#[tokio::test]
async fn an_expired_pause_leaves_exactly_one_audit_row() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    let host = format!("app.{DOMAIN}");
    let r = call(
        &e,
        "POST",
        &format!("/tunnels/{host}/pause"),
        &admin,
        Some(json!({"duration_secs": 1})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(status(&http_get(e.http, &host, "/").await), 503);
    let q = "SELECT COUNT(*) FROM audit_log WHERE action = 'tunnel.resume' AND actor = 'system'";
    wait_for("pause expiry audit", || async { e.count(q).await == 1 }).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        e.count(q).await,
        1,
        "one row, not one per sweep or per request"
    );
    assert_eq!(status(&http_get(e.http, &host, "/").await), 200);
    let d: String = e
        .sql(|c| {
            c.query_row(
                "SELECT details FROM audit_log WHERE action = 'tunnel.resume'",
                [],
                |r| r.get(0),
            )
        })
        .await;
    assert!(d.contains("pause_expired"), "{d}");
    // An explicit resume is audited by its own request only.
    let r = call(
        &e,
        "POST",
        &format!("/tunnels/{host}/pause"),
        &admin,
        Some(json!({"duration_secs": 60})),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = call(&e, "POST", &format!("/tunnels/{host}/resume"), &admin, None).await;
    assert_eq!(r.status, 200);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(e.count(q).await, 1);
}

// ------------------------------------------------------------------ bytes_per_day

fn limits(bytes_per_day: i64) -> LimitsPatch {
    LimitsPatch {
        max_tunnels: None,
        max_conns_per_tunnel: None,
        requests_per_min: None,
        bytes_per_day: Some(bytes_per_day),
        reserved_only: false,
    }
}

#[tokio::test]
async fn one_long_tcp_connection_is_cut_when_it_crosses_the_daily_budget() {
    let e = env(|_| {}).await;
    let echo = common::spawn_echo().await;
    let (c, o) = common::open_tcp(e.control, TOKEN).await.unwrap();
    let public = SocketAddr::from(([127, 0, 0, 1], o.public_port.unwrap()));
    let _fwd = forward_loop(c, o, echo);
    let access = e.server.access().unwrap().clone();
    wait_for("user row", || async {
        e.count("SELECT COUNT(*) FROM users WHERE user_key = 'alice'")
            .await
            == 1
    })
    .await;
    access
        .set_limits("admin:test", "alice", limits(200_000))
        .await
        .unwrap();
    // One connection keeps moving data; it must be closed mid-flight, not at its natural end.
    let mut s = TcpStream::connect(public).await.unwrap();
    let chunk = vec![7u8; 16 * 1024];
    let start = Instant::now();
    let cut = loop {
        if start.elapsed() > Duration::from_secs(20) {
            break false;
        }
        if s.write_all(&chunk).await.is_err() {
            break true;
        }
        let mut buf = vec![0u8; 16 * 1024];
        if let Ok(Ok(0) | Err(_)) =
            tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await
        {
            break true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(cut, "connection survived past its daily budget");
    let q = "SELECT COUNT(*) FROM audit_log WHERE action = 'quota.exceeded'";
    wait_for("quota audit", || async { e.count(q).await >= 1 }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(e.count(q).await, 1, "audited once");
    assert!(access.used_today("alice") >= 200_000);
}

#[tokio::test]
async fn bytes_per_day_blocks_until_utc_midnight_and_audits_once() {
    let e = env(|_| {}).await;
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    let host = format!("app.{DOMAIN}");
    let access = e.server.access().unwrap().clone();
    wait_for("user row", || async {
        e.count("SELECT COUNT(*) FROM users WHERE user_key = 'alice'")
            .await
            == 1
    })
    .await;
    // No budget: traffic flows and nothing is audited.
    assert_eq!(status(&http_get(e.http, &host, "/a").await), 200);
    wait_for("charge", || async { access.used_today("alice") > 0 }).await;
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action = 'quota.exceeded'")
            .await,
        0
    );

    access
        .set_limits("admin:test", "alice", limits(10))
        .await
        .unwrap();
    let r = http_get(e.http, &host, "/b").await;
    assert_eq!(status(&r), 429, "{r}");
    let retry: u64 = r
        .lines()
        .find_map(|l| l.strip_prefix("Retry-After: "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("no Retry-After: {r}"));
    assert!((1..=86_400).contains(&retry), "{retry}");
    // The exact value is "seconds to the next UTC midnight".
    let now = now_ms();
    let to_midnight = ((now / 86_400_000 + 1) * 86_400_000 - now) / 1000;
    assert!(
        retry.abs_diff(u64::try_from(to_midnight).unwrap()) <= 3,
        "{retry} vs {to_midnight}"
    );
    for _ in 0..3 {
        assert_eq!(status(&http_get(e.http, &host, "/c").await), 429);
    }
    // A new tunnel is refused as well, with a message that names the quota.
    let err = open(e.control, Some("app2"), TOKEN)
        .await
        .err()
        .expect("refused");
    assert!(err.1.contains("daily byte quota"), "{err:?}");
    let q = "SELECT COUNT(*) FROM audit_log WHERE action = 'quota.exceeded'";
    wait_for("quota audit", || async { e.count(q).await >= 1 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(e.count(q).await, 1, "audited once per user per day");
    let d: String = e
        .sql(|c| {
            c.query_row(
                "SELECT target || details FROM audit_log WHERE action = 'quota.exceeded'",
                [],
                |r| r.get(0),
            )
        })
        .await;
    assert!(d.contains("user:alice") && d.contains("quota_bytes"), "{d}");

    // 0 means unlimited again, immediately.
    access
        .set_limits("admin:test", "alice", limits(0))
        .await
        .unwrap();
    assert_eq!(status(&http_get(e.http, &host, "/d").await), 200);
    let (_c2, _o2) = open(e.control, Some("app3"), TOKEN)
        .await
        .expect("allowed again");
}

// ------------------------------------------------------------------ live stream

struct Stream {
    s: TcpStream,
    status: u16,
    head: String,
    body: String,
}

impl Stream {
    async fn pull(&mut self, wait: Duration) -> bool {
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(wait, self.s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                self.body.push_str(&String::from_utf8_lossy(&buf[..n]));
                true
            }
            _ => false,
        }
    }

    /// Reads until `needle` shows up in what was received since the stream opened.
    async fn until(&mut self, needle: &str, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while !self.body.contains(needle) {
            if Instant::now() >= end
                || !self.pull(Duration::from_millis(200)).await && self.at_eof().await
            {
                return self.body.contains(needle);
            }
        }
        true
    }

    async fn at_eof(&mut self) -> bool {
        let mut b = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_millis(1), self.s.peek(&mut b)).await,
            Ok(Ok(0))
        )
    }

    /// Reads until the server closes the connection.
    async fn ends(&mut self, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            let mut buf = [0u8; 4096];
            match tokio::time::timeout(Duration::from_millis(200), self.s.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(n)) => self.body.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(_) => {}
            }
            if Instant::now() >= end {
                return false;
            }
        }
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

async fn stream(e: &Env, who: Option<&Sess>, query: &str) -> Stream {
    let mut s = TcpStream::connect(e.http).await.unwrap();
    let mut req = format!(
        "GET /admin/api/stream{query} HTTP/1.1\r\nHost: {DOMAIN}\r\nX-Forwarded-Proto: https\r\n\
         X-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n"
    );
    if let Some(w) = who {
        req.push_str(&format!("Cookie: {SESSION}={}\r\n", w.sid));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("stream head timeout")
            .unwrap();
        assert!(n > 0, "closed before the head");
        raw.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let st = status(head);
    e.bodies
        .lock()
        .unwrap()
        .push((format!("GET /admin/api/stream{query}"), body.to_owned()));
    Stream {
        s,
        status: st,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

#[tokio::test]
async fn stream_connects_with_the_right_headers_and_pushes_stats() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let viewer = e.plant("local:v", "viewer");
    let mut st = stream(&e, Some(&viewer), "").await;
    assert_eq!(st.status, 200, "{}", st.head);
    assert_eq!(
        st.header("content-type").as_deref(),
        Some("text/event-stream")
    );
    assert_eq!(st.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(st.header("x-accel-buffering").as_deref(), Some("no"));
    assert!(st
        .header("content-security-policy")
        .unwrap()
        .contains("default-src 'none'"));
    assert_eq!(
        st.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert!(st.until("event: hello", 5).await, "{}", st.body);
    assert!(st.body.contains("retry: 3000"));
    assert!(
        st.body.contains(r#""topics":["stats","tunnels"]"#),
        "{}",
        st.body
    );
    assert!(st.until("event: stats", 5).await, "{}", st.body);
    assert!(st.body.contains(r#""tunnels":0"#));
    assert_eq!(e.server.registry().active_tunnels(), 0);
    // Without a session there is no stream; unknown input is rejected before one opens.
    let anon = stream(&e, None, "").await;
    assert_eq!(anon.status, 401);
    let bad = stream(&e, Some(&viewer), "?topics=bogus").await;
    assert_eq!(bad.status, 400);
    let extra = stream(&e, Some(&viewer), "?x=1").await;
    assert_eq!(extra.status, 400);
    let sys = get(&e, "/system", &viewer).await;
    assert_eq!(
        sys.json["live"]["stream_clients"], 1,
        "failed opens do not hold a slot"
    );
}

#[tokio::test]
async fn stream_events_respect_the_role() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let member = e.plant("local:m", "member");
    let viewer = e.plant("local:v", "viewer");
    // A viewer may not even ask for the activity topic.
    let denied = stream(&e, Some(&viewer), "?topics=activity").await;
    assert_eq!(denied.status, 403);
    let mut vs = stream(&e, Some(&viewer), "").await;
    let mut ms = stream(&e, Some(&member), "").await;
    assert!(ms.until("event: hello", 5).await);
    assert!(
        ms.body
            .contains(r#""topics":["activity","stats","tunnels"]"#),
        "{}",
        ms.body
    );
    assert!(vs.until("event: hello", 5).await);
    assert!(
        vs.body.contains(r#""topics":["stats","tunnels"]"#),
        "{}",
        vs.body
    );

    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    assert!(vs.until(r#""kind":"opened""#, 5).await, "{}", vs.body);
    assert!(ms.until(r#""kind":"opened""#, 5).await, "{}", ms.body);
    assert!(ms.body.contains(r#""owner":"alice""#));
    assert_eq!(
        status(&http_get(e.http, &format!("app.{DOMAIN}"), "/live").await),
        200
    );
    assert!(ms.until("event: request", 5).await, "{}", ms.body);
    assert!(ms.body.contains(r#""path":"/live""#));
    // The same traffic never reaches the viewer, and no address leaks to the member.
    vs.pull(Duration::from_millis(1500)).await;
    assert!(
        !vs.body.contains("event: request") && !vs.body.contains("/live"),
        "{}",
        vs.body
    );
    assert!(!ms.body.contains("client_ip"));
    // Kick shows up on the tunnel topic of both.
    let admin = e.plant("local:boss", "admin");
    let r = call(
        &e,
        "POST",
        &format!("/tunnels/app.{DOMAIN}/kick"),
        &admin,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert!(vs.until(r#""kind":"kicked""#, 5).await, "{}", vs.body);
    assert!(vs.until(r#""kind":"closed""#, 5).await, "{}", vs.body);
}

#[tokio::test]
async fn revoked_sessions_and_roles_close_the_stream() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let gone = e.plant("local:gone", "member");
    let demoted = e.plant("local:demoted", "viewer");
    let mut a = stream(&e, Some(&gone), "").await;
    let mut b = stream(&e, Some(&demoted), "?topics=stats").await;
    assert!(a.until("event: stats", 5).await && b.until("event: stats", 5).await);
    let store = Store::open(&e.state_dir()).unwrap();
    let conn = store.writer_connection().unwrap();
    conn.execute(
        "DELETE FROM admin_sessions WHERE identity = 'local:gone'",
        [],
    )
    .unwrap();
    assert!(a.ends(6).await, "stream must end after the session is gone");
    assert!(
        a.body.contains("event: bye") && a.body.contains("session"),
        "{}",
        a.body
    );
    // The map change takes the dashboard permission away: nothing left to stream.
    conn.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('role_perms', ?1)",
        [json!({"member": [], "viewer": ["view_tunnels"]}).to_string()],
    )
    .unwrap();
    assert!(
        b.ends(6).await,
        "stream must end when its topic is no longer permitted"
    );
    // And a new one is refused outright.
    assert_eq!(
        stream(&e, Some(&demoted), "").await.status,
        200,
        "tunnels topic remains"
    );
    assert_eq!(
        stream(&e, Some(&demoted), "?topics=stats").await.status,
        403
    );
}

#[tokio::test]
async fn stream_refuses_and_closes_sessions_that_must_change_the_password() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let temp = e.plant("local:temp", "admin");
    let live = e.plant("local:live", "admin");
    let store = Store::open(&e.state_dir()).unwrap();
    let conn = store.writer_connection().unwrap();
    conn.execute(
        "UPDATE admin_sessions SET must_change = 1 WHERE identity = 'local:temp'",
        [],
    )
    .unwrap();
    let r = stream(&e, Some(&temp), "").await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.contains("password_change_required"), "{}", r.body);
    // A stream already open is closed once the flag appears.
    let mut s = stream(&e, Some(&live), "").await;
    assert_eq!(s.status, 200);
    assert!(s.until("event: stats", 5).await);
    conn.execute(
        "UPDATE admin_sessions SET must_change = 1 WHERE identity = 'local:live'",
        [],
    )
    .unwrap();
    assert!(
        s.ends(6).await,
        "stream must end when a password change is forced"
    );
}

#[tokio::test]
async fn pending_badge_poll_does_not_touch_the_session() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:poller", "admin");
    let store = Store::open(&e.state_dir()).unwrap();
    let conn = store.writer_connection().unwrap();
    let old = now_ms() - 300_000;
    let seen = |c: &rusqlite::Connection| -> i64 {
        c.query_row(
            "SELECT last_seen_at FROM admin_sessions WHERE identity = 'local:poller'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    conn.execute(
        "UPDATE admin_sessions SET last_seen_at = ?1 WHERE identity = 'local:poller'",
        [old],
    )
    .unwrap();
    let h = |extra: bool| {
        let mut h = vec![("Cookie", format!("{SESSION}={}", admin.sid))];
        if extra {
            h.push(("X-Bridgex-No-Touch", "1".to_owned()));
        }
        h
    };
    let r = raw_call(
        &e,
        "GET",
        "/admin/api/users?status=pending&limit=200",
        &h(true),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(
        seen(&conn),
        old,
        "the badge poll must not extend the session"
    );
    // The header is honored only for the pending-count read.
    let r = raw_call(&e, "GET", "/admin/api/users?limit=5", &h(true), None).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert!(seen(&conn) > old, "other reads still touch");
    conn.execute(
        "UPDATE admin_sessions SET last_seen_at = ?1 WHERE identity = 'local:poller'",
        [old],
    )
    .unwrap();
    let r = raw_call(
        &e,
        "GET",
        "/admin/api/users?status=pending&limit=200",
        &h(false),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(seen(&conn) > old, "a normal read touches");
}

#[tokio::test]
async fn stream_client_cap_returns_503_and_frees_slots() {
    let e = env(|c| c.admin.sse_max_clients = 2).await;
    let viewer = e.plant("local:v", "viewer");
    let a = stream(&e, Some(&viewer), "").await;
    let b = stream(&e, Some(&viewer), "").await;
    assert_eq!((a.status, b.status), (200, 200));
    let c = stream(&e, Some(&viewer), "").await;
    assert_eq!(c.status, 503, "{}", c.head);
    assert!(c.body.contains("too_many_streams"));
    assert_eq!(c.header("retry-after").as_deref(), Some("5"));
    drop(a);
    wait_for("slot freed", || async {
        let s = stream(&e, Some(&viewer), "").await;
        s.status == 200
    })
    .await;
}

#[tokio::test]
async fn shutdown_does_not_wait_for_open_streams() {
    let e = env(|c| c.admin.sse_tick_secs = 60).await;
    let viewer = e.plant("local:v", "viewer");
    let mut st = stream(&e, Some(&viewer), "").await;
    assert!(st.until("event: hello", 5).await);
    let started = Instant::now();
    e.shutdown.cancel();
    assert!(st.ends(4).await, "stream must end promptly on shutdown");
    assert!(st.body.contains("event: bye"), "{}", st.body);
    let join = e.join.lock().unwrap().take().unwrap();
    tokio::time::timeout(Duration::from_secs(8), join)
        .await
        .expect("server stop must not hang on a stream")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(9));
}

// ------------------------------------------------------------------ no secrets

#[tokio::test]
async fn new_responses_never_carry_secrets() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let boss = e.plant("local:boss", "admin");
    e.sessions("alice", 3, true);
    e.minute(cur_min() - 1, 60, 30);
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("app"), TOKEN).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    let mut st = stream(&e, Some(&boss), "").await;
    assert!(st.until("event: anomaly", 6).await, "{}", st.body);
    e.bodies
        .lock()
        .unwrap()
        .push(("stream".to_owned(), st.body.clone()));
    for p in [
        "/stats/overview?range=1h",
        "/stats/overview?range=30d",
        "/tunnels/history?limit=200",
        "/system",
        "/anomalies",
        "/roles",
        "/rules",
    ] {
        assert_eq!(get(&e, p, &boss).await.status, 200, "{p}");
    }
    let state = e.state_dir().to_string_lossy().into_owned();
    let bodies = e.bodies.lock().unwrap().clone();
    assert!(bodies.len() >= 8);
    for (what, body) in &bodies {
        for needle in [
            TOKEN,
            BOOT_PW,
            "$argon2",
            boss.sid.as_str(),
            boss.csrf.as_str(),
            state.as_str(),
            "198.51.100.7",
        ] {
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
                    "client_ip"
                ]
                .contains(&k.as_str()),
                "{what} exposes key {k}"
            );
        }
    }
}

// ------------------------------------------------------------------ role permission edits

#[tokio::test]
async fn role_permissions_are_edited_by_admins_only_and_audited() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let member = e.plant("local:m", "member");
    let viewer = e.plant("local:v", "viewer");
    // Viewers cannot reach it; a member holding manage_users still cannot (admin only).
    let r = call(
        &e,
        "PUT",
        "/roles/viewer",
        &viewer,
        Some(json!({"permissions": []})),
    )
    .await;
    assert_eq!(r.code(), "forbidden");
    e.grant_member(&["view_dashboard", "manage_users"]);
    refused(
        &e,
        "PUT",
        "/roles/viewer",
        &member,
        Some(json!({"permissions": ["view_dashboard"]})),
        403,
        "protected",
    )
    .await;
    // The admin role is immutable; pause is admin only; junk is refused; nothing is written.
    for (role, body, want, code) in [
        ("admin", json!({"permissions": []}), 403, "protected"),
        (
            "member",
            json!({"permissions": ["pause"]}),
            400,
            "validation",
        ),
        ("member", json!({"permissions": ["fly"]}), 400, "validation"),
        ("member", json!({"permissions": "kick"}), 400, "bad_request"),
        (
            "member",
            json!({"permissions": [], "x": 1}),
            400,
            "bad_request",
        ),
        ("member", json!({}), 400, "bad_request"),
        ("owner", json!({"permissions": []}), 404, "not_found"),
    ] {
        refused(
            &e,
            "PUT",
            &format!("/roles/{role}"),
            &admin,
            Some(body),
            want,
            code,
        )
        .await;
    }
    // CSRF and Origin are enforced like every other write.
    let r = raw_call(
        &e,
        "PUT",
        "/admin/api/roles/member",
        &[
            ("Cookie", format!("{SESSION}={}", admin.sid)),
            ("Origin", ORIGIN.to_owned()),
            ("Content-Type", "application/json".to_owned()),
        ],
        Some(r#"{"permissions":["kick"]}"#),
    )
    .await;
    assert_eq!((r.status, r.code()), (403, "csrf"), "{}", r.raw);

    // A real change: one audit row with {from,to}; it takes effect at once; duplicates collapse.
    let r = mutate(
        &e,
        "PUT",
        "/roles/member",
        &admin,
        Some(json!({"permissions": ["view_dashboard", "kick", "kick"]})),
        200,
        1,
    )
    .await;
    assert_eq!(r.json["permissions"], json!(["view_dashboard", "kick"]));
    assert_eq!(r.json["changed"], true);
    let d: String = e
        .sql(|c| {
            c.query_row(
                "SELECT details || '|' || target FROM audit_log WHERE action = 'role.permission'",
                [],
                |r| r.get(0),
            )
        })
        .await;
    assert!(
        d.contains("\"from\"") && d.contains("\"to\"") && d.ends_with("role:member"),
        "{d}"
    );
    assert_eq!(
        get(&e, "/tunnels", &member).await.code(),
        "forbidden",
        "view_tunnels is gone"
    );
    assert_eq!(get(&e, "/system", &member).await.status, 200);
    let r = get(&e, "/roles", &admin).await;
    let m = r.json["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["role"] == "member")
        .unwrap()
        .clone();
    assert_eq!(m["permissions"], json!(["view_dashboard", "kick"]));
    // Same set again: accepted, nothing written.
    let r = mutate(
        &e,
        "PUT",
        "/roles/member",
        &admin,
        Some(json!({"permissions": ["kick", "view_dashboard"]})),
        200,
        0,
    )
    .await;
    assert_eq!(r.json["changed"], false);
    // An admin can empty a role, but is never locked out themselves.
    mutate(
        &e,
        "PUT",
        "/roles/viewer",
        &admin,
        Some(json!({"permissions": []})),
        200,
        1,
    )
    .await;
    assert_eq!(get(&e, "/system", &viewer).await.code(), "forbidden");
    assert_eq!(get(&e, "/roles", &admin).await.status, 200);
    assert_eq!(
        get(&e, "/roles", &admin).await.json["roles"][0]["permissions"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
}

// ------------------------------------------------------------------ abuse rules

fn rule_body(name: &str) -> Value {
    json!({"name": name, "metric": "requests_per_min", "threshold": 600, "window_secs": 60,
           "action": "flag"})
}

#[tokio::test]
async fn rules_crud_is_permissioned_csrf_protected_and_audited() {
    let e = env(|_| {}).await;
    let admin = e.plant("local:boss", "admin");
    let member = e.plant("local:m", "member");
    e.grant_member(&["view_dashboard", "manage_setup"]);

    // CSRF is required for writes.
    let r = raw_call(
        &e,
        "POST",
        "/admin/api/rules",
        &[
            ("Cookie", format!("{SESSION}={}", admin.sid)),
            ("Origin", ORIGIN.to_owned()),
            ("Content-Type", "application/json".to_owned()),
        ],
        Some(&rule_body("x").to_string()),
    )
    .await;
    assert_eq!((r.status, r.code()), (403, "csrf"), "{}", r.raw);

    let r = mutate(
        &e,
        "POST",
        "/rules",
        &admin,
        Some(rule_body("mine")),
        201,
        1,
    )
    .await;
    let id = r.json["id"].as_i64().unwrap();
    assert_eq!(
        (r.json["enabled"].clone(), r.json["name"].clone()),
        (json!(false), json!("mine"))
    );
    let (action, actor, target): (String, String, String) = e
        .sql(|c| {
            c.query_row(
                "SELECT action, actor, target FROM audit_log WHERE action = 'rule.create'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
        .await;
    assert_eq!(
        (action.as_str(), actor.as_str(), target.as_str()),
        ("rule.create", "admin:local:boss", "rule:mine")
    );
    refused(
        &e,
        "POST",
        "/rules",
        &admin,
        Some(rule_body("mine")),
        409,
        "conflict",
    )
    .await;

    // Validation: each of these is refused and writes nothing.
    let with = |k: &str, v: Value| {
        let mut b = rule_body("other");
        b[k] = v;
        b
    };
    for (body, why) in [
        (
            with("action", json!("block_ip")),
            "block_ip needs the per-ip metric",
        ),
        (
            with("metric", json!("auth_failures_per_ip_10m")),
            "ok metric",
        ),
        (with("threshold", json!(0)), "threshold"),
        (with("window_secs", json!(5)), "window"),
        (with("metric", json!("nope")), "metric"),
        (with("action", json!("shutdown")), "action"),
        (with("name", json!("Bad Name")), "name"),
        (with("action_secs", json!(600)), "flag has no duration"),
        (with("min_volume", json!(-1)), "volume"),
        (with("extra", json!(1)), "unknown field"),
    ] {
        if why == "ok metric" {
            continue;
        }
        let r = call(&e, "POST", "/rules", &admin, Some(body)).await;
        assert_eq!(r.status, 400, "{why}: {}", r.raw);
    }
    let r = call(
        &e,
        "POST",
        "/rules",
        &admin,
        Some(
            json!({"name": "ratio", "metric": "error_5xx_ratio", "threshold": 1.5,
                    "window_secs": 60, "action": "flag"}),
        ),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.raw);

    // A member holding manage_setup may manage rules; a member without it may not.
    mutate(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &member,
        Some(json!({"enabled": true})),
        200,
        1,
    )
    .await;
    e.grant_member(&["view_dashboard"]);
    refused(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &member,
        Some(json!({"enabled": false})),
        403,
        "forbidden",
    )
    .await;
    let r = get(&e, "/rules", &member).await;
    assert_eq!(r.code(), "forbidden");

    // PATCH changes only what is given, audits {from,to}, and a no-op writes nothing.
    let r = mutate(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &admin,
        Some(json!({"threshold": 900.5, "action": "suspend_user", "action_secs": 300})),
        200,
        1,
    )
    .await;
    assert_eq!(
        (r.json["threshold"].clone(), r.json["action"].clone()),
        (json!(900.5), json!("suspend_user"))
    );
    assert_eq!(r.json["enabled"], true, "untouched field kept");
    mutate(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &admin,
        Some(json!({"threshold": 900.5})),
        200,
        0,
    )
    .await;
    let r = mutate(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &admin,
        Some(json!({"action": "flag", "action_secs": null})),
        200,
        1,
    )
    .await;
    assert!(r.json["action_secs"].is_null());
    refused(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &admin,
        Some(json!({})),
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &admin,
        Some(json!({"action": "block_ip"})),
        400,
        "validation",
    )
    .await;
    refused(
        &e,
        "PATCH",
        "/rules/999999",
        &admin,
        Some(json!({"enabled": true})),
        404,
        "not_found",
    )
    .await;
    refused(
        &e,
        "PATCH",
        "/rules/abc",
        &admin,
        Some(json!({"enabled": true})),
        400,
        "validation",
    )
    .await;
    // PUT replaces: every field is required.
    refused(
        &e,
        "PUT",
        &format!("/rules/{id}"),
        &admin,
        Some(rule_body("mine")),
        400,
        "validation",
    )
    .await;
    let mut full = rule_body("renamed");
    full["enabled"] = json!(false);
    full["min_volume"] = json!(5);
    full["action_secs"] = Value::Null;
    let r = mutate(
        &e,
        "PUT",
        &format!("/rules/{id}"),
        &admin,
        Some(full),
        200,
        1,
    )
    .await;
    assert_eq!(
        (r.json["name"].clone(), r.json["min_volume"].clone()),
        (json!("renamed"), json!(5))
    );
    let (d, t): (String, String) = e
        .sql(|c| {
            c.query_row(
                "SELECT details, target FROM audit_log WHERE action = 'rule.update' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .await;
    assert!(
        d.contains("\"from\"")
            && d.contains("mine")
            && d.contains("renamed")
            && t == "rule:renamed",
        "{d} {t}"
    );

    // Delete.
    mutate(&e, "DELETE", &format!("/rules/{id}"), &admin, None, 200, 1).await;
    refused(
        &e,
        "DELETE",
        &format!("/rules/{id}"),
        &admin,
        None,
        404,
        "not_found",
    )
    .await;
    let r = get(&e, "/rules", &admin).await;
    assert!(r.json["abuse_rules"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["name"] != "renamed"));
}

fn hit_rows<'a>(e: &'a Env, action: &'static str) -> impl std::future::Future<Output = i64> + 'a {
    e.sql(move |c| {
        c.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND actor LIKE 'system:rule:%'",
            [action],
            |r| r.get(0),
        )
    })
}

async fn make_rule(e: &Env, who: &Sess, body: Value) -> i64 {
    let r = call(e, "POST", "/rules", who, Some(body)).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    r.json["id"].as_i64().unwrap()
}

fn busy(e: &Env, user: &str, requests: i64) {
    e.put(
        "usage_minute",
        &Row {
            slot: cur_min(),
            user,
            host: "h.test.local",
            requests,
            s5xx: 0,
            s4xx: 0,
            bytes: (0, 0),
        },
    );
}

async fn status_of(e: &Env, user: &'static str) -> (String, Option<i64>) {
    e.sql(move |c| {
        c.query_row(
            "SELECT status, suspended_until FROM users WHERE user_key = ?1",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    })
    .await
}

#[tokio::test]
async fn abuse_rule_suspends_kicks_audits_streams_and_is_idempotent() {
    let e = env(|c| c.admin.sse_tick_secs = 1).await;
    let boss = e.plant("local:boss", "admin");
    e.add_user(
        "github:busy",
        UserStatus::Active,
        bridgex_server::Role::Viewer,
    )
    .await;
    e.add_user(
        "github:root",
        UserStatus::Active,
        bridgex_server::Role::Admin,
    )
    .await;
    let tok = e
        .server
        .access()
        .unwrap()
        .create_token("admin:test", "github:busy", "laptop")
        .await
        .unwrap();
    let backend = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("busy"), &tok.plaintext).await.unwrap();
    let _fwd = forward_loop(c, o, backend);
    assert_eq!(e.server.registry().list().len(), 1);

    busy(&e, "github:busy", 1200);
    busy(&e, "github:root", 1200);
    let mut body = rule_body("rpm-suspend");
    body["action"] = json!("suspend_user");
    body["action_secs"] = json!(3600);
    let id = make_rule(&e, &boss, body).await;
    let now = now_ms();

    // Disabled by default: nothing happens.
    assert!(e.server.evaluate_abuse_rules(now).await.unwrap().is_empty());
    assert_eq!(status_of(&e, "github:busy").await.0, "active");

    let mut st = stream(&e, Some(&boss), "?topics=stats").await;
    assert!(st.until("event: hello", 5).await, "{}", st.body);
    let r = call(
        &e,
        "PATCH",
        &format!("/rules/{id}"),
        &boss,
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.raw);

    let hits = e.server.evaluate_abuse_rules(now).await.unwrap();
    let mut by: Vec<_> = hits
        .iter()
        .map(|h| (h.subject.as_str(), h.outcome))
        .collect();
    by.sort_unstable();
    // The admin is flagged, never suspended.
    assert_eq!(
        by,
        [("github:busy", "suspended"), ("github:root", "flagged")]
    );
    let (s, until) = status_of(&e, "github:busy").await;
    assert_eq!(s, "suspended");
    let until = until.unwrap();
    assert!((until - (now + 3_600_000)).abs() < 5, "{until}");
    assert_eq!(status_of(&e, "github:root").await.0, "active");
    wait_for("tunnel kick", || async {
        e.server.registry().list().is_empty()
    })
    .await;
    let (actor, target): (String, String) = e
        .sql(|c| {
            c.query_row(
                "SELECT actor, target FROM audit_log WHERE action = 'user.suspend'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .await;
    assert_eq!(
        (actor.as_str(), target.as_str()),
        ("system:rule:rpm-suspend", "user:github:busy")
    );
    assert_eq!(hit_rows(&e, "rule.flag").await, 1);
    assert!(st.until("event: rule", 5).await, "{}", st.body);
    assert!(
        st.body.contains("github:busy") && st.body.contains("suspended"),
        "{}",
        st.body
    );
    // A suspended user cannot open a tunnel while it lasts.
    assert!(open(e.control, Some("again"), &tok.plaintext)
        .await
        .is_err());

    // Idempotent: nothing repeats while the user is suspended and the flag is cooling down.
    assert!(e
        .server
        .evaluate_abuse_rules(now + 1000)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(hit_rows(&e, "user.suspend").await, 1);
    assert_eq!(hit_rows(&e, "rule.flag").await, 1);

    // The listing carries the recent hits.
    let r = get(&e, "/rules", &boss).await;
    let hits = r.json["abuse_recent_hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2, "{}", r.raw);
    assert!(hits
        .iter()
        .any(|h| h["action"] == "user.suspend" && h["rule"] == "rpm-suspend"));

    // The suspension runs out by itself.
    let store = Store::open(&e.state_dir()).unwrap();
    store
        .writer_connection()
        .unwrap()
        .execute(
            "UPDATE users SET suspended_until = 1 WHERE user_key = 'github:busy'",
            [],
        )
        .unwrap();
    e.server.access().unwrap().reload().await.unwrap();
    assert!(open(e.control, Some("again"), &tok.plaintext).await.is_ok());
}

#[tokio::test]
async fn abuse_rules_flag_once_per_cooldown_and_block_ips_with_expiry() {
    let e = env(|_| {}).await;
    let boss = e.plant("local:boss", "admin");
    e.add_user(
        "github:noisy",
        UserStatus::Active,
        bridgex_server::Role::Viewer,
    )
    .await;
    busy(&e, "github:noisy", 1200);
    let mut flag = rule_body("flagger");
    flag["enabled"] = json!(true);
    make_rule(&e, &boss, flag).await;
    let now = now_ms();
    let hits = e.server.evaluate_abuse_rules(now).await.unwrap();
    assert_eq!(
        (hits.len(), hits[0].outcome, hits[0].action),
        (1, "flagged", "flag")
    );
    assert!((hits[0].value - 1200.0).abs() < 1e-6, "{}", hits[0].value);
    assert!(
        e.server
            .evaluate_abuse_rules(now + 60_000)
            .await
            .unwrap()
            .is_empty(),
        "cooldown"
    );
    assert_eq!(
        e.server
            .evaluate_abuse_rules(now + 11 * 60_000)
            .await
            .unwrap()
            .len(),
        0,
        "no data left in that window"
    );
    assert_eq!(hit_rows(&e, "rule.flag").await, 1);
    assert_eq!(
        status_of(&e, "github:noisy").await.0,
        "active",
        "flag changes nothing"
    );

    // 5xx ratio and the volume floor.
    e.put(
        "usage_minute",
        &Row {
            slot: cur_min(),
            user: "github:flaky",
            host: "h.test.local",
            requests: 40,
            s5xx: 40,
            s4xx: 0,
            bytes: (0, 0),
        },
    );
    let mut ratio = json!({"name": "ratio", "metric": "error_5xx_ratio", "threshold": 0.5,
                           "window_secs": 60, "min_volume": 50, "action": "flag", "enabled": true});
    let rid = make_rule(&e, &boss, ratio.clone()).await;
    assert!(e
        .server
        .evaluate_abuse_rules(now)
        .await
        .unwrap()
        .iter()
        .all(|h| h.rule != "ratio"));
    ratio["min_volume"] = json!(40);
    let r = call(
        &e,
        "PATCH",
        &format!("/rules/{rid}"),
        &boss,
        Some(json!({"min_volume": 40})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let hits = e.server.evaluate_abuse_rules(now).await.unwrap();
    assert!(
        hits.iter()
            .any(|h| h.rule == "ratio" && h.subject == "github:flaky"),
        "{hits:?}"
    );

    // block_ip: failed console sign-ins from one prefix; loopback is never blocked.
    e.audit_rows("login_failed", "198.51.100.0", 5);
    e.audit_rows("login_failed", "127.0.0.0", 5);
    let r = call(
        &e,
        "POST",
        "/rules",
        &boss,
        Some(json!({"name": "brute", "metric": "auth_failures_per_ip_10m", "threshold": 5,
                    "window_secs": 600, "action": "block_ip", "action_secs": 3600, "enabled": true})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.raw);
    let now = now_ms();
    let hits: Vec<_> = e
        .server
        .evaluate_abuse_rules(now)
        .await
        .unwrap()
        .into_iter()
        .filter(|h| h.rule == "brute")
        .collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(
        (hits[0].subject.as_str(), hits[0].outcome),
        ("198.51.100.0", "blocked")
    );
    let (cidr, scope, by, exp): (String, String, String, Option<i64>) = e
        .sql(|c| {
            c.query_row(
                "SELECT cidr, scope, created_by, expires_at FROM ip_blocks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
        })
        .await;
    assert_eq!(
        (cidr.as_str(), scope.as_str(), by.as_str()),
        ("198.51.100.0/24", "public", "system:rule:brute")
    );
    assert!((exp.unwrap() - (now + 3_600_000)).abs() < 5);
    let access = e.server.access().unwrap();
    assert!(access.ip_blocked(
        "198.51.100.77".parse().unwrap(),
        bridgex_server::store::users::BlockScope::Public
    ));
    assert!(!access.ip_blocked(
        "127.0.0.5".parse().unwrap(),
        bridgex_server::store::users::BlockScope::Public
    ));
    // Idempotent while the block stands.
    assert!(e
        .server
        .evaluate_abuse_rules(now + 1000)
        .await
        .unwrap()
        .iter()
        .all(|h| h.rule != "brute"));
    assert_eq!(hit_rows(&e, "ip.block").await, 1);
}
