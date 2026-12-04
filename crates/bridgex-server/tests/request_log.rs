//! Request log, tunnel sessions and rollups written by the hot path (phase A3).

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bridgex_server::config::IpMode;
use bridgex_server::store::truncate_ip;
use bridgex_server::Config;
use common::*;
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct Rig {
    s: TestServer,
    dir: tempfile::TempDir,
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join("state").join("bridgex.db")
}

fn state(c: &mut Config, dir: &Path) {
    c.state = Some(
        toml::from_str(&format!(
            "dir = {:?}\nwriter_flush_ms = 20",
            dir.join("state")
        ))
        .unwrap(),
    );
    c.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
}

async fn rig(tweak: impl FnOnce(&mut Config)) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_owned();
    let s = spawn_server(|c| {
        state(c, &d);
        tweak(c);
    })
    .await;
    Rig { s, dir }
}

impl Rig {
    fn db(&self) -> Connection {
        Connection::open(db_path(self.dir.path())).unwrap()
    }

    /// Polls until `sql` (a COUNT) reaches `n`.
    async fn wait_count(&self, sql: &str, n: i64) {
        let db = self.db();
        for _ in 0..200 {
            if db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for {sql} >= {n}");
    }

    async fn stop(self) -> tempfile::TempDir {
        self.s.shutdown.cancel();
        timeout(T, self.s.join).await.unwrap().unwrap();
        self.dir
    }
}

struct Row {
    kind: String,
    user_key: Option<String>,
    tunnel_id: Option<String>,
    host: String,
    client_ip: String,
    method: Option<String>,
    path: Option<String>,
    status: Option<i64>,
    outcome: String,
    bytes_in: i64,
    bytes_out: i64,
    ttfb_ms: Option<i64>,
    user_agent: Option<String>,
}

fn rows(db: &Connection) -> Vec<Row> {
    db.prepare(
        "SELECT kind,user_key,tunnel_id,host,client_ip,method,path,status,outcome,bytes_in,\
         bytes_out,ttfb_ms,user_agent FROM request_log ORDER BY id",
    )
    .unwrap()
    .query_map([], |r| {
        Ok(Row {
            kind: r.get(0)?,
            user_key: r.get(1)?,
            tunnel_id: r.get(2)?,
            host: r.get(3)?,
            client_ip: r.get(4)?,
            method: r.get(5)?,
            path: r.get(6)?,
            status: r.get(7)?,
            outcome: r.get(8)?,
            bytes_in: r.get(9)?,
            bytes_out: r.get(10)?,
            ttfb_ms: r.get(11)?,
            user_agent: r.get(12)?,
        })
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

async fn http_tunnel(s: &TestServer) -> (Opened, tokio::task::JoinHandle<()>) {
    let backend = spawn_http_hello().await;
    let (c, o) = open(s.control, Some("app"), TOKEN).await.unwrap();
    let h = forward_loop(c, o.clone(), backend);
    (o, h)
}

#[tokio::test]
async fn http_request_row_has_ip_method_path_status_bytes_and_ttfb() {
    let r = rig(|_| {}).await;
    let (o, _h) = http_tunnel(&r.s).await;
    let req = format!(
        "GET /hello/world?token=s3cr3t HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8\r\n\
         X-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n",
        o.hostname
    );
    let resp = raw_request(r.s.http, &[req.as_bytes()]).await;
    assert_eq!(status(&resp), 200, "{resp}");
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let rs = rows(&r.db());
    assert_eq!(rs.len(), 1);
    let w = &rs[0];
    assert_eq!(w.kind, "http");
    assert_eq!(w.user_key.as_deref(), Some("alice"));
    assert_eq!(w.tunnel_id.as_deref(), Some(o.tunnel_id.as_str()));
    assert_eq!(w.host, o.hostname);
    assert_eq!(w.client_ip, "198.51.100.0", "truncated by default");
    assert_eq!(w.method.as_deref(), Some("GET"));
    assert_eq!(w.path.as_deref(), Some("/hello/world"));
    assert_eq!(w.status, Some(200));
    assert_eq!(w.outcome, "paired");
    assert!(w.bytes_in >= req.len() as i64, "{}", w.bytes_in);
    assert!(w.bytes_out >= 17, "{}", w.bytes_out);
    assert!(w.ttfb_ms.is_some());
    assert_eq!(w.user_agent.as_deref(), Some("curl/8"));
    // The tunnel session row exists and the rollup survives a clean shutdown.
    r.wait_count("SELECT COUNT(*) FROM tunnel_sessions", 1)
        .await;
    let dir = r.stop().await;
    let db = Connection::open(db_path(dir.path())).unwrap();
    let (reqs, s2xx): (i64, i64) = db
        .query_row(
            "SELECT SUM(requests), SUM(s2xx) FROM usage_minute",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((reqs, s2xx), (1, 1));
    let (closed, reason, conns): (Option<i64>, Option<String>, i64) = db
        .query_row(
            "SELECT closed_at, close_reason, conns FROM tunnel_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(closed.is_some());
    assert_eq!(reason.as_deref(), Some("shutdown"));
    assert_eq!(conns, 1);
}

#[tokio::test]
async fn ip_mode_full_none_and_log_paths() {
    for (mode, want) in [
        (IpMode::Full, "198.51.100.77"),
        (IpMode::None, ""),
        (IpMode::Truncated, "198.51.100.0"),
    ] {
        let r = rig(|c| {
            c.request_log.ip_mode = mode;
            c.request_log.log_paths = false;
        })
        .await;
        let (o, _h) = http_tunnel(&r.s).await;
        let req = format!(
            "GET /api/v1/secret-id-42 HTTP/1.1\r\nHost: {}\r\nX-Forwarded-For: 198.51.100.77\r\n\
             Connection: close\r\n\r\n",
            o.hostname
        );
        raw_request(r.s.http, &[req.as_bytes()]).await;
        r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
        r.wait_count("SELECT COUNT(*) FROM tunnel_sessions", 1)
            .await;
        let db = r.db();
        let w = &rows(&db)[0];
        assert_eq!(w.client_ip, want, "{mode:?}");
        assert_eq!(w.path.as_deref(), Some("/api/…"));
        let sess: Option<String> = db
            .query_row("SELECT client_ip FROM tunnel_sessions", [], |r| r.get(0))
            .unwrap();
        match mode {
            IpMode::None => assert_eq!(sess, None),
            IpMode::Full => assert_eq!(sess.as_deref(), Some("127.0.0.1")),
            IpMode::Truncated => assert_eq!(sess.as_deref(), Some("127.0.0.0")),
        }
    }
}

#[tokio::test]
async fn every_persisted_ip_is_truncate_ip_output() {
    let r = rig(|_| {}).await;
    let (o, _h) = http_tunnel(&r.s).await;
    for xff in ["203.0.113.9", "2001:db8:aaaa:bbbb::5", "::ffff:192.0.2.200"] {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n",
            o.hostname
        );
        raw_request(r.s.http, &[req.as_bytes()]).await;
    }
    r.wait_count("SELECT COUNT(*) FROM request_log", 3).await;
    r.wait_count("SELECT COUNT(*) FROM tunnel_sessions", 1)
        .await;
    let db = r.db();
    let mut ips: Vec<String> = rows(&db).into_iter().map(|w| w.client_ip).collect();
    ips.extend(
        db.prepare("SELECT client_ip FROM tunnel_sessions")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap),
    );
    assert_eq!(ips.len(), 4);
    for ip in ips {
        let parsed = ip.parse().unwrap();
        assert_eq!(truncate_ip(parsed, IpMode::Truncated), Some(ip));
    }
}

#[tokio::test]
async fn unknown_host_is_logged_as_not_found() {
    let r = rig(|_| {}).await;
    let resp = http_get(r.s.http, &format!("nope.{DOMAIN}"), "/x?y=1").await;
    assert_eq!(status(&resp), 404);
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let w = &rows(&r.db())[0];
    assert_eq!((w.outcome.as_str(), w.status), ("not_found", Some(404)));
    assert_eq!(w.user_key, None);
    assert_eq!(w.tunnel_id, None);
    assert_eq!(w.host, format!("nope.{DOMAIN}"));
    assert_eq!(w.path.as_deref(), Some("/x"));
    assert_eq!(w.client_ip, "127.0.0.0");
}

#[tokio::test]
async fn per_ip_cap_is_logged_as_limited() {
    let r = rig(|c| c.limits.conns_per_ip_per_tunnel = 1).await;
    // Backend accepts and never answers: the first request holds the only slot.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut keep = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            keep.push(s);
        }
    });
    let (c, o) = open(r.s.control, Some("app"), TOKEN).await.unwrap();
    let _h = forward_loop(c, o.clone(), addr);
    let mut first = TcpStream::connect(r.s.http).await.unwrap();
    first
        .write_all(format!("GET /slow HTTP/1.1\r\nHost: {}\r\n\r\n", o.hostname).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resp = http_get(r.s.http, &o.hostname, "/second").await;
    assert_eq!(status(&resp), 429, "{resp}");
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let w = &rows(&r.db())[0];
    assert_eq!((w.outcome.as_str(), w.status), ("limited", Some(429)));
    assert_eq!(w.path.as_deref(), Some("/second"));
    assert_eq!(w.user_key.as_deref(), Some("alice"));
    drop(first);
}

#[tokio::test]
async fn unpaired_request_times_out_as_504() {
    let r = rig(|c| c.limits.pending_timeout_secs = 1).await;
    // Tunnel open, but the client never opens data connections.
    let (_c, o) = open(r.s.control, Some("app"), TOKEN).await.unwrap();
    let resp = http_get(r.s.http, &o.hostname, "/late").await;
    assert_eq!(status(&resp), 504, "{resp}");
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let w = &rows(&r.db())[0];
    assert_eq!((w.outcome.as_str(), w.status), ("timeout", Some(504)));
    assert_eq!(w.bytes_out, 0);
}

#[tokio::test]
async fn websocket_upgrade_is_logged_as_ws() {
    let r = rig(|_| {}).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                          Connection: Upgrade\r\n\r\n",
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
        }
    });
    let (c, o) = open(r.s.control, Some("app"), TOKEN).await.unwrap();
    let _h = forward_loop(c, o.clone(), addr);
    let req = format!(
        "GET /socket HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        o.hostname
    );
    let resp = raw_request(r.s.http, &[req.as_bytes()]).await;
    assert_eq!(status(&resp), 101, "{resp}");
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let w = &rows(&r.db())[0];
    assert_eq!((w.kind.as_str(), w.status), ("ws", Some(101)));
    assert_eq!(w.outcome, "paired");
}

#[tokio::test]
async fn tcp_tunnel_is_logged_without_method_or_path() {
    let r = rig(|_| {}).await;
    let echo = spawn_echo().await;
    let (c, o) = open_tcp(r.s.control, TOKEN).await.unwrap();
    let _h = forward_loop(c, o.clone(), echo);
    let port = o.public_port.unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"ping-bytes").await.unwrap();
    let mut buf = [0u8; 10];
    timeout(T, s.read_exact(&mut buf)).await.unwrap().unwrap();
    drop(s);
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    let w = &rows(&r.db())[0];
    assert_eq!(w.kind, "tcp");
    assert_eq!(w.host, format!("tcp:{port}"));
    assert_eq!((&w.method, &w.path, w.status), (&None, &None, None));
    assert_eq!((w.bytes_in, w.bytes_out), (10, 10));
    assert_eq!(w.outcome, "paired");
    let proto: String = r
        .db()
        .query_row("SELECT protocol FROM tunnel_sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(proto, "tcp");
}

#[tokio::test]
async fn closed_tunnel_session_records_reason_and_totals() {
    let r = rig(|_| {}).await;
    let backend = spawn_http_hello().await;
    let (c, o) = open(r.s.control, Some("app"), TOKEN).await.unwrap();
    let h = forward_loop(c, o.clone(), backend);
    http_get(r.s.http, &o.hostname, "/a").await;
    r.wait_count("SELECT COUNT(*) FROM request_log", 1).await;
    // Dropping the client's control socket ends the tunnel.
    h.abort();
    r.wait_count(
        "SELECT COUNT(*) FROM tunnel_sessions WHERE closed_at IS NOT NULL",
        1,
    )
    .await;
    let (reason, conns, out): (String, i64, i64) = r
        .db()
        .query_row(
            "SELECT close_reason, conns, bytes_out FROM tunnel_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(reason == "dead" || reason == "client", "{reason}");
    assert_eq!(conns, 1);
    assert!(out > 0);
}

#[tokio::test]
async fn secrets_never_reach_the_database_files() {
    let r = rig(|_| {}).await;
    let (o, _h) = http_tunnel(&r.s).await;
    let req = format!(
        "POST /login?token=s3cr3t HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer s3cr3t\r\n\
         Cookie: sid=s3cr3t\r\nContent-Length: 6\r\nConnection: close\r\n\r\ns3cr3t",
        o.hostname
    );
    let resp = raw_request(r.s.http, &[req.as_bytes()]).await;
    assert_eq!(status(&resp), 200, "{resp}");
    // Also an unknown host and a non-existent path carrying the same secrets.
    raw_request(
        r.s.http,
        &[
            b"GET /x?token=s3cr3t HTTP/1.1\r\nHost: zz.test.local\r\nCookie: sid=s3cr3t\r\n\
            Authorization: Bearer s3cr3t\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;
    r.wait_count("SELECT COUNT(*) FROM request_log", 2).await;
    let base = db_path(r.dir.path());
    let files = |base: &Path| {
        ["", "-wal", "-shm"]
            .map(|sfx| {
                let mut p = base.as_os_str().to_owned();
                p.push(sfx);
                std::fs::read(PathBuf::from(p)).unwrap_or_default()
            })
            .to_vec()
    };
    let contains = |hay: &[u8]| hay.windows(6).any(|w| w == b"s3cr3t");
    // Live: most data is still in the WAL.
    let live = files(&base);
    assert!(live.iter().any(|f| !f.is_empty()));
    assert!(live.iter().all(|f| !contains(f)), "secret in live files");
    // The path column proves the row was written, without the query.
    let paths: Vec<_> = rows(&r.db()).into_iter().filter_map(|w| w.path).collect();
    assert_eq!(paths, ["/login", "/x"]);
    // After shutdown (checkpoint).
    let dir = r.stop().await;
    let after = files(&db_path(dir.path()));
    assert!(after[0].len() > 4096);
    assert!(after.iter().all(|f| !contains(f)), "secret in closed files");
}

#[tokio::test]
async fn sampling_and_disabled_log_never_touch_rollups() {
    for (enabled, rate, want_rows) in [(true, 0.0, 0), (false, 1.0, 0), (true, 0.5, 5)] {
        let r = rig(|c| {
            c.request_log.enabled = enabled;
            c.request_log.sample_rate = rate;
        })
        .await;
        let (o, _h) = http_tunnel(&r.s).await;
        for _ in 0..10 {
            http_get(r.s.http, &o.hostname, "/s").await;
        }
        r.wait_count("SELECT COUNT(*) FROM tunnel_sessions", 1)
            .await;
        let dir = r.stop().await;
        let db = Connection::open(db_path(dir.path())).unwrap();
        let n: i64 = db
            .query_row("SELECT COUNT(*) FROM request_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, want_rows, "enabled={enabled} rate={rate}");
        let total: i64 = db
            .query_row("SELECT SUM(requests) FROM usage_minute", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 10, "rollups are complete");
    }
}
