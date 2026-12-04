//! Registration gate (ADMIN_PLAN A5): pending/approve/reject, auto-approve, quotas, reserved
//! names, blocks (tunnel kick), IP blocks, panel tokens and the tokens.toml fallback.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridgex_proto::{ErrorCode, ServerMsg};
use bridgex_server::config::RegistrationMode;
use bridgex_server::store::users::{BlockScope, LimitsPatch, UserStatus};
use bridgex_server::store::Store;
use bridgex_server::Role;
use bridgex_server::{
    Authenticator, ChainAuth, Config, GithubAuth, GithubOptions, RunningServer, TokenFileAuth,
};
use common::{http_get, open, spawn_http_hello, status, DOMAIN};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const FILE_TOKEN: &str = "file-token-not-secret";
const ADMIN: &str = "admin:local:root";

/// Mock GitHub: bearer `tok-<login>` is that login, everything else 401.
async fn mock_github() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let bearer = head.lines().find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("authorization: bearer ")
                        .map(str::to_owned)
                });
                let (status, body) = match (path.as_str(), bearer) {
                    ("/user", Some(t)) if t.starts_with("tok-") => {
                        (200, format!("{{\"login\":\"{}\"}}", &t[4..]))
                    }
                    ("/user/orgs?per_page=100", Some(_)) => (200, "[]".to_owned()),
                    _ => (401, "{}".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

struct Env {
    dir: tempfile::TempDir,
    server: Arc<RunningServer>,
    shutdown: CancellationToken,
    control: SocketAddr,
    http: SocketAddr,
}

impl Env {
    fn state_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("state")
    }

    fn access(&self) -> &Arc<bridgex_server::gate::Access> {
        self.server.access().unwrap()
    }

    async fn sql<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> T {
        let store = Store::open(&self.state_dir()).unwrap();
        store.read(move |c| f(c).map_err(Into::into)).await.unwrap()
    }

    async fn wait_status(&self, user_key: &str, want: &str) {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let uk = user_key.to_owned();
            let got: Option<String> = self
                .sql(move |c| {
                    c.query_row("SELECT status FROM users WHERE user_key=?1", [uk], |r| {
                        r.get(0)
                    })
                    .map(Some)
                    .or_else(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        e => Err(e),
                    })
                })
                .await;
            if got.as_deref() == Some(want) {
                return;
            }
            assert!(
                Instant::now() < end,
                "{user_key}: wanted {want}, have {got:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn count(&self, sql: &'static str) -> i64 {
        self.sql(move |c| c.query_row(sql, [], |r| r.get(0))).await
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.shutdown.cancel();
        // Let the dir cleanup succeed even after the unwritable-dir test.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(self.state_dir(), std::fs::Permissions::from_mode(0o700));
        }
    }
}

async fn env(mode: RegistrationMode, allowed: &[&str], tweak: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let base = mock_github().await;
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
    cfg.github.enabled = true;
    cfg.github.api_base = base.clone();
    cfg.registration.mode = mode;
    cfg.github.allowed_users = allowed.iter().map(|s| (*s).to_owned()).collect();
    cfg.github.allow_any_user = mode == RegistrationMode::AllowList && allowed.is_empty();
    tweak(&mut cfg);
    let gh = GithubAuth::new(GithubOptions {
        api_base: base,
        allowed_users: allowed.iter().map(|s| (*s).to_owned()).collect(),
        allowed_orgs: Default::default(),
        allow_any_user: mode == RegistrationMode::AllowList && allowed.is_empty(),
        cache_ttl: Duration::from_secs(60),
        negative_ttl: Duration::ZERO,
        request_timeout: Duration::from_secs(2),
        max_cache_entries: 100,
        outbound_per_min: 0,
    })
    .unwrap()
    .with_identity_mode(mode == RegistrationMode::Approval);
    let hash = hex::encode(Sha256::digest(FILE_TOKEN.as_bytes()));
    let file = TokenFileAuth::from_toml_str(&format!(
        "[[user]]\nid = \"filey\"\ntoken_sha256 = \"{hash}\"\n"
    ))
    .unwrap();
    let auth: Arc<dyn Authenticator> = Arc::new(ChainAuth::new(vec![Arc::new(file), Arc::new(gh)]));
    let shutdown = CancellationToken::new();
    let server = bridgex_server::start(cfg, auth, shutdown.clone())
        .await
        .unwrap();
    let (control, http) = (server.control_addr, server.http_addr);
    let server = Arc::new(server);
    let s2 = Arc::clone(&server);
    tokio::spawn(async move { s2.wait().await });
    Env {
        dir,
        server,
        shutdown,
        control,
        http,
    }
}

async fn approval(allowed: &[&str]) -> Env {
    env(RegistrationMode::Approval, allowed, |_| {}).await
}

fn denied(r: Result<(common::Client, common::Opened), (ErrorCode, String)>) -> (ErrorCode, String) {
    match r {
        Err(e) => e,
        Ok(_) => panic!("expected the open to be refused"),
    }
}

#[tokio::test]
async fn unknown_github_user_is_pending_then_approved_then_can_open() {
    let e = approval(&[]).await;
    let (code, msg) = denied(open(e.control, None, "github:tok-newbie").await);
    assert_eq!(code, ErrorCode::Unauthorized);
    assert_eq!(msg, "account pending approval; ask the server admin");
    e.wait_status("github:newbie", "pending").await;
    // A retry storm records one audit row only.
    for _ in 0..3 {
        denied(open(e.control, None, "github:tok-newbie").await);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action='registration.pending'")
            .await,
        1
    );
    e.access().approve(ADMIN, "github:newbie").await.unwrap();
    let (_c, o) = open(e.control, Some("newbie-app"), "github:tok-newbie")
        .await
        .unwrap();
    assert_eq!(o.hostname, format!("newbie-app.{DOMAIN}"));
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action='user.approve'")
            .await,
        1
    );
    // Garbage tokens still say invalid, never pending.
    let (_, m) = denied(open(e.control, None, "github:bad").await);
    assert_eq!(m, "invalid token");
}

#[tokio::test]
async fn rejected_stays_refused_until_reconsidered_and_approved() {
    let e = approval(&[]).await;
    denied(open(e.control, None, "github:tok-rex").await);
    e.wait_status("github:rex", "pending").await;
    e.access()
        .reject(ADMIN, "github:rex", Some("spam"))
        .await
        .unwrap();
    let (code, msg) = denied(open(e.control, None, "github:tok-rex").await);
    assert_eq!(
        (code, msg.as_str()),
        (
            ErrorCode::Unauthorized,
            "account pending approval; ask the server admin"
        )
    );
    e.access().reconsider(ADMIN, "github:rex").await.unwrap();
    e.access().approve(ADMIN, "github:rex").await.unwrap();
    open(e.control, None, "github:tok-rex").await.unwrap();
}

#[tokio::test]
async fn allow_listed_github_user_is_auto_approved() {
    let e = approval(&["vip"]).await;
    open(e.control, None, "github:tok-vip").await.unwrap();
    e.wait_status("github:vip", "active").await;
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action='registration.auto_approved'")
            .await,
        1
    );
    denied(open(e.control, None, "github:tok-other").await);
    e.wait_status("github:other", "pending").await;
}

#[tokio::test]
async fn allow_list_mode_behaves_like_before() {
    // allow_any_user in allow_list mode: unknown identities open tunnels, no rows, no audit.
    let e = env(RegistrationMode::AllowList, &[], |_| {}).await;
    open(e.control, None, "github:tok-anyone").await.unwrap();
    open(e.control, None, FILE_TOKEN).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        e.count("SELECT COUNT(*) FROM users WHERE provider='github'")
            .await,
        0
    );
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'registration.%' AND target LIKE 'user:github:%'")
            .await,
        0
    );
    // A restricted list still refuses with a plain invalid token.
    let e = env(RegistrationMode::AllowList, &["only"], |_| {}).await;
    open(e.control, None, "github:tok-only").await.unwrap();
    let (_, m) = denied(open(e.control, None, "github:tok-nope").await);
    assert_eq!(m, "invalid token");
}

#[tokio::test]
async fn block_kicks_live_tunnels_and_refuses_new_auth() {
    let e = approval(&["vip"]).await;
    let local = spawn_http_hello().await;
    let (mut c, o) = open(e.control, Some("kickme"), "github:tok-vip")
        .await
        .unwrap();
    e.wait_status("github:vip", "active").await;
    let host = o.hostname.clone();
    assert_eq!(e.server.registry().list().len(), 1);
    let _ = local;
    let t0 = Instant::now();
    let kicked = e
        .access()
        .block_user(ADMIN, "github:vip", Some("abuse"))
        .await
        .unwrap();
    assert_eq!(kicked, 1);
    let msg = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match common::recv(&mut c.reader).await {
                ServerMsg::Shutdown { reason, .. } => return reason,
                _ => continue,
            }
        }
    })
    .await
    .expect("client told within 1 s");
    assert_eq!(msg, "account blocked");
    loop {
        if status(&http_get(e.http, &host, "/").await) == 404 {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(1), "host still routed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(e.server.registry().list().len(), 0);
    let (code, m) = denied(open(e.control, None, "github:tok-vip").await);
    assert_eq!(
        (code, m.as_str()),
        (ErrorCode::Unauthorized, "account blocked")
    );
    // Writer records the close as kicked.
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let n = e
            .count("SELECT COUNT(*) FROM tunnel_sessions WHERE close_reason='kicked'")
            .await;
        if n == 1 {
            break;
        }
        assert!(Instant::now() < end, "no kicked session row");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    e.access().unblock_user(ADMIN, "github:vip").await.unwrap();
    open(e.control, None, "github:tok-vip").await.unwrap();
}

#[tokio::test]
async fn admin_kick_by_id_ends_one_tunnel() {
    let e = approval(&["vip"]).await;
    let (mut c, o) = open(e.control, None, "github:tok-vip").await.unwrap();
    assert!(e.server.registry().get(&o.tunnel_id).is_some());
    assert!(e.server.registry().kick(&o.tunnel_id, "tidying"));
    let reason = loop {
        if let ServerMsg::Shutdown { reason, .. } = common::recv(&mut c.reader).await {
            break reason;
        }
    };
    assert_eq!(reason, "tidying");
}

#[tokio::test]
async fn reserved_names_are_enforced_per_owner() {
    let e = approval(&["bob", "eve"]).await;
    open(e.control, None, "github:tok-bob").await.unwrap();
    open(e.control, None, "github:tok-eve").await.unwrap();
    e.wait_status("github:bob", "active").await;
    e.wait_status("github:eve", "active").await;
    e.access()
        .add_reserved(ADMIN, "payments", "github:bob")
        .await
        .unwrap();
    let (code, _) = denied(open(e.control, Some("payments"), "github:tok-eve").await);
    assert_eq!(code, ErrorCode::SubdomainTaken);
    let (_c, o) = open(e.control, Some("payments"), "github:tok-bob")
        .await
        .unwrap();
    assert_eq!(o.hostname, format!("payments.{DOMAIN}"));
    // Built-in reserved words can never be reserved or claimed.
    assert!(e
        .access()
        .add_reserved(ADMIN, "www", "github:bob")
        .await
        .is_err());
    let (code, _) = denied(open(e.control, Some("www"), "github:tok-bob").await);
    assert_eq!(code, ErrorCode::SubdomainInvalid);
    // reserved_only: only own names.
    e.access()
        .set_limits(
            ADMIN,
            "github:eve",
            LimitsPatch {
                reserved_only: true,
                ..LimitsPatch::default()
            },
        )
        .await
        .unwrap();
    let (code, _) = denied(open(e.control, Some("free-name"), "github:tok-eve").await);
    assert_eq!(code, ErrorCode::SubdomainTaken);
    e.access()
        .add_reserved(ADMIN, "eves-app", "github:eve")
        .await
        .unwrap();
    open(e.control, Some("eves-app"), "github:tok-eve")
        .await
        .unwrap();
    // Random names are refused for reserved_only users.
    let (code, _) = denied(open(e.control, None, "github:tok-eve").await);
    assert_eq!(code, ErrorCode::SubdomainTaken);
    assert!(e.access().remove_reserved(ADMIN, "payments").await.unwrap());
}

#[tokio::test]
async fn per_user_quotas_apply() {
    let e = approval(&["quota", "other"]).await;
    open(e.control, None, "github:tok-quota").await.unwrap();
    e.wait_status("github:quota", "active").await;
    e.access()
        .set_limits(
            ADMIN,
            "github:quota",
            LimitsPatch {
                max_tunnels: Some(1),
                requests_per_min: Some(2),
                ..LimitsPatch::default()
            },
        )
        .await
        .unwrap();
    let local = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("q-one"), "github:tok-quota")
        .await
        .unwrap();
    let (code, _) = denied(open(e.control, Some("q-two"), "github:tok-quota").await);
    assert_eq!(code, ErrorCode::TunnelLimit);
    // Another user is not affected by quota's cap (server default is 3).
    let _a = open(e.control, None, "github:tok-other").await.unwrap();
    let _b = open(e.control, None, "github:tok-other").await.unwrap();
    let _fwd = common::forward_loop(c, o.clone(), local);
    let host = o.hostname;
    assert_eq!(status(&http_get(e.http, &host, "/a").await), 200);
    assert_eq!(status(&http_get(e.http, &host, "/b").await), 200);
    let third = http_get(e.http, &host, "/c").await;
    assert_eq!(status(&third), 429);
    assert!(third.contains("Retry-After: "), "{third}");
}

#[tokio::test]
async fn default_cap_blocks_second_tunnel() {
    let e = env(RegistrationMode::Approval, &["lim"], |c| {
        c.registration.default_max_tunnels = 1;
    })
    .await;
    let _first = open(e.control, None, "github:tok-lim").await.unwrap();
    e.wait_status("github:lim", "active").await;
    // The snapshot learns the row after the first call; the second sees the cap.
    e.access().reload().await.unwrap();
    let (code, _) = denied(open(e.control, None, "github:tok-lim").await);
    assert_eq!(code, ErrorCode::TunnelLimit);
}

#[tokio::test]
async fn ip_blocks_cover_http_tcp_and_control() {
    let e = approval(&["vip"]).await;
    let local = spawn_http_hello().await;
    let (c, o) = open(e.control, Some("ipb"), "github:tok-vip")
        .await
        .unwrap();
    let _fwd = common::forward_loop(c, o.clone(), local);
    let host = o.hostname.clone();
    assert_eq!(status(&http_get(e.http, &host, "/").await), 200);
    // Public scope: HTTP dropped, control still fine.
    let id = e
        .access()
        .add_ip_block(ADMIN, "127.0.0.0/8", BlockScope::Public, Some("test"), None)
        .await
        .unwrap();
    assert_eq!(status(&http_get(e.http, &host, "/").await), 0);
    open(e.control, None, "github:tok-vip").await.unwrap();
    assert!(e.access().remove_ip_block(ADMIN, id).await.unwrap());
    assert_eq!(status(&http_get(e.http, &host, "/").await), 200);
    // Control scope: the control port hangs up; HTTP unaffected.
    let id = e
        .access()
        .add_ip_block(ADMIN, "127.0.0.1", BlockScope::Control, None, None)
        .await
        .unwrap();
    assert_eq!(status(&http_get(e.http, &host, "/").await), 200);
    e.access().remove_ip_block(ADMIN, id).await.unwrap();
    // Expired blocks do nothing.
    e.access()
        .add_ip_block(ADMIN, "127.0.0.1", BlockScope::All, None, Some(1))
        .await
        .unwrap();
    assert_eq!(status(&http_get(e.http, &host, "/").await), 200);
    open(e.control, None, "github:tok-vip").await.unwrap();
}

#[tokio::test]
async fn ip_block_drops_public_tcp_visitors() {
    let e = approval(&["vip"]).await;
    let echo = common::spawn_echo().await;
    let (c, o) = common::open_tcp(e.control, "github:tok-vip").await.unwrap();
    let port = o.public_port.unwrap();
    let _fwd = common::forward_loop(c, o, echo);
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b, b"ping");
    e.access()
        .add_ip_block(ADMIN, "127.0.0.1/32", BlockScope::Public, None, None)
        .await
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let _ = s.write_all(b"ping").await;
    let mut b = [0u8; 4];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
        .await
        .unwrap();
    assert!(
        matches!(r, Ok(0) | Err(_)),
        "blocked visitor must get nothing: {r:?}"
    );
}

#[tokio::test]
async fn control_scope_block_refuses_the_control_connection() {
    let e = approval(&["vip"]).await;
    e.access()
        .add_ip_block(ADMIN, "127.0.0.1/32", BlockScope::Control, None, None)
        .await
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(e.control).await.unwrap();
    let mut b = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b))
        .await
        .unwrap();
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
}

#[tokio::test]
async fn tokens_toml_user_works_with_db_present_and_unwritable() {
    for mode in [RegistrationMode::Approval, RegistrationMode::AllowList] {
        let e = env(mode, &[], |_| {}).await;
        open(e.control, None, FILE_TOKEN).await.unwrap();
        e.wait_status("filey", "active").await;
        assert_eq!(
            e.count("SELECT COUNT(*) FROM users WHERE user_key='filey' AND source='file'")
                .await,
            1
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let e = approval(&[]).await;
        let st = e.state_dir();
        let db = st.join("bridgex.db");
        std::fs::set_permissions(&st, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o400)).unwrap();
        for _ in 0..3 {
            let (_c, o) = open(e.control, None, FILE_TOKEN).await.unwrap();
            assert!(o.hostname.ends_with(DOMAIN));
        }
        // A new GitHub identity cannot be recorded; it is still refused, not crashed.
        let (_, m) = denied(open(e.control, None, "github:tok-late").await);
        assert_eq!(m, "account pending approval; ask the server admin");
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test]
async fn blocked_file_user_is_refused_but_tokens_toml_is_untouched() {
    let e = approval(&[]).await;
    open(e.control, None, FILE_TOKEN).await.unwrap();
    e.wait_status("filey", "active").await;
    e.access().block_user(ADMIN, "filey", None).await.unwrap();
    let (_, m) = denied(open(e.control, None, FILE_TOKEN).await);
    assert_eq!(m, "account blocked");
    e.access().unblock_user(ADMIN, "filey").await.unwrap();
    open(e.control, None, FILE_TOKEN).await.unwrap();
}

#[tokio::test]
async fn panel_token_create_use_revoke_and_never_stored() {
    let e = approval(&[]).await;
    e.access()
        .create_user(ADMIN, "token:ci", UserStatus::Active, Role::Viewer)
        .await
        .unwrap();
    let t = e
        .access()
        .create_token(ADMIN, "token:ci", "deploy")
        .await
        .unwrap();
    assert!(t.plaintext.starts_with("bx_"));
    let (_c, o) = open(e.control, None, &t.plaintext).await.unwrap();
    assert!(o.hostname.ends_with(DOMAIN));
    // Near-miss tokens fail.
    let mut wrong = t.plaintext.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == '0' { '1' } else { '0' });
    denied(open(e.control, None, &wrong).await);
    // Plaintext appears nowhere in the database files or audit rows.
    drop(_c);
    for f in std::fs::read_dir(e.state_dir()).unwrap() {
        let p = f.unwrap().path();
        if p.is_file() {
            let bytes = std::fs::read(&p).unwrap();
            let needle = t.plaintext.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "token plaintext found in {}",
                p.display()
            );
        }
    }
    let hash = Sha256::digest(t.plaintext.as_bytes()).to_vec();
    assert_eq!(
        e.sql(move |c| c.query_row(
            "SELECT COUNT(*) FROM api_tokens WHERE token_sha256 = ?1",
            [hash],
            |r| r.get::<_, i64>(0)
        ))
        .await,
        1
    );
    // Blocking the owner stops the token; unblocking restores it; revoking ends it for good.
    e.access()
        .block_user(ADMIN, "token:ci", None)
        .await
        .unwrap();
    let (_, m) = denied(open(e.control, None, &t.plaintext).await);
    assert_eq!(m, "account blocked");
    e.access().unblock_user(ADMIN, "token:ci").await.unwrap();
    open(e.control, None, &t.plaintext).await.unwrap();
    assert!(e.access().revoke_token(ADMIN, t.id).await.unwrap());
    let (_, m) = denied(open(e.control, None, &t.plaintext).await);
    assert_eq!(m, "invalid token");
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action IN ('token.create','token.revoke')")
            .await,
        2
    );
}

#[tokio::test]
async fn concurrent_approve_and_block_converge() {
    let e = approval(&[]).await;
    denied(open(e.control, None, "github:tok-race").await);
    e.wait_status("github:race", "pending").await;
    let mut tasks = Vec::new();
    for i in 0..12 {
        let a = Arc::clone(e.access());
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                a.approve(ADMIN, "github:race").await.is_ok()
            } else {
                a.block_user(ADMIN, "github:race", None).await.is_ok()
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    e.wait_status("github:race", "blocked").await;
    let (_, m) = denied(open(e.control, None, "github:tok-race").await);
    assert_eq!(m, "account blocked");
    assert_eq!(
        e.count("SELECT COUNT(*) FROM audit_log WHERE action='user.block'")
            .await,
        1
    );
}
