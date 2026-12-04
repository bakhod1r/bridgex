//! GitHub authenticator against a mock `api.github.com` (no live calls).

mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bridgex_server::auth::AuthError;
use bridgex_server::{
    Authenticator, ChainAuth, GithubAuth, GithubOptions, ReloadableTokenAuth, TokenFileAuth,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Reply {
    status: u16,
    body: String,
    delay: Duration,
}

impl Reply {
    fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_owned(),
            delay: Duration::ZERO,
        }
    }
}

type Handler = dyn Fn(&str, Option<&str>) -> Reply + Send + Sync;

struct Mock {
    base: String,
    user_hits: Arc<AtomicUsize>,
    org_hits: Arc<AtomicUsize>,
}

/// Minimal HTTP/1.1 server: one request per connection, handler gets (path, bearer token).
async fn spawn_mock(handler: Arc<Handler>) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let user_hits = Arc::new(AtomicUsize::new(0));
    let org_hits = Arc::new(AtomicUsize::new(0));
    let (u, o) = (Arc::clone(&user_hits), Arc::clone(&org_hits));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (handler, u, o) = (Arc::clone(&handler), Arc::clone(&u), Arc::clone(&o));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let bearer = head
                    .lines()
                    .find_map(|l| l.strip_prefix("authorization: Bearer "))
                    .or_else(|| {
                        head.lines()
                            .find_map(|l| l.strip_prefix("Authorization: Bearer "))
                    })
                    .map(str::to_owned);
                if path.starts_with("/user/orgs") {
                    o.fetch_add(1, Ordering::SeqCst);
                } else if path.starts_with("/user") {
                    u.fetch_add(1, Ordering::SeqCst);
                }
                let r = handler(&path, bearer.as_deref());
                tokio::time::sleep(r.delay).await;
                let resp = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    r.status,
                    r.body.len(),
                    r.body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Mock {
        base: format!("http://{addr}"),
        user_hits,
        org_hits,
    }
}

/// tok-alice -> alice (org acme), tok-bob -> bob (no orgs), anything else -> 401.
fn standard_handler() -> Arc<Handler> {
    Arc::new(|path, bearer| match (path, bearer) {
        ("/user", Some("tok-alice")) => Reply::json(200, r#"{"login":"Alice","id":1}"#),
        ("/user", Some("tok-bob")) => Reply::json(200, r#"{"login":"bob"}"#),
        ("/user/orgs?per_page=100", Some("tok-alice")) => {
            Reply::json(200, r#"[{"login":"Other"},{"login":"ACME"}]"#)
        }
        ("/user/orgs?per_page=100", Some("tok-bob")) => Reply::json(200, "[]"),
        _ => Reply::json(401, r#"{"message":"Bad credentials"}"#),
    })
}

fn opts(base: &str) -> GithubOptions {
    GithubOptions {
        api_base: base.to_owned(),
        allowed_users: HashSet::new(),
        allowed_orgs: HashSet::new(),
        allow_any_user: false,
        cache_ttl: Duration::from_secs(60),
        negative_ttl: Duration::from_secs(60),
        request_timeout: Duration::from_secs(2),
        max_cache_entries: 100,
        outbound_per_min: 0,
    }
}

fn set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
async fn allowed_user_is_accepted_and_cached() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_users = set(&["alice"]);
    let auth = GithubAuth::new(o).unwrap();

    let id = auth.verify("github:tok-alice").await.unwrap();
    assert_eq!(id.as_str(), "github:alice");
    assert_eq!(auth.verify("github:tok-alice").await.unwrap(), id);
    assert_eq!(
        mock.user_hits.load(Ordering::SeqCst),
        1,
        "second call cached"
    );
    assert_eq!(mock.org_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cache_expires_after_ttl() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_users = set(&["alice"]);
    o.cache_ttl = Duration::from_millis(150);
    let auth = GithubAuth::new(o).unwrap();

    auth.verify("github:tok-alice").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    auth.verify("github:tok-alice").await.unwrap();
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bad_token_rejected_and_negatively_cached() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();

    for _ in 0..3 {
        assert!(matches!(
            auth.verify("github:nope").await,
            Err(AuthError::InvalidToken)
        ));
    }
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn user_allow_list_enforced() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_users = set(&["alice"]);
    let auth = GithubAuth::new(o).unwrap();
    assert!(matches!(
        auth.verify("github:tok-bob").await,
        Err(AuthError::InvalidToken)
    ));
    // No allowed_orgs configured: never asks for org membership.
    assert_eq!(mock.org_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn org_membership_allows_and_denies() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_orgs = set(&["acme"]);
    let auth = GithubAuth::new(o).unwrap();
    assert_eq!(
        auth.verify("github:tok-alice").await.unwrap().as_str(),
        "github:alice"
    );
    assert!(matches!(
        auth.verify("github:tok-bob").await,
        Err(AuthError::InvalidToken)
    ));
}

#[tokio::test]
async fn allow_any_user_accepts_valid_accounts_only() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    assert_eq!(
        auth.verify("github:tok-bob").await.unwrap().as_str(),
        "github:bob"
    );
    assert!(auth.verify("github:other").await.is_err());
}

#[tokio::test]
async fn upstream_errors_are_backend_failures_and_not_cached() {
    let mock = spawn_mock(Arc::new(|_, _| Reply::json(503, "{}"))).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            auth.verify("github:tok").await,
            Err(AuthError::Backend(_))
        ));
    }
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn malformed_json_is_backend_failure() {
    let mock = spawn_mock(Arc::new(|_, _| Reply::json(200, "<html>"))).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    assert!(matches!(
        auth.verify("github:tok").await,
        Err(AuthError::Backend(_))
    ));
}

#[tokio::test]
async fn slow_upstream_times_out() {
    let mock = spawn_mock(Arc::new(|_, _| Reply {
        status: 200,
        body: r#"{"login":"alice"}"#.into(),
        delay: Duration::from_secs(5),
    }))
    .await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    o.request_timeout = Duration::from_millis(200);
    let auth = GithubAuth::new(o).unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(
        auth.verify("github:tok").await,
        Err(AuthError::Backend(_))
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn unprefixed_or_hostile_tokens_never_hit_the_network() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    for t in [
        "tok-alice",
        "github:",
        "github:bad token",
        "github:tok\r\nX-Evil: 1",
        &format!("github:{}", "a".repeat(300)),
    ] {
        assert!(
            matches!(auth.verify(t).await, Err(AuthError::InvalidToken)),
            "{t:?}"
        );
    }
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let mock = spawn_mock(Arc::new(|_, _| Reply::json(302, "{}"))).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    assert!(matches!(
        auth.verify("github:tok").await,
        Err(AuthError::Backend(_))
    ));
}

#[tokio::test]
async fn chain_prefers_token_file_then_github() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_users = set(&["alice"]);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tokens.toml");
    let h = hex::encode(Sha256::digest(b"file-secret"));
    std::fs::write(
        &path,
        format!("[[user]]\nid=\"carol\"\ntoken_sha256=\"{h}\"\n"),
    )
    .unwrap();
    let file: Arc<dyn Authenticator> = ReloadableTokenAuth::load(&path).unwrap();
    let chain = ChainAuth::new(vec![file, Arc::new(GithubAuth::new(o).unwrap())]);

    assert_eq!(chain.verify("file-secret").await.unwrap().as_str(), "carol");
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        chain.verify("github:tok-alice").await.unwrap().as_str(),
        "github:alice"
    );
    assert!(matches!(
        chain.verify("garbage").await,
        Err(AuthError::InvalidToken)
    ));
}

#[tokio::test]
async fn chain_reports_backend_failure_when_nobody_accepts() {
    let mock = spawn_mock(Arc::new(|_, _| Reply::json(500, "{}"))).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let file: Arc<dyn Authenticator> = Arc::new(TokenFileAuth::from_toml_str("").unwrap());
    let chain = ChainAuth::new(vec![file, Arc::new(GithubAuth::new(o).unwrap())]);
    assert!(matches!(
        chain.verify("github:x").await,
        Err(AuthError::Backend(_))
    ));
}

#[tokio::test]
async fn tunnel_opens_with_github_token_and_rejects_bad_one() {
    use bridgex_proto::ErrorCode;
    use tokio_util::sync::CancellationToken;

    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allowed_users = set(&["alice"]);
    let file: Arc<dyn Authenticator> = Arc::new(TokenFileAuth::from_toml_str("").unwrap());
    let auth = Arc::new(ChainAuth::new(vec![
        file,
        Arc::new(GithubAuth::new(o).unwrap()),
    ]));

    let mut cfg = bridgex_server::Config::new(common::DOMAIN, "unused.toml");
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.private_port_range = [0, 0];
    cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
    cfg.public_tcp_port_range = [0, 0];
    let stop = CancellationToken::new();
    let server = bridgex_server::start(cfg, auth, stop.clone())
        .await
        .unwrap();

    let (_client, opened) = common::open(server.control_addr, Some("gh1"), "github:tok-alice")
        .await
        .unwrap();
    assert_eq!(opened.hostname, "gh1.test.local");
    let err = common::open(server.control_addr, Some("gh2"), "github:tok-bob")
        .await
        .err()
        .unwrap();
    assert_eq!(err.0, ErrorCode::Unauthorized);
    stop.cancel();
}

#[tokio::test]
async fn config_conversion_trims_lowercases_and_strips_trailing_slash() {
    let mock = spawn_mock(standard_handler()).await;
    let cfg = bridgex_server::config::GithubConfig {
        enabled: true,
        allowed_users: vec!["  ALICE ".into()],
        allowed_orgs: vec!["Acme".into()],
        allow_any_user: false,
        cache_ttl_secs: 5,
        negative_cache_secs: 1,
        request_timeout_secs: 2,
        api_base: format!("{}///", mock.base),
    };
    let o = GithubOptions::from(&cfg);
    assert_eq!(o.api_base, mock.base);
    assert_eq!(o.allowed_users, set(&["alice"]));
    assert_eq!(o.allowed_orgs, set(&["acme"]));
    assert_eq!(o.cache_ttl, Duration::from_secs(5));
    assert_eq!(o.negative_ttl, Duration::from_secs(1));
    assert_eq!(o.request_timeout, Duration::from_secs(2));
    let auth = GithubAuth::from_config(&cfg).unwrap();
    assert_eq!(
        auth.verify("github:tok-alice").await.unwrap().as_str(),
        "github:alice"
    );
}

#[tokio::test]
async fn full_cache_skips_insertion_until_entries_expire() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    o.max_cache_entries = 1;
    o.cache_ttl = Duration::from_millis(150);
    o.negative_ttl = Duration::from_millis(150);
    let auth = GithubAuth::new(o).unwrap();

    assert!(auth.verify("github:tok-alice").await.is_ok());
    assert!(auth.verify("github:tok-alice").await.is_ok());
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 1, "alice cached");

    // The single slot is taken by a live entry: bob is verified but not cached.
    assert!(auth.verify("github:tok-bob").await.is_ok());
    assert!(auth.verify("github:tok-bob").await.is_ok());
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 3, "bob not cached");

    // After alice's entry expires the slot is reclaimed and bob gets cached.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(auth.verify("github:tok-bob").await.is_ok());
    assert!(auth.verify("github:tok-bob").await.is_ok());
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 4, "bob cached now");
}

#[tokio::test]
async fn zero_ttl_disables_caching() {
    let mock = spawn_mock(standard_handler()).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    o.cache_ttl = Duration::ZERO;
    o.negative_ttl = Duration::ZERO;
    let auth = GithubAuth::new(o).unwrap();
    for _ in 0..2 {
        assert!(auth.verify("github:tok-alice").await.is_ok());
        assert!(auth.verify("github:nope").await.is_err());
    }
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn invalid_login_from_github_is_a_backend_failure() {
    for login in ["../etc", "", "a b", &"x".repeat(100)] {
        let body = format!(r#"{{"login":"{login}"}}"#);
        let mock = spawn_mock(Arc::new(move |_, _| Reply::json(200, &body))).await;
        let mut o = opts(&mock.base);
        o.allow_any_user = true;
        let auth = GithubAuth::new(o).unwrap();
        assert!(
            matches!(auth.verify("github:tok").await, Err(AuthError::Backend(_))),
            "login {login:?} must not be accepted"
        );
    }
}

#[tokio::test]
async fn org_lookup_denied_or_failing_never_grants_access() {
    // 403 on /user/orgs (token lacks read:org): denied, not an error.
    let mock = spawn_mock(Arc::new(|path, _| {
        if path.starts_with("/user/orgs") {
            Reply::json(403, "{}")
        } else {
            Reply::json(200, r#"{"login":"alice"}"#)
        }
    }))
    .await;
    let mut o = opts(&mock.base);
    o.allowed_orgs = set(&["acme"]);
    let auth = GithubAuth::new(o).unwrap();
    assert!(matches!(
        auth.verify("github:tok").await,
        Err(AuthError::InvalidToken)
    ));

    // 500 on /user/orgs: backend failure, and nothing is cached as a rejection.
    let mock = spawn_mock(Arc::new(|path, _| {
        if path.starts_with("/user/orgs") {
            Reply::json(500, "{}")
        } else {
            Reply::json(200, r#"{"login":"alice"}"#)
        }
    }))
    .await;
    let mut o = opts(&mock.base);
    o.allowed_orgs = set(&["acme"]);
    let auth = GithubAuth::new(o).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            auth.verify("github:tok").await,
            Err(AuthError::Backend(_))
        ));
    }
    assert_eq!(mock.user_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn oversized_response_body_is_refused() {
    let big = format!(
        r#"{{"login":"alice","pad":"{}"}}"#,
        "a".repeat(2 * 1024 * 1024)
    );
    let mock = spawn_mock(Arc::new(move |_, _| Reply::json(200, &big))).await;
    let mut o = opts(&mock.base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    let err = auth.verify("github:tok").await.unwrap_err();
    assert!(
        matches!(&err, AuthError::Backend(m) if m.contains("too large")),
        "{err:?}"
    );
}

#[tokio::test]
async fn unreachable_github_is_backend_failure_without_leaking_token() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let mut o = opts(&base);
    o.allow_any_user = true;
    let auth = GithubAuth::new(o).unwrap();
    let err = auth.verify("github:supersecret").await.unwrap_err();
    assert!(matches!(&err, AuthError::Backend(_)), "{err:?}");
    assert!(!err.to_string().contains("supersecret"), "{err}");
}

#[tokio::test]
async fn reload_lists_applies_new_allow_list_and_drops_cached_verdicts() {
    let mock = spawn_mock(standard_handler()).await;
    let mut cfg = bridgex_server::config::GithubConfig {
        enabled: true,
        allowed_users: vec!["alice".into()],
        api_base: mock.base.clone(),
        ..Default::default()
    };
    let auth = GithubAuth::from_config(&cfg).unwrap();
    assert_eq!(
        auth.verify("github:tok-alice").await.unwrap().as_str(),
        "github:alice"
    );
    cfg.allowed_users = vec!["someone-else".into()];
    auth.reload_lists(&cfg);
    // The cached positive verdict is gone and the new list denies alice.
    assert!(matches!(
        auth.verify("github:tok-alice").await,
        Err(AuthError::InvalidToken)
    ));
}

#[tokio::test]
async fn reload_github_lists_reads_the_config_file() {
    let mock = spawn_mock(standard_handler()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.toml");
    let write = |users: &str| {
        std::fs::write(
            &path,
            format!(
                "domain = \"x.test\"\ntokens_file = \"t.toml\"\ncontrol_addr = \"127.0.0.1:4321\"\n\
                 [github]\nenabled = true\nallowed_users = [{users}]\napi_base = \"{}\"\n",
                mock.base
            ),
        )
        .unwrap();
    };
    write("\"alice\"");
    let cfg = bridgex_server::Config::load(&path).unwrap();
    let auth = GithubAuth::from_config(&cfg.github).unwrap();
    assert!(auth.verify("github:tok-alice").await.is_ok());
    write("\"bob\"");
    bridgex_server::reload_github_lists(&auth, &path)
        .await
        .unwrap();
    assert!(matches!(
        auth.verify("github:tok-alice").await,
        Err(AuthError::InvalidToken)
    ));
    // A broken file keeps the current lists.
    std::fs::write(&path, "not toml [").unwrap();
    assert!(bridgex_server::reload_github_lists(&auth, &path)
        .await
        .is_err());
}
