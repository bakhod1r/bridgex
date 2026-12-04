//! Console skeleton on the public listener: routing, headers, HTTPS gate, state lifecycle.

mod common;

use bridgex_proto::{ClientMsg, ErrorCode, FrameReader, Protocol, ServerMsg, PROTOCOL_VERSION};
use bridgex_server::Config;
use common::*;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; \
form-action 'self' https://github.com; frame-ancestors 'none'";

fn console(cfg: &mut Config, dir: &std::path::Path) {
    cfg.state = Some(toml::from_str(&format!("dir = {:?}", dir.join("state"))).unwrap());
    cfg.admin.enabled = true;
    cfg.admin.admin_users = vec!["alice".into()];
    cfg.admin.github_client_id = "cid".into();
    let secret = dir.join("secret");
    std::fs::write(&secret, "s3cret\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    cfg.admin.github_client_secret_file = Some(secret);
}

fn proxied(cfg: &mut Config) {
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
}

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\n{extra}Connection: close\r\n\r\n")
        .into_bytes()
}

fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    resp.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[tokio::test]
async fn console_serves_shell_with_exact_security_headers_behind_https_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let s = spawn_server(|c| {
        console(c, dir.path());
        proxied(c);
    })
    .await;
    let r = raw_request(s.http, &[&get("/admin/", "X-Forwarded-Proto: https\r\n")]).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(header(&r, "content-security-policy"), Some(CSP));
    assert_eq!(header(&r, "x-content-type-options"), Some("nosniff"));
    assert_eq!(header(&r, "referrer-policy"), Some("no-referrer"));
    assert_eq!(header(&r, "cache-control"), Some("no-store"));
    assert!(header(&r, "strict-transport-security").is_some());
    assert!(r.contains("bridgex console"));
    assert!(!r.to_lowercase().contains("<script"));

    let css = raw_request(
        s.http,
        &[&get(
            "/admin/assets/styles/tokens.css",
            "X-Forwarded-Proto: https\r\n",
        )],
    )
    .await;
    assert_eq!(status(&css), 200);
    assert_eq!(
        header(&css, "content-type"),
        Some("text/css; charset=utf-8")
    );

    let api = raw_request(
        s.http,
        &[&get("/admin/api/session", "X-Forwarded-Proto: https\r\n")],
    )
    .await;
    assert_eq!(status(&api), 401);
    assert!(api.contains("\"unauthorized\""));

    let root = raw_request(s.http, &[&get("/", "")]).await;
    assert_eq!(status(&root), 302);
    assert_eq!(header(&root, "location"), Some("/admin/"));
    s.shutdown.cancel();
}

#[tokio::test]
async fn plain_http_is_refused_and_other_apex_paths_404() {
    let dir = tempfile::tempdir().unwrap();
    let s = spawn_server(|c| {
        console(c, dir.path());
        proxied(c);
    })
    .await;
    // No https signal.
    let r = raw_request(s.http, &[&get("/admin/", "")]).await;
    assert_eq!(status(&r), 403);
    assert!(r.contains("admin console requires HTTPS"));
    assert_eq!(header(&r, "content-security-policy"), Some(CSP));
    // XFP http is not https.
    let r = raw_request(s.http, &[&get("/admin/", "X-Forwarded-Proto: http\r\n")]).await;
    assert_eq!(status(&r), 403);
    // Other apex paths.
    let r = raw_request(s.http, &[&get("/other", "X-Forwarded-Proto: https\r\n")]).await;
    assert_eq!(status(&r), 404);
    s.shutdown.cancel();
}

#[tokio::test]
async fn untrusted_peer_cannot_claim_https() {
    let dir = tempfile::tempdir().unwrap();
    // No trusted proxies: 127.0.0.1 is an ordinary peer.
    let s = spawn_server(|c| console(c, dir.path())).await;
    let r = raw_request(s.http, &[&get("/admin/", "X-Forwarded-Proto: https\r\n")]).await;
    assert_eq!(status(&r), 403);
    s.shutdown.cancel();
}

#[tokio::test]
async fn dev_insecure_http_only_for_loopback_visitor_without_forwarded_headers() {
    let dir = tempfile::tempdir().unwrap();
    let s = spawn_server(|c| {
        console(c, dir.path());
        c.admin.dev_insecure_http = true;
    })
    .await;
    let r = raw_request(s.http, &[&get("/admin/", "")]).await;
    assert_eq!(status(&r), 200, "{r}");
    for h in [
        "X-Forwarded-For: 198.51.100.7\r\n",
        "X-Forwarded-Proto: http\r\n",
        "x-forwarded-host: evil.example\r\n",
    ] {
        let r = raw_request(s.http, &[&get("/admin/", h)]).await;
        assert_eq!(status(&r), 403, "{h}");
    }
    s.shutdown.cancel();
}

#[tokio::test]
async fn disabled_console_leaves_apex_as_before() {
    let s = spawn_server(|_| {}).await;
    for path in ["/", "/admin/", "/admin/api/x"] {
        let r = raw_request(s.http, &[&get(path, "X-Forwarded-Proto: https\r\n")]).await;
        assert_eq!(status(&r), 404, "{path}");
        assert!(r.contains("tunnel not found"), "{path}: {r}");
        assert!(header(&r, "content-security-policy").is_none());
    }
    s.shutdown.cancel();
}

async fn cname_error(addr: std::net::SocketAddr, cname: &str) -> (ErrorCode, String) {
    let (r, mut w) = tokio::io::split(dial(addr, None).await);
    let mut c = FrameReader::new(r);
    send(
        &mut w,
        &ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            client: "t".into(),
        },
    )
    .await;
    send(
        &mut w,
        &ClientMsg::OpenTunnel {
            protocol: Protocol::Http,
            subdomain: None,
            cname: Some(cname.into()),
            token: TOKEN.into(),
        },
    )
    .await;
    assert!(matches!(recv(&mut c).await, ServerMsg::Welcome { .. }));
    match recv(&mut c).await {
        ServerMsg::Error { code, message } => (code, message),
        other => panic!("expected error, got {other:?}"),
    }
}

#[tokio::test]
async fn tunnel_hosts_unaffected_and_apex_and_console_host_cannot_be_claimed() {
    let dir = tempfile::tempdir().unwrap();
    let s = spawn_server(|c| {
        console(c, dir.path());
        c.admin.host = "console.example.org".into();
        c.allow_unverified_cname = true;
    })
    .await;
    // A real tunnel still registers and an unknown tunnel host never reaches the console.
    let (_c, o) = open(s.control, Some("app"), TOKEN).await.unwrap();
    assert_eq!(o.hostname, format!("app.{DOMAIN}"));
    let r = http_get(s.http, &format!("nope.{DOMAIN}"), "/admin/").await;
    assert_eq!(status(&r), 404);
    assert!(r.contains("tunnel not found"));
    // The apex is not a tunnel host; with a separate console host it is still the old 404.
    let r = http_get(s.http, DOMAIN, "/admin/").await;
    assert_eq!(status(&r), 404);
    assert!(r.contains("tunnel not found"));
    // Neither the apex nor the console host can be requested as a custom hostname.
    for host in [DOMAIN, "console.example.org"] {
        let (code, _) = cname_error(s.control, host).await;
        assert_eq!(code, ErrorCode::SubdomainInvalid, "{host}");
    }
    assert_eq!(s.server.active_tunnels(), 1);
    s.shutdown.cancel();
}

#[tokio::test]
async fn shutdown_joins_writer_and_checkpoints_wal() {
    let dir = tempfile::tempdir().unwrap();
    let s = spawn_server(|c| console(c, dir.path())).await;
    assert!(s.server.state_open());
    let db = dir.path().join("state").join("bridgex.db");
    assert!(db.exists());
    s.shutdown.cancel();
    tokio::time::timeout(T, s.join).await.unwrap().unwrap();
    assert!(
        !s.server.state_open(),
        "writer must be joined and db closed"
    );
    let wal = dir.path().join("state").join("bridgex.db-wal");
    let wal_len = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must be checkpointed");
}

#[tokio::test]
async fn without_state_nothing_is_opened() {
    let s = spawn_server(|_| {}).await;
    assert!(!s.server.state_open());
    s.shutdown.cancel();
}
