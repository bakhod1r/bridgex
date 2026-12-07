//! The embedded console SPA: assets, headers, caching, SPA fallback, path traversal, CSP hygiene.

mod common;

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use bridgex_server::Config;
use common::*;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; \
form-action 'self' https://github.com; frame-ancestors 'none'";

const XFP: &str = "X-Forwarded-Proto: https\r\n";

fn ui_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("admin-ui")
}

fn console(cfg: &mut Config, dir: &Path, local: bool) {
    cfg.state = Some(toml::from_str(&format!("dir = {:?}", dir.join("state"))).unwrap());
    cfg.admin.enabled = true;
    cfg.admin.admin_users = vec!["alice".into()];
    cfg.admin.github_client_id = "cid".into();
    let secret = dir.join("secret");
    std::fs::write(&secret, "s3cret\n").unwrap();
    cfg.admin.github_client_secret_file = Some(secret.clone());
    if local {
        let salt = SaltString::encode_b64(&[7u8; 16]).unwrap();
        let phc = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, None).unwrap(),
        )
        .hash_password(b"bootstrap-password-1", &salt)
        .unwrap()
        .to_string();
        let p = dir.join("super.hash");
        std::fs::write(&p, format!("{phc}\n")).unwrap();
        cfg.admin.local_login = true;
        cfg.admin.super_admin_password_hash_file = Some(p.clone());
        set_private(&p);
    }
    set_private(&secret);
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
}

fn set_private(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = p;
}

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\n{XFP}{extra}Connection: close\r\n\r\n")
        .into_bytes()
}

fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    resp.split("\r\n\r\n").next()?.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

fn expected_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        other => panic!("unexpected asset type .{other}"),
    }
}

/// Every file under `admin-ui/`, as paths relative to it with `/` separators.
fn ui_files() -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, base, out);
            } else {
                let rel = p.strip_prefix(base).unwrap();
                out.push(
                    rel.components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }
    let mut v = Vec::new();
    walk(&ui_dir(), &ui_dir(), &mut v);
    v.sort();
    v
}

async fn spawn(local: bool) -> (TestServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_owned();
    let s = spawn_server(move |c| console(c, &d, local)).await;
    (s, dir)
}

#[tokio::test]
async fn index_and_every_asset_are_served_with_type_etag_and_cache_headers() {
    let (s, _d) = spawn(false).await;

    let idx = raw_request(s.http, &[&get("/admin/", "")]).await;
    assert_eq!(status(&idx), 200, "{idx}");
    assert_eq!(
        header(&idx, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(header(&idx, "cache-control"), Some("no-store"));
    assert_eq!(header(&idx, "content-security-policy"), Some(CSP));
    assert!(body(&idx).contains("<script type=\"module\" src=\"/admin/assets/app.js\">"));

    let mut seen = 0;
    for f in ui_files() {
        if f == "index.html" {
            continue;
        }
        let r = raw_request(s.http, &[&get(&format!("/admin/assets/{f}"), "")]).await;
        assert_eq!(status(&r), 200, "{f}: {r}");
        assert_eq!(header(&r, "content-type"), Some(expected_type(&f)), "{f}");
        assert_eq!(header(&r, "cache-control"), Some("no-cache"), "{f}");
        assert_eq!(header(&r, "content-security-policy"), Some(CSP), "{f}");
        assert_eq!(header(&r, "x-content-type-options"), Some("nosniff"), "{f}");
        let etag = header(&r, "etag").unwrap_or_else(|| panic!("{f}: no etag"));
        assert!(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 66);
        let on_disk = std::fs::read(ui_dir().join(&f)).unwrap();
        assert_eq!(body(&r).as_bytes(), &on_disk[..], "{f}: body differs");

        let nm = raw_request(
            s.http,
            &[&get(
                &format!("/admin/assets/{f}"),
                &format!("If-None-Match: {etag}\r\n"),
            )],
        )
        .await;
        assert_eq!(status(&nm), 304, "{f}: {nm}");
        assert_eq!(header(&nm, "etag"), Some(etag), "{f}");
        assert!(body(&nm).is_empty(), "{f}: 304 with a body");
        let stale = raw_request(
            s.http,
            &[&get(
                &format!("/admin/assets/{f}"),
                "If-None-Match: \"nope\"\r\n",
            )],
        )
        .await;
        assert_eq!(status(&stale), 200, "{f}");
        seen += 1;
    }
    assert!(seen >= 10, "only {seen} assets found");
    s.shutdown.cancel();
}

#[tokio::test]
async fn every_reference_in_the_shell_and_modules_resolves() {
    let (s, _d) = spawn(false).await;
    let mut queue: VecDeque<String> = VecDeque::from(["index.html".to_owned()]);
    let mut done = BTreeSet::new();
    while let Some(f) = queue.pop_front() {
        if !done.insert(f.clone()) {
            continue;
        }
        let text = std::fs::read_to_string(ui_dir().join(&f)).unwrap();
        let mut refs: Vec<String> = Vec::new();
        for q in ["\"", "'"] {
            for part in text.split(q) {
                if let Some(p) = part.strip_prefix("/admin/assets/") {
                    refs.push(p.to_owned());
                } else if f.ends_with(".js")
                    && (part.starts_with("./") || part.starts_with("../"))
                    && part.ends_with(".js")
                {
                    let base = Path::new(&f).parent().unwrap_or(Path::new(""));
                    let mut parts: Vec<&str> = base
                        .components()
                        .map(|c| c.as_os_str().to_str().unwrap())
                        .collect();
                    for seg in part.split('/') {
                        match seg {
                            "." | "" => {}
                            ".." => {
                                parts.pop();
                            }
                            s => parts.push(s),
                        }
                    }
                    refs.push(parts.join("/"));
                }
            }
        }
        for r in refs {
            let r = r.split(['?', '#']).next().unwrap().to_owned();
            let resp = raw_request(s.http, &[&get(&format!("/admin/assets/{r}"), "")]).await;
            assert_eq!(
                status(&resp),
                200,
                "{f} references missing /admin/assets/{r}"
            );
            queue.push_back(r);
        }
    }
    // The whole module graph was reached.
    for needle in [
        "app.js",
        "api.js",
        "router.js",
        "ui.js",
        "charts.js",
        "pages/overview.js",
        "pages/users.js",
        "pages/stats.js",
        "styles/app.css",
        "theme.js",
    ] {
        assert!(
            done.contains(needle),
            "{needle} is not referenced from the shell"
        );
    }
    s.shutdown.cancel();
}

#[test]
fn sources_have_no_inline_code_dangerous_sinks_and_stay_within_budget() {
    let (mut code, mut total) = (0usize, 0usize);
    for f in ui_files() {
        let text = std::fs::read_to_string(ui_dir().join(&f)).unwrap();
        total += text.len();
        let lower = text.to_ascii_lowercase();
        if f.ends_with(".html") || f.ends_with(".svg") {
            for part in lower.split("<script").skip(1) {
                let tag = part.split('>').next().unwrap();
                assert!(tag.contains("src="), "inline <script> in {f}");
            }
            assert!(!lower.contains("<style"), "inline <style> in {f}");
            for tag in lower.split('<').skip(1) {
                let tag = tag.split('>').next().unwrap_or("");
                assert!(!tag.contains(" style="), "style attribute in {f}");
                assert!(
                    !tag.split_whitespace()
                        .any(|a| a.starts_with("on") && a.contains('=')),
                    "event handler attribute in {f}"
                );
            }
        }
        if f.ends_with(".js") {
            code += text.len();
            for bad in [
                "innerhtml",
                "outerhtml",
                "insertadjacenthtml",
                "document.write",
                "eval(",
                "new function",
                "settimeout('",
                "settimeout(\"",
                "javascript:",
                "srcdoc",
                "setattribute('style'",
                "setattribute(\"style\"",
            ] {
                assert!(!lower.contains(bad), "{f} uses {bad}");
            }
            assert!(
                !lower
                    .replace("http://www.w3.org/2000/svg", "")
                    .contains("http://"),
                "{f} mentions an absolute http URL"
            );
        }
        if f.ends_with(".css") {
            code += text.len();
            assert!(
                !lower.contains("@import") && !lower.contains("url(http"),
                "{f} loads remote CSS"
            );
        }
    }
    assert!(
        code <= 150 * 1024,
        "js+css is {code} bytes (budget 150 KiB)"
    );
    assert!(
        total <= 450 * 1024,
        "embedded files are {total} bytes (budget 450 KiB)"
    );
}

#[tokio::test]
async fn deep_links_get_the_shell_but_api_auth_and_assets_never_do() {
    let (s, _d) = spawn(false).await;
    let shell = raw_request(s.http, &[&get("/admin/", "")]).await;
    for p in ["/admin/users/42", "/admin/tunnels", "/admin/audit/"] {
        let r = raw_request(s.http, &[&get(p, "")]).await;
        assert_eq!(status(&r), 200, "{p}: {r}");
        assert_eq!(body(&r), body(&shell), "{p} is not the shell");
        assert_eq!(header(&r, "cache-control"), Some("no-store"));
    }
    // Console API without a session: JSON 401, never the shell.
    let api = raw_request(s.http, &[&get("/admin/api/nope", "")]).await;
    assert_eq!(status(&api), 401);
    assert_eq!(header(&api, "content-type"), Some("application/json"));
    // Unknown auth endpoint and unknown assets: plain 404.
    for p in [
        "/admin/auth/nope",
        "/admin/assets/missing.js",
        "/admin/assets/",
        "/admin/assets/pages/",
    ] {
        let r = raw_request(s.http, &[&get(p, "")]).await;
        assert_eq!(status(&r), 404, "{p}: {r}");
        assert!(!body(&r).contains("<html"), "{p} fell back to the shell");
    }
    // Outside /admin/ there is no fallback.
    for p in ["/users/42", "/index.html", "/adminx/users"] {
        let r = raw_request(s.http, &[&get(p, "")]).await;
        assert_eq!(status(&r), 404, "{p}: {r}");
    }
    // Non-GET on the shell is refused.
    let post = format!("POST /admin/users/42 HTTP/1.1\r\nHost: {DOMAIN}\r\n{XFP}Content-Length: 0\r\nConnection: close\r\n\r\n");
    let r = raw_request(s.http, &[post.as_bytes()]).await;
    assert_eq!(status(&r), 405, "{r}");
    s.shutdown.cancel();
}

#[tokio::test]
async fn static_handler_rejects_path_traversal() {
    let (s, _d) = spawn(false).await;
    let attempts = [
        "/admin/assets/../index.html",
        "/admin/assets/styles/../../Cargo.toml",
        "/admin/assets/..%2findex.html",
        "/admin/assets/%2e%2e/index.html",
        "/admin/assets/%2e%2e%2f%2e%2e%2fCargo.toml",
        "/admin/assets/styles/..\\app.js",
        "/admin/assets/..\\..\\Cargo.toml",
        "/admin/assets//etc/passwd",
        "/admin/assets/%00",
        "/admin/../etc/passwd",
        "/admin/assets/....//index.html",
    ];
    for p in attempts {
        let r = raw_request(s.http, &[&get(p, "")]).await;
        let st = status(&r);
        assert!(
            st == 404
                || st == 400
                || (st == 200
                    && body(&r).starts_with("<!doctype html>")
                    && !p.contains("/assets/")),
            "{p} -> {st}: {r}"
        );
        assert!(
            !body(&r).contains("[package]") && !body(&r).contains("root:"),
            "{p} leaked a file"
        );
        if p.contains("/assets/") {
            assert_ne!(st, 200, "{p} served something");
        }
    }
    s.shutdown.cancel();
}

#[tokio::test]
async fn methods_endpoint_reports_enabled_sign_in_methods_without_a_session() {
    let (s, _d) = spawn(false).await;
    let r = raw_request(s.http, &[&get("/admin/auth/methods", "")]).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(header(&r, "content-type"), Some("application/json"));
    assert_eq!(header(&r, "cache-control"), Some("no-store"));
    assert_eq!(header(&r, "content-security-policy"), Some(CSP));
    let v: serde_json::Value = serde_json::from_str(body(&r)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"github": true, "google": false, "local": false})
    );
    // Only GET.
    let post = format!("POST /admin/auth/methods HTTP/1.1\r\nHost: {DOMAIN}\r\n{XFP}Content-Length: 0\r\nConnection: close\r\n\r\n");
    assert_eq!(status(&raw_request(s.http, &[post.as_bytes()]).await), 405);
    // Plain HTTP stays refused like the rest of the console.
    let plain =
        format!("GET /admin/auth/methods HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n");
    assert_eq!(status(&raw_request(s.http, &[plain.as_bytes()]).await), 403);
    s.shutdown.cancel();

    let (s, _d) = spawn(true).await;
    let r = raw_request(s.http, &[&get("/admin/auth/methods", "")]).await;
    let v: serde_json::Value = serde_json::from_str(body(&r)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"github": true, "google": false, "local": true})
    );
    s.shutdown.cancel();
}

#[test]
fn stream_stops_only_on_session_bye_and_badge_poll_does_not_touch() {
    let sse = std::fs::read_to_string(ui_dir().join("sse.js")).unwrap();
    assert!(
        sse.contains("data.reason === 'session'"),
        "only a dead session may stop the reconnect loop"
    );
    assert!(
        !sse.contains("if (name === 'bye') { stop();"),
        "a shutdown bye must keep reconnecting"
    );
    let app = std::fs::read_to_string(ui_dir().join("app.js")).unwrap();
    assert!(app.contains("status=pending&limit=200', { noTouch: true }"));
    let api = std::fs::read_to_string(ui_dir().join("api.js")).unwrap();
    assert!(api.contains("X-Bridgex-No-Touch"));
}
