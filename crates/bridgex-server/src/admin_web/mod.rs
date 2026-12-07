//! Admin console HTTP surface, served on the public listener for the console host.
//!
//! `public_http::handle` hands the socket here after reading the first request head; the head
//! bytes are replayed through [`Prefixed`] so hyper sees the request from its first byte.
//! A2 only has the skeleton: static shell, assets, security headers, the HTTPS gate and a 401
//! for the (not yet existing) API.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_TYPE, ETAG, HOST, IF_NONE_MATCH,
    LOCATION,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rust_embed::RustEmbed;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

pub(crate) mod api;
pub(crate) mod auth;
pub(crate) mod local;
pub mod oidc;
pub mod perm;
pub mod provider;
pub(crate) mod sse;

use crate::cidr::Cidr;
use crate::config::Config;
use crate::public_http::{normalise_host, visitor_ip, Head};
use crate::tls::PublicStream;
use crate::Shared;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(5);
const GRACEFUL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADERS: usize = 64;
const MAX_BUF: usize = 64 * 1024;

/// Content-Security-Policy for every console response (ADMIN_PLAN section 7): `form-action` is
/// `'self'` plus only the OAuth origins of the sign-in methods that are configured (a https origin,
/// or loopback http for tests).
pub fn csp(admin: &crate::config::AdminConfig) -> String {
    let m = admin.sign_in_methods();
    let mut form = String::from("'self'");
    for (on, base) in [
        (m.github, &admin.github_oauth_base),
        (m.google, &admin.google_oauth_base),
    ] {
        if let Some(o) = on.then(|| crate::config::origin_of(base)).flatten() {
            if !form.split(' ').any(|x| x == o) {
                form.push(' ');
                form.push_str(&o);
            }
        }
    }
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; \
         form-action {form}; frame-ancestors 'none'"
    )
}

const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), interest-cohort=()";
const HSTS: &str = "max-age=31536000";

#[derive(RustEmbed)]
#[folder = "admin-ui/"]
struct Assets;

/// An `AsyncRead + AsyncWrite` that replays `prefix` before reading from `inner`.
pub(crate) struct Prefixed<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> Prefixed<S> {
    pub(crate) fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Serve the console on `sock` (whose first request head was already read) until the
/// connection ends or the server shuts down.
pub(crate) async fn serve(
    sock: PublicStream,
    head: Head,
    peer: SocketAddr,
    tls: bool,
    sh: Arc<Shared>,
) {
    let io = TokioIo::new(Prefixed::new(head.bytes, sock));
    let sh2 = Arc::clone(&sh);
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let sh3 = Arc::clone(&sh2);
        async move { Ok::<_, Infallible>(dispatch(&sh3, peer.ip(), tls, req).await) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUF)
        .keep_alive(true)
        .serve_connection(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(%peer, error = %e, "console connection ended");
            }
        }
        () = sh.shutdown.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = timeout(GRACEFUL_TIMEOUT, conn).await;
        }
    }
}

/// Authenticated console paths go to [`auth::AdminAuth`]; everything else is the static
/// skeleton in [`route`].
async fn dispatch<B>(
    sh: &Arc<Shared>,
    peer: IpAddr,
    tls: bool,
    req: Request<B>,
) -> Response<sse::Body>
where
    B: hyper::body::Body + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, body) = req.into_parts();
    let req = Request::from_parts(parts, ());
    if let Some(a) = &sh.admin_auth {
        let cfg = &sh.cfg;
        let path = req.uri().path();
        let dynamic = path.starts_with("/admin/auth/")
            || path == "/admin/api"
            || path.starts_with("/admin/api/");
        let on_console = req
            .headers()
            .get(HOST)
            .and_then(|h| normalise_host(h.as_bytes()).ok())
            .is_some_and(|h| h == cfg.admin.effective_host(&cfg.domain));
        if dynamic && on_console {
            let v = assess(req.headers(), peer, tls, &cfg.trusted_proxies);
            if allowed(&v, cfg.admin.dev_insecure_http) {
                if *req.method() == Method::GET && path == "/admin/api/stream" {
                    return harden_any(a.stream(sh, &v, &req).await, v.https, &cfg.admin);
                }
                let bytes = if matches!(
                    *req.method(),
                    Method::POST | Method::PATCH | Method::PUT | Method::DELETE
                ) {
                    match read_body(body).await {
                        Ok(b) => b,
                        Err(status) => {
                            let r = reply(
                                status,
                                "application/json",
                                r#"{"error":{"code":"bad_request","message":"unreadable or oversized body"}}"#
                                    .to_owned(),
                            );
                            return sse::full(harden(r, v.https, &cfg.admin));
                        }
                    }
                } else {
                    Bytes::new()
                };
                let resp = a.handle(sh, &v, &req, bytes).await;
                return sse::full(harden(resp, v.https, &cfg.admin));
            }
        }
    }
    sse::full(route(&sh.cfg, peer, tls, &req))
}

/// Collects a request body of at most [`auth::MAX_AUTH_BODY`] bytes within the body timeout.
async fn read_body<B>(body: B) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use http_body_util::{BodyExt, Limited};
    let limited = Limited::new(body, auth::MAX_AUTH_BODY);
    match timeout(BODY_TIMEOUT, limited.collect()).await {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

/// What the request looked like once proxy headers were weighed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Visitor {
    pub(crate) ip: IpAddr,
    pub(crate) https: bool,
    /// Any `X-Forwarded-*` header present (trusted or not).
    forwarded: bool,
}

fn assess(headers: &HeaderMap, peer: IpAddr, tls: bool, proxies: &[Cidr]) -> Visitor {
    let trusted = proxies.iter().any(|c| c.contains(peer));
    let forwarded = headers
        .keys()
        .any(|k| k.as_str().starts_with("x-forwarded-"));
    let text = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let ip = if trusted {
        visitor_ip(&text("x-forwarded-for"), peer, proxies)
    } else {
        peer
    };
    let proto_https = trusted
        && text("x-forwarded-proto")
            .first()
            .and_then(|v| v.split(',').next())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
    Visitor {
        ip,
        https: tls || proto_https,
        forwarded,
    }
}

/// The HTTPS gate: HTTPS, or `dev_insecure_http` for a real loopback visitor that carries no
/// `X-Forwarded-*` header (so a proxy hop, which always adds them, can never qualify).
fn allowed(v: &Visitor, dev_insecure_http: bool) -> bool {
    v.https || (dev_insecure_http && v.ip.is_loopback() && !v.forwarded)
}

pub(crate) fn reply(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) fn text(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    reply(status, "text/plain; charset=utf-8", body)
}

/// [`harden`] for any body type.
fn harden_any<T>(r: Response<T>, https: bool, admin: &crate::config::AdminConfig) -> Response<T> {
    let (parts, body) = r.into_parts();
    let hardened = harden(
        Response::from_parts(parts, Full::new(Bytes::new())),
        https,
        admin,
    );
    let (parts, _) = hardened.into_parts();
    Response::from_parts(parts, body)
}

/// Add the section 7 security headers; HSTS only over HTTPS.
fn harden(
    mut r: Response<Full<Bytes>>,
    https: bool,
    admin: &crate::config::AdminConfig,
) -> Response<Full<Bytes>> {
    let h = r.headers_mut();
    // Only visible ASCII from validated origins; the fallback is the strictest policy.
    let policy = HeaderValue::from_str(&csp(&crate::config::AdminConfig::default()))
        .expect("static CSP is valid");
    h.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_str(&csp(admin)).unwrap_or(policy),
    );
    let fixed: [(&'static str, &'static str); 4] = [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", PERMISSIONS_POLICY),
        ("cross-origin-opener-policy", "same-origin"),
    ];
    for (k, v) in fixed {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    h.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if https {
        h.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static(HSTS),
        );
    }
    r
}

fn redirect(to: &'static str) -> Response<Full<Bytes>> {
    let mut r = text(StatusCode::FOUND, "");
    r.headers_mut()
        .insert(LOCATION, HeaderValue::from_static(to));
    r
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "webmanifest" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Hex of the embedded file's SHA-256, as a quoted strong `ETag`.
fn etag_of(hash: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(66);
    s.push('"');
    for b in hash {
        let _ = write!(s, "{b:02x}");
    }
    s.push('"');
    s
}

/// Whether `If-None-Match` names `etag` (or `*`).
fn not_modified(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|t| {
                let t = t.trim();
                t == "*" || t.trim_start_matches("W/") == etag
            })
        })
}

/// An embedded file. The shell is `no-store`; every other asset keeps a stable name (not
/// content-hashed), so it carries an `ETag` and `no-cache`: the browser revalidates and gets 304.
fn asset(path: &str, html: bool, headers: &HeaderMap) -> Option<Response<Full<Bytes>>> {
    let file = Assets::get(path)?;
    if html {
        return Some(reply(
            StatusCode::OK,
            content_type(path),
            file.data.into_owned(),
        ));
    }
    let etag = etag_of(file.metadata.sha256_hash());
    let tag = HeaderValue::from_str(&etag).ok()?;
    let mut r = if not_modified(headers, &etag) {
        reply(StatusCode::NOT_MODIFIED, content_type(path), Bytes::new())
    } else {
        reply(StatusCode::OK, content_type(path), file.data.into_owned())
    };
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r.headers_mut().insert(ETAG, tag);
    Some(r)
}

pub(crate) fn api_unauthorized() -> Response<Full<Bytes>> {
    reply(
        StatusCode::UNAUTHORIZED,
        "application/json",
        &br#"{"error":{"code":"unauthorized","message":"authentication required"}}"#[..],
    )
}

/// Route one request. Pure function of the config and the request, so it is unit tested.
fn route<B>(cfg: &Config, peer: IpAddr, tls: bool, req: &Request<B>) -> Response<Full<Bytes>> {
    let v = assess(req.headers(), peer, tls, &cfg.trusted_proxies);
    let resp = route_inner(cfg, &v, req);
    harden(resp, v.https, &cfg.admin)
}

fn route_inner<B>(cfg: &Config, v: &Visitor, req: &Request<B>) -> Response<Full<Bytes>> {
    // A kept-alive connection may carry a later request for another host.
    let on_console = req
        .headers()
        .get(HOST)
        .and_then(|h| normalise_host(h.as_bytes()).ok())
        .is_some_and(|h| h == cfg.admin.effective_host(&cfg.domain));
    if !on_console {
        return text(StatusCode::NOT_FOUND, "not found\n");
    }
    let path = req.uri().path();
    if path == "/" {
        return redirect("/admin/");
    }
    if path != "/admin" && !path.starts_with("/admin/") {
        return text(StatusCode::NOT_FOUND, "not found\n");
    }
    if !allowed(v, cfg.admin.dev_insecure_http) {
        return text(StatusCode::FORBIDDEN, "admin console requires HTTPS\n");
    }
    if path == "/admin/api" || path.starts_with("/admin/api/") {
        return api_unauthorized();
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    }
    let shell = || {
        asset("index.html", true, req.headers())
            .unwrap_or_else(|| text(StatusCode::NOT_FOUND, "not found\n"))
    };
    match path {
        "/admin" => redirect("/admin/"),
        "/admin/" => shell(),
        p => {
            if let Some(rest) = p.strip_prefix("/admin/assets/") {
                return Some(rest)
                    .filter(|r| !r.is_empty() && !r.contains("..") && !r.contains('\\'))
                    .and_then(|f| asset(f, false, req.headers()))
                    .unwrap_or_else(|| text(StatusCode::NOT_FOUND, "not found\n"));
            }
            // Deep links (`/admin/users/42`) get the shell; the auth endpoints never do.
            if p.starts_with("/admin/auth/") || p == "/admin/auth" || p.contains("..") {
                return text(StatusCode::NOT_FOUND, "not found\n");
            }
            shell()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    fn cfg(dev: bool, proxies: &[&str]) -> Config {
        let mut c = Config::new("t.dev", "unused.toml");
        c.admin.dev_insecure_http = dev;
        c.trusted_proxies = proxies.iter().map(|p| p.parse().unwrap()).collect();
        c
    }

    fn req(path: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut b = Request::builder().uri(path).header("host", "t.dev");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap()
    }

    fn status(c: &Config, peer: &str, tls: bool, r: &Request<()>) -> u16 {
        route(c, peer.parse().unwrap(), tls, r).status().as_u16()
    }

    #[tokio::test]
    async fn prefixed_replays_prefix_then_inner_in_small_reads() {
        let (mut a, b) = duplex(64);
        a.write_all(b"world").await.unwrap();
        drop(a);
        let mut p = Prefixed::new(Bytes::from_static(b"hello "), b);
        let mut out = Vec::new();
        let mut one = [0u8; 4];
        loop {
            let n = p.read(&mut one).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&one[..n]);
        }
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn csp_is_the_exact_plan_string() {
        let mut a = crate::config::AdminConfig::default();
        let want = |fa: &str| {
            format!(
                "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                 font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; \
                 form-action {fa}; frame-ancestors 'none'"
            )
        };
        assert_eq!(csp(&a), want("'self'"));
        a.admin_users = vec!["alice".into()];
        assert_eq!(csp(&a), want("'self' https://github.com"));
        a.admin_users.clear();
        a.admin_emails = vec!["a@b.c".into()];
        assert_eq!(csp(&a), want("'self' https://accounts.google.com"));
        a.admin_users = vec!["alice".into()];
        assert_eq!(
            csp(&a),
            want("'self' https://github.com https://accounts.google.com")
        );
        a.github_oauth_base = "http://127.0.0.1:9999/login".into();
        a.google_oauth_base = "http://evil.example".into();
        assert_eq!(csp(&a), want("'self' http://127.0.0.1:9999"));
    }

    #[test]
    fn https_gate_and_routes() {
        let c = cfg(false, &["127.0.0.1/32"]);
        let https = [("x-forwarded-proto", "https")];
        assert_eq!(status(&c, "127.0.0.1", false, &req("/admin/", &https)), 200);
        assert_eq!(status(&c, "127.0.0.1", false, &req("/admin/", &[])), 403);
        // Untrusted peer cannot claim https.
        assert_eq!(
            status(&c, "203.0.113.9", false, &req("/admin/", &https)),
            403
        );
        assert_eq!(status(&c, "203.0.113.9", true, &req("/admin/", &[])), 200);
        assert_eq!(status(&c, "127.0.0.1", false, &req("/", &[])), 302);
        assert_eq!(status(&c, "127.0.0.1", false, &req("/other", &[])), 404);
        assert_eq!(
            status(&c, "127.0.0.1", true, &req("/admin/api/x", &[])),
            401
        );
        assert_eq!(
            status(&c, "127.0.0.1", false, &req("/admin/api/x", &[])),
            403
        );
        // Deep links get the shell (client-side routing); unknown auth paths stay 404.
        assert_eq!(status(&c, "127.0.0.1", true, &req("/admin/nope", &[])), 200);
        assert_eq!(
            status(&c, "127.0.0.1", true, &req("/admin/auth/nope", &[])),
            404
        );
        assert_eq!(
            status(
                &c,
                "127.0.0.1",
                true,
                &req("/admin/assets/../index.html", &[])
            ),
            404
        );
        assert_eq!(
            status(
                &c,
                "127.0.0.1",
                true,
                &req("/admin/assets/styles/tokens.css", &[])
            ),
            200
        );
    }

    #[test]
    fn wrong_host_on_kept_alive_connection_is_404() {
        let c = cfg(false, &[]);
        let r = Request::builder()
            .uri("/admin/")
            .header("host", "x.t.dev")
            .body(())
            .unwrap();
        assert_eq!(status(&c, "10.0.0.1", true, &r), 404);
    }

    #[test]
    fn dev_insecure_http_needs_loopback_visitor_without_forwarded_headers() {
        let c = cfg(true, &[]);
        assert_eq!(status(&c, "127.0.0.1", false, &req("/admin/", &[])), 200);
        assert_eq!(status(&c, "::1", false, &req("/admin/", &[])), 200);
        assert_eq!(status(&c, "203.0.113.9", false, &req("/admin/", &[])), 403);
        // Any X-Forwarded-* disqualifies the exception, even from an untrusted peer.
        for h in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"] {
            assert_eq!(
                status(&c, "127.0.0.1", false, &req("/admin/", &[(h, "http")])),
                403,
                "{h}"
            );
        }
    }

    #[test]
    fn dev_insecure_http_never_applies_behind_a_trusted_proxy() {
        // Config validation forbids this combination; the runtime check must hold anyway.
        let c = cfg(true, &["127.0.0.1/32"]);
        // nginx adds X-Forwarded-For with the real (remote) visitor.
        let via = [("x-forwarded-for", "198.51.100.7")];
        assert_eq!(status(&c, "127.0.0.1", false, &req("/admin/", &via)), 403);
        // Even a forged loopback visitor behind the proxy is refused (header present).
        let forged = [("x-forwarded-for", "127.0.0.1")];
        assert_eq!(
            status(&c, "127.0.0.1", false, &req("/admin/", &forged)),
            403
        );
    }

    #[test]
    fn visitor_uses_forwarded_chain_only_for_trusted_peers() {
        let proxies: Vec<Cidr> = vec!["127.0.0.1/32".parse().unwrap()];
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        let v = assess(&h, "127.0.0.1".parse().unwrap(), false, &proxies);
        assert_eq!(v.ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        let v = assess(&h, "203.0.113.9".parse().unwrap(), false, &proxies);
        assert_eq!(v.ip, "203.0.113.9".parse::<IpAddr>().unwrap());
        assert!(v.forwarded && !v.https);
    }

    #[test]
    fn responses_carry_security_headers_and_hsts_only_on_https() {
        let c = cfg(false, &[]);
        let r = route(&c, "10.0.0.1".parse().unwrap(), true, &req("/admin/", &[]));
        let h = r.headers();
        assert_eq!(h["content-security-policy"], csp(&c.admin).as_str());
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["referrer-policy"], "no-referrer");
        assert_eq!(h["cache-control"], "no-store");
        assert_eq!(h["strict-transport-security"], HSTS);
        let r = route(&c, "10.0.0.1".parse().unwrap(), false, &req("/admin/", &[]));
        assert!(r.headers().get("strict-transport-security").is_none());
        assert_eq!(r.status(), 403);
    }

    #[test]
    fn embedded_ui_has_no_inline_script_style_or_handlers() {
        for name in Assets::iter() {
            if !name.ends_with(".html") {
                continue;
            }
            let body = String::from_utf8(Assets::get(&name).unwrap().data.into_owned()).unwrap();
            let lower = body.to_ascii_lowercase();
            // Every <script> must carry src; no <style>, style="", or on*= attributes.
            for part in lower.split("<script").skip(1) {
                let tag = part.split('>').next().unwrap();
                assert!(tag.contains("src="), "inline script in {name}");
            }
            assert!(!lower.contains("<style"), "inline style in {name}");
            assert!(!lower.contains(" style="), "style attribute in {name}");
            assert!(!regex_like_handler(&lower), "event handler in {name}");
            assert!(!lower.contains("innerhtml"));
        }
    }

    /// ` on<word>=` inside a tag.
    fn regex_like_handler(s: &str) -> bool {
        s.split('<').skip(1).any(|tag| {
            let tag = tag.split('>').next().unwrap_or("");
            tag.split_whitespace().any(|a| {
                a.starts_with("on")
                    && a.split('=')
                        .next()
                        .is_some_and(|n| n.len() > 2 && a.contains('='))
            })
        })
    }
}
