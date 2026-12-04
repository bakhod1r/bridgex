//! Inspector web UI: a static page plus a small JSON API over the shared [`Store`].

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::store::Store;

const INDEX: &str = include_str!("index.html");
/// The page uses one inline script and one inline style; everything else is same-origin.
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Which `Host` values the UI answers to (defeats DNS rebinding).
struct Guard {
    hosts: Vec<String>,
}

impl Guard {
    fn new(port: u16, extra: Vec<String>) -> Self {
        let mut hosts: Vec<String> = ["127.0.0.1", "localhost", "[::1]"]
            .iter()
            .map(|h| format!("{h}:{port}"))
            .collect();
        hosts.extend(extra.into_iter().map(|h| h.to_ascii_lowercase()));
        Self { hosts }
    }

    fn host_ok(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.hosts.contains(&host)
    }

    /// No `Origin` (non-browser client) passes; otherwise it must be this UI's own origin.
    fn origin_ok(&self, origin: Option<&str>) -> bool {
        origin.map_or(true, |o| {
            o.strip_prefix("http://").is_some_and(|h| self.host_ok(h))
        })
    }
}

/// Serve the UI until `stop` is cancelled. `extra_hosts` are additional allowed `Host` values
/// (`host:port`) beyond the loopback names.
pub async fn serve(
    listener: TcpListener,
    store: Arc<Store>,
    stop: CancellationToken,
    extra_hosts: Vec<String>,
) {
    let port = listener.local_addr().map_or(0, |a| a.port());
    let guard = Arc::new(Guard::new(port, extra_hosts));
    let conns = TaskTracker::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            res = listener.accept() => match res {
                Ok((sock, _)) => {
                    conns.spawn(connection(
                        sock,
                        Arc::clone(&store),
                        Arc::clone(&guard),
                        stop.clone(),
                    ));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "ui accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    conns.close();
    conns.wait().await;
}

async fn connection(
    sock: tokio::net::TcpStream,
    store: Arc<Store>,
    guard: Arc<Guard>,
    stop: CancellationToken,
) {
    let svc = service_fn(move |req| {
        let store = Arc::clone(&store);
        let guard = Arc::clone(&guard);
        async move { Ok::<_, Infallible>(route(&req, &store, &guard)) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(sock), svc);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "ui connection ended");
            }
        }
        () = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    resp
}

fn forbidden() -> Response<Full<Bytes>> {
    respond(StatusCode::FORBIDDEN, "text/plain", b"forbidden\n".to_vec())
}

fn route(req: &Request<Incoming>, store: &Store, guard: &Guard) -> Response<Full<Bytes>> {
    let hdr = |n| req.headers().get(n).and_then(|v| v.to_str().ok());
    if !hdr(HOST).is_some_and(|h| guard.host_ok(h)) {
        return forbidden();
    }
    if req.method() == Method::POST && !guard.origin_ok(hdr(ORIGIN)) {
        return forbidden();
    }
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            INDEX.as_bytes().to_vec(),
        ),
        (&Method::GET, "/api/requests") => match serde_json::to_vec(&store.snapshot()) {
            Ok(body) => respond(StatusCode::OK, "application/json", body),
            Err(_) => respond(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                b"encode error\n".to_vec(),
            ),
        },
        (&Method::POST, "/api/clear") => {
            store.clear();
            respond(StatusCode::NO_CONTENT, "text/plain", Vec::new())
        }
        (_, "/" | "/api/requests" | "/api/clear") => respond(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            b"method not allowed\n".to_vec(),
        ),
        _ => respond(StatusCode::NOT_FOUND, "text/plain", b"not found\n".to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    async fn start() -> (
        std::net::SocketAddr,
        Arc<Store>,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let store = Arc::new(Store::new(10));
        let stop = CancellationToken::new();
        let h = tokio::spawn(serve(l, Arc::clone(&store), stop.clone(), Vec::new()));
        (addr, store, stop, h)
    }

    /// (head, body) of a `Connection: close` exchange.
    async fn fetch(addr: std::net::SocketAddr, method: &str, path: &str) -> (String, String) {
        fetch_with(
            addr,
            method,
            path,
            &format!("Host: 127.0.0.1:{}", addr.port()),
        )
        .await
    }

    async fn fetch_with(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
    ) -> (String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\n{headers}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("complete response");
        (head.to_owned(), body.to_owned())
    }

    #[tokio::test]
    async fn index_is_html_and_not_cacheable() {
        let (addr, _s, stop, h) = start().await;
        let (head, body) = fetch(addr, "GET", "/").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: text/html; charset=utf-8"),
            "{head}"
        );
        assert!(lower.contains("cache-control: no-store"), "{head}");
        assert_eq!(body, INDEX);
        stop.cancel();
        h.await.unwrap();
    }

    #[test]
    fn index_escapes_captured_data_instead_of_using_inner_html() {
        // Captures are attacker-controlled; the page must render them as text.
        assert!(INDEX.contains("textContent"));
        assert!(
            !INDEX.contains("innerHTML"),
            "innerHTML would execute captured markup"
        );
        assert!(!INDEX.contains("insertAdjacentHTML"));
        assert!(!INDEX.contains("<script src="), "no external scripts");
    }

    #[tokio::test]
    async fn api_lists_captures_as_json_and_escapes_markup_as_data() {
        let (addr, store, stop, h) = start().await;
        let id = store.begin("1.2.3.4:5".into());
        store.update(id, |e| {
            e.observe_request(
                b"GET /<script>alert(1)</script> HTTP/1.1\r\nHost: h\r\n\r\n",
                10,
            );
        });
        let (head, body) = fetch(addr, "GET", "/api/requests").await;
        assert!(head.contains("200"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("application/json"),
            "{head}"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["peer"], "1.2.3.4:5");
        assert_eq!(arr[0]["path"], "/<script>alert(1)</script>");
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn foreign_host_is_403_everywhere() {
        let (addr, store, stop, h) = start().await;
        store.begin("p".into());
        for (m, p) in [
            ("GET", "/"),
            ("GET", "/api/requests"),
            ("POST", "/api/clear"),
        ] {
            let (head, _) = fetch_with(addr, m, p, "Host: evil.com").await;
            assert!(head.starts_with("HTTP/1.1 403"), "{m} {p}: {head}");
            let (head, _) =
                fetch_with(addr, m, p, &format!("Host: evil.com:{}", addr.port())).await;
            assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        }
        let (head, _) = fetch_with(addr, "GET", "/", "X-No: host").await;
        assert!(!head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(store.snapshot().len(), 1);
        let p = addr.port();
        for host in [
            format!("localhost:{p}"),
            format!("[::1]:{p}"),
            format!("LOCALHOST:{p}"),
        ] {
            let (head, _) = fetch_with(addr, "GET", "/", &format!("Host: {host}")).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{host}: {head}");
        }
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn clear_checks_origin() {
        let (addr, store, stop, h) = start().await;
        let p = addr.port();
        store.begin("p".into());
        let hh = format!("Host: 127.0.0.1:{p}");
        for o in [
            "http://evil.com",
            "null",
            "https://127.0.0.1",
            &format!("http://evil.com:{p}"),
        ] {
            let (head, _) =
                fetch_with(addr, "POST", "/api/clear", &format!("{hh}\r\nOrigin: {o}")).await;
            assert!(head.starts_with("HTTP/1.1 403"), "{o}: {head}");
        }
        assert_eq!(store.snapshot().len(), 1);
        let (head, _) = fetch_with(
            addr,
            "POST",
            "/api/clear",
            &format!("{hh}\r\nOrigin: http://127.0.0.1:{p}"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 204"), "{head}");
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn extra_host_is_allowed() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let stop = CancellationToken::new();
        let h = tokio::spawn(serve(
            l,
            Arc::new(Store::new(1)),
            stop.clone(),
            vec!["Dev.Lan:4040".into()],
        ));
        let (head, _) = fetch_with(addr, "GET", "/", "Host: dev.lan:4040").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn security_headers_on_every_response() {
        let (addr, _s, stop, h) = start().await;
        for p in ["/", "/api/requests", "/nope"] {
            let (head, _) = fetch(addr, "GET", p).await;
            let l = head.to_ascii_lowercase();
            assert!(
                l.contains("content-security-policy: default-src 'self'"),
                "{head}"
            );
            assert!(l.contains("frame-ancestors 'none'"), "{head}");
            assert!(l.contains("x-content-type-options: nosniff"), "{head}");
            assert!(l.contains("referrer-policy: no-referrer"), "{head}");
            assert!(l.contains("x-frame-options: deny"), "{head}");
        }
        let (head, _) = fetch_with(addr, "GET", "/", "Host: evil.com").await;
        assert!(
            head.to_ascii_lowercase().contains("x-content-type-options"),
            "{head}"
        );
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn clear_empties_store() {
        let (addr, store, stop, h) = start().await;
        store.begin("p".into());
        assert_eq!(store.snapshot().len(), 1);
        let (head, body) = fetch(addr, "POST", "/api/clear").await;
        assert!(head.starts_with("HTTP/1.1 204"), "{head}");
        assert!(body.is_empty());
        assert!(store.snapshot().is_empty());
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_method_is_405_and_unknown_path_is_404() {
        let (addr, store, stop, h) = start().await;
        store.begin("p".into());
        let (head, body) = fetch(addr, "POST", "/").await;
        assert!(head.starts_with("HTTP/1.1 405"), "{head}");
        assert_eq!(body, "method not allowed\n");
        let (head, _) = fetch(addr, "GET", "/api/clear").await;
        assert!(head.starts_with("HTTP/1.1 405"), "{head}");
        assert_eq!(store.snapshot().len(), 1, "GET must not clear");
        let (head, _) = fetch(addr, "DELETE", "/api/requests").await;
        assert!(head.starts_with("HTTP/1.1 405"), "{head}");
        let (head, body) = fetch(addr, "GET", "/nope").await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
        assert_eq!(body, "not found\n");
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_gracefully_closes_idle_keepalive_connection() {
        let (addr, _s, stop, h) = start().await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("serve did not drain")
            .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
    }

    #[tokio::test]
    async fn garbage_request_does_not_kill_server() {
        let (addr, _s, stop, h) = start().await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"\x00\x01 not http\r\n\r\n").await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        let (head, _) = fetch(addr, "GET", "/nope").await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
        stop.cancel();
        h.await.unwrap();
    }
}
