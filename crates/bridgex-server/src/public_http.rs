//! Public HTTP listener: reads the request head, routes by `Host`, hands off for pairing.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::metrics::PublicResult;
use crate::pending::{self, PendingConn};
use crate::tls::PublicStream;
use crate::Shared;
use bridgex_proto::Protocol;

const MAX_HEADERS: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const LINGER_DRAIN: Duration = Duration::from_millis(500);
const LINGER_MAX_BYTES: u64 = 256 * 1024;

/// Why a request head was rejected.
#[derive(Debug, thiserror::Error)]
pub enum HeadError {
    #[error("request head too large")]
    TooLarge,
    #[error("malformed request")]
    Malformed,
    #[error("missing Host header")]
    MissingHost,
    #[error("duplicate Host header")]
    DuplicateHost,
    #[error("invalid Host header")]
    InvalidHost,
    #[error("connection closed before head completed")]
    Eof,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl HeadError {
    fn status(&self) -> (u16, &'static str) {
        match self {
            Self::TooLarge => (431, "Request Header Fields Too Large"),
            _ => (400, "Bad Request"),
        }
    }
}

/// A fully received request head.
#[derive(Debug)]
pub struct Head {
    /// Normalised `Host`: lowercase, no port, no trailing dot.
    pub host: String,
    /// Request target as sent (`/path?query`, or something else for `OPTIONS *` and proxies).
    pub target: String,
    /// `Host` value exactly as sent (for `X-Forwarded-Host`).
    pub raw_host: String,
    /// Length of the head (through the blank line) at the start of `bytes`.
    pub head_len: usize,
    /// Everything read so far (head plus any body bytes), to be replayed to the tunnel.
    pub bytes: Bytes,
}

fn normalise_host(raw: &[u8]) -> Result<String, HeadError> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| HeadError::InvalidHost)?
        .trim();
    let name = match s.strip_prefix('[') {
        Some(rest) => rest.split_once(']').ok_or(HeadError::InvalidHost)?.0,
        None => s.split(':').next().unwrap_or(""),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b))
    {
        return Err(HeadError::InvalidHost);
    }
    Ok(name)
}

#[derive(Debug)]
struct Parsed {
    host: String,
    raw_host: String,
    target: String,
    head_len: usize,
}

/// `Ok(None)` means more bytes are needed.
fn parse_head(buf: &[u8], max: usize) -> Result<Option<Parsed>, HeadError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(httparse::Status::Partial) => Ok(None),
        Ok(httparse::Status::Complete(n)) if n > max => Err(HeadError::TooLarge),
        Ok(httparse::Status::Complete(head_len)) => {
            let mut hosts = req
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("host"));
            let host = hosts.next().ok_or(HeadError::MissingHost)?;
            if hosts.next().is_some() {
                return Err(HeadError::DuplicateHost);
            }
            let target = req.path.unwrap_or("/").to_owned();
            let raw_host = String::from_utf8_lossy(host.value).trim().to_owned();
            normalise_host(host.value).map(|h| {
                Some(Parsed {
                    host: h,
                    raw_host,
                    target,
                    head_len,
                })
            })
        }
        Err(httparse::Error::TooManyHeaders) => Err(HeadError::TooLarge),
        Err(_) => Err(HeadError::Malformed),
    }
}

/// Read until the head is complete. Cancel-safe (state lives in the local buffer only, and
/// dropping the future drops the connection's progress by design).
pub async fn read_head<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Head, HeadError> {
    let mut buf = BytesMut::with_capacity(1024);
    loop {
        if let Some(p) = parse_head(&buf, max)? {
            return Ok(Head {
                host: p.host,
                target: p.target,
                raw_host: p.raw_host,
                head_len: p.head_len,
                bytes: buf.freeze(),
            });
        }
        if buf.len() > max {
            return Err(HeadError::TooLarge);
        }
        if r.read_buf(&mut buf).await? == 0 {
            return Err(HeadError::Eof);
        }
    }
}

#[derive(Clone, Copy)]
enum Forwarded {
    For,
    Proto,
    Host,
}

fn classify(name: &[u8]) -> Option<Forwarded> {
    let name = name.trim_ascii();
    [
        ("x-forwarded-for", Forwarded::For),
        ("x-forwarded-proto", Forwarded::Proto),
        ("x-forwarded-host", Forwarded::Host),
    ]
    .into_iter()
    .find(|(n, _)| name.eq_ignore_ascii_case(n.as_bytes()))
    .map(|(_, k)| k)
}

/// A header value we are willing to copy: non-empty printable ASCII.
fn clean(value: &[u8]) -> Option<&str> {
    let v = value.trim_ascii();
    if v.is_empty() || !v.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    std::str::from_utf8(v).ok()
}

/// `X-Forwarded-*` values a trusted proxy sent ahead of us.
#[derive(Default)]
struct Upstream {
    chain: Vec<String>,
    proto: Option<String>,
    host: Option<String>,
}

/// Rewrite only the head. Every client `X-Forwarded-*` line is removed and our own are
/// appended. When `trusted` (the peer is a configured reverse proxy) the removed values are
/// not discarded but honored: the peer address is appended to the `X-Forwarded-For` chain,
/// and the proxy's `Proto`/`Host` win over what this listener saw. The body prefix after the
/// head is passed through untouched.
fn inject_forwarded(head: &Head, peer: IpAddr, proto: &str, trusted: bool) -> Bytes {
    let (h, rest) = head.bytes.split_at(head.head_len);
    // `h` ends with the blank line; httparse guarantees a well-formed head with CRLF endings
    // (a bare-LF head would simply be passed through with our lines appended before the end).
    let body_start = h.strip_suffix(b"\r\n").unwrap_or(h);
    let mut out = Vec::with_capacity(h.len() + 128 + rest.len());
    let mut prior = Upstream::default();
    for (i, line) in body_start.split_inclusive(|&b| b == b'\n').enumerate() {
        let (name, value) = line.split_at(line.iter().position(|&b| b == b':').unwrap_or(0));
        let kind = if i > 0 { classify(name) } else { None };
        let Some(kind) = kind else {
            out.extend_from_slice(line);
            continue;
        };
        let Some(value) = clean(value.strip_prefix(b":").unwrap_or(value)).filter(|_| trusted)
        else {
            continue;
        };
        match kind {
            Forwarded::For => prior.chain.push(value.to_owned()),
            Forwarded::Proto => {
                let first = value.split(',').next().unwrap_or("").trim();
                if prior.proto.is_none() && matches!(first, "http" | "https") {
                    prior.proto = Some(first.to_owned());
                }
            }
            Forwarded::Host => {
                prior.host.get_or_insert_with(|| value.to_owned());
            }
        }
    }
    prior.chain.push(peer.to_string());
    let proto = prior.proto.as_deref().unwrap_or(proto);
    let host = prior.host.as_deref().unwrap_or(&head.raw_host);
    out.extend_from_slice(
        format!(
            "X-Forwarded-For: {}\r\nX-Forwarded-Proto: {proto}\r\nX-Forwarded-Host: {host}\r\n\r\n",
            prior.chain.join(", ")
        )
        .as_bytes(),
    );
    out.extend_from_slice(rest);
    Bytes::from(out)
}

pub(crate) fn response(status: u16, reason: &str, body: &str, extra: &str) -> Bytes {
    Bytes::from(format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    ))
}

pub(crate) fn gateway_timeout() -> Bytes {
    response(
        504,
        "Gateway Timeout",
        "<h1>504</h1><p>tunnel client did not answer</p>",
        "",
    )
}

/// Write an error response, then close politely so the peer reads it instead of seeing a reset.
async fn reject(mut sock: PublicStream, resp: &[u8]) {
    let _ = timeout(WRITE_TIMEOUT, async {
        sock.write_all(resp).await?;
        sock.shutdown().await
    })
    .await;
    let _ = timeout(
        LINGER_DRAIN,
        tokio::io::copy(
            &mut (&mut sock).take(LINGER_MAX_BYTES),
            &mut tokio::io::sink(),
        ),
    )
    .await;
}

/// 308 to the HTTPS twin of the request. `https_port` 443 is left implicit.
fn redirect_response(head: &Head, https_port: u16) -> Bytes {
    let host = if head.host.contains(':') {
        format!("[{}]", head.host)
    } else {
        head.host.clone()
    };
    let port = if https_port == 443 {
        String::new()
    } else {
        format!(":{https_port}")
    };
    // Only origin-form targets are echoed; anything else (`*`, absolute-form) goes to `/`.
    let target = if head.target.starts_with('/') {
        head.target.as_str()
    } else {
        "/"
    };
    response(
        308,
        "Permanent Redirect",
        "",
        &format!("Location: https://{host}{port}{target}\r\n"),
    )
}

/// Serve `listener`; with `tls` set, every connection is handshaken first (the HTTPS port).
pub(crate) async fn accept_loop(listener: TcpListener, sh: Arc<Shared>, tls: Option<TlsAcceptor>) {
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, peer)) => {
                    let (sh2, tls2) = (Arc::clone(&sh), tls.clone());
                    sh.tracker.spawn(handle(sock, peer, sh2, tls2));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "http accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn handle(sock: TcpStream, peer: SocketAddr, sh: Arc<Shared>, tls: Option<TlsAcceptor>) {
    let limits = &sh.cfg.limits;
    // Best effort: a failure here only costs latency.
    let _ = sock.set_nodelay(true);
    let mut sock = match &tls {
        Some(acceptor) => match PublicStream::accept_tls(acceptor, sock).await {
            Ok(s) => s,
            Err(e) => return tracing::debug!(%peer, error = %e, "https connection dropped"),
        },
        None => PublicStream::Plain(sock),
    };
    let head = match timeout(
        limits.http_head_timeout(),
        read_head(&mut sock, limits.http_head_max_bytes),
    )
    .await
    {
        Err(_) => {
            sh.metrics
                .public_conn(Protocol::Http, PublicResult::Rejected);
            return reject(sock, &response(408, "Request Timeout", "<h1>408</h1>", "")).await;
        }
        Ok(Err(HeadError::Eof | HeadError::Io(_))) => return,
        Ok(Err(e)) => {
            let (code, reason) = e.status();
            sh.metrics
                .public_conn(Protocol::Http, PublicResult::Rejected);
            let body = format!("<h1>{code}</h1><p>{e}</p>");
            return reject(sock, &response(code, reason, &body, "")).await;
        }
        Ok(Ok(h)) => h,
    };

    if let (None, Some(port), true) = (&tls, sh.https_port, sh.cfg.http_redirect) {
        return reject(sock, &redirect_response(&head, port)).await;
    }

    if sh.shutdown.is_cancelled() {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Rejected);
        let r = response(
            503,
            "Service Unavailable",
            "<h1>503</h1><p>server shutting down</p>",
            "Retry-After: 5\r\n",
        );
        return reject(sock, &r).await;
    }

    let Some(tunnel) = sh.registry.lookup_host(&head.host) else {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::NotFound);
        return reject(
            sock,
            &response(404, "Not Found", "<h1>404</h1><p>tunnel not found</p>", ""),
        )
        .await;
    };
    let Ok(permit) = Arc::clone(&tunnel.conn_limit).try_acquire_owned() else {
        let r = response(
            429,
            "Too Many Requests",
            "<h1>429</h1>",
            "Retry-After: 1\r\n",
        );
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Limited);
        return reject(sock, &r).await;
    };

    let bytes = if sh.cfg.forwarded_headers {
        let proto = if tls.is_some() { "https" } else { "http" };
        let trusted = sh.cfg.trusted_proxies.iter().any(|c| c.contains(peer.ip()));
        inject_forwarded(&head, peer.ip(), proto, trusted)
    } else {
        head.bytes
    };
    let conn = PendingConn::new(
        &tunnel,
        sock,
        bytes,
        permit,
        Some(gateway_timeout()),
        &sh.metrics,
    );
    if let Err(p) = pending::submit(&sh, &tunnel, peer, conn, limits.pending_timeout()) {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Rejected);
        // Control channel full or closed: fail fast instead of waiting for the reaper.
        let r = response(
            503,
            "Service Unavailable",
            "<h1>503</h1>",
            "Retry-After: 1\r\n",
        );
        reject(p.socket, &r).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[test]
    fn host_extraction_table() {
        let ok = [
            (
                "GET / HTTP/1.1\r\nHost: Foo.Example.COM\r\n\r\n",
                "foo.example.com",
            ),
            ("GET / HTTP/1.1\r\nhOsT: foo.test:8080\r\n\r\n", "foo.test"),
            ("GET / HTTP/1.1\r\nHost: foo.test.\r\n\r\n", "foo.test"),
            ("GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", "::1"),
        ];
        for (req, want) in ok {
            assert_eq!(
                parse_head(req.as_bytes(), 16384).unwrap().unwrap().host,
                want,
                "{req}"
            );
        }
        let err = |r: &str| parse_head(r.as_bytes(), 16384).unwrap_err();
        assert!(matches!(
            err("GET / HTTP/1.1\r\nAccept: x\r\n\r\n"),
            HeadError::MissingHost
        ));
        assert!(matches!(
            err("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            HeadError::DuplicateHost
        ));
        assert!(matches!(
            err("GET / HTTP/1.1\r\nHost: \r\n\r\n"),
            HeadError::InvalidHost
        ));
        assert!(matches!(
            err("GET / HTTP/1.1\r\nHost: a b\r\n\r\n"),
            HeadError::InvalidHost
        ));
        assert!(matches!(
            err("\x01\x02garbage\r\n\r\n"),
            HeadError::Malformed
        ));
        assert!(parse_head(b"GET / HTTP/1.1\r\nHost: a", 16384)
            .unwrap()
            .is_none());
    }

    #[test]
    fn redirect_keeps_target_and_formats_host_and_port() {
        let head = |host: &str, target: &str| Head {
            host: host.into(),
            target: target.into(),
            raw_host: host.into(),
            head_len: 0,
            bytes: Bytes::new(),
        };
        let text = |h: &Head, port| String::from_utf8(redirect_response(h, port).to_vec()).unwrap();
        let r = text(&head("foo.test", "/a?b=1"), 443);
        assert!(r.starts_with("HTTP/1.1 308 "), "{r}");
        assert!(r.contains("Location: https://foo.test/a?b=1\r\n"), "{r}");
        assert!(text(&head("foo.test", "*"), 8443).contains("Location: https://foo.test:8443/\r\n"));
        assert!(text(&head("::1", "/"), 443).contains("Location: https://[::1]/\r\n"));
    }

    #[tokio::test]
    async fn forwarded_headers_replace_spoofed_ones_and_keep_body() {
        let raw = b"POST /p HTTP/1.1\r\nHost: Foo.test:8080\r\nx-forwarded-for: 6.6.6.6\r\n\
            X-FORWARDED-HOST: evil\r\nAccept: */*\r\n\r\nBODY";
        let (mut a, mut b) = duplex(1024);
        a.write_all(raw).await.unwrap();
        let head = read_head(&mut b, 16384).await.unwrap();
        let out = inject_forwarded(&head, "203.0.113.9".parse().unwrap(), "https", false);
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert_eq!(
            text,
            "POST /p HTTP/1.1\r\nHost: Foo.test:8080\r\nAccept: */*\r\n\
             X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: Foo.test:8080\r\n\r\nBODY"
        );
    }

    #[tokio::test]
    async fn trusted_proxy_headers_are_honored_and_extended() {
        let raw = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Forwarded-For: 198.51.100.4, 10.0.0.2\r\n\
            x-forwarded-proto: https\r\nX-Forwarded-Host: app.example.com\r\nAccept: */*\r\n\r\n";
        let (mut a, mut b) = duplex(1024);
        a.write_all(raw).await.unwrap();
        let head = read_head(&mut b, 16384).await.unwrap();
        let out = inject_forwarded(&head, "127.0.0.1".parse().unwrap(), "http", true);
        assert_eq!(
            String::from_utf8(out.to_vec()).unwrap(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nAccept: */*\r\n\
             X-Forwarded-For: 198.51.100.4, 10.0.0.2, 127.0.0.1\r\nX-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: app.example.com\r\n\r\n"
        );

        // A trusted proxy that sent nothing, or junk, gets this listener's own view.
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Proto: gopher\r\n\r\n";
        let (mut a, mut b) = duplex(1024);
        a.write_all(raw).await.unwrap();
        let head = read_head(&mut b, 16384).await.unwrap();
        let text = String::from_utf8(
            inject_forwarded(&head, "::1".parse().unwrap(), "http", true).to_vec(),
        )
        .unwrap();
        assert!(text.contains("X-Forwarded-For: ::1\r\n"), "{text}");
        assert!(text.contains("X-Forwarded-Proto: http\r\n"), "{text}");
        assert!(text.contains("X-Forwarded-Host: a.test\r\n"), "{text}");
        assert!(!text.contains("gopher"), "{text}");
    }

    #[tokio::test]
    async fn head_split_across_reads_keeps_trailing_bytes() {
        let (mut a, mut b) = duplex(64);
        let parts: [&[u8]; 3] = [b"GET /x HTTP/1.1\r\nHo", b"st: foo.te", b"st\r\n\r\nBODY"];
        let writer = tokio::spawn(async move {
            for p in parts {
                a.write_all(p).await.unwrap();
                a.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            a
        });
        let head = read_head(&mut b, 16384).await.unwrap();
        assert_eq!(head.host, "foo.test");
        assert!(head.bytes.ends_with(b"BODY"));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_head_and_early_eof() {
        let (mut a, mut b) = duplex(64 * 1024);
        let mut req = b"GET / HTTP/1.1\r\nHost: a.b\r\nX: ".to_vec();
        req.extend(std::iter::repeat(b'a').take(17 * 1024));
        a.write_all(&req).await.unwrap();
        assert!(matches!(
            read_head(&mut b, 16 * 1024).await,
            Err(HeadError::TooLarge)
        ));

        let (mut a, mut b) = duplex(64);
        a.write_all(b"GET / HT").await.unwrap();
        drop(a);
        assert!(matches!(
            read_head(&mut b, 16 * 1024).await,
            Err(HeadError::Eof)
        ));
    }
}
