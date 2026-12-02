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

use crate::cidr::Cidr;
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

/// A request head after proxy-aware rewriting.
struct Rewritten {
    /// Head (rewritten) plus the untouched body prefix.
    bytes: Bytes,
    /// Visitor address: the right-most `X-Forwarded-For` hop outside `trusted_proxies` when the
    /// peer is a trusted proxy, otherwise the peer itself.
    client_ip: IpAddr,
}

fn header_name_is(name: &[u8], want: &str) -> bool {
    name.trim_ascii().eq_ignore_ascii_case(want.as_bytes())
}

/// Whether the head asks for a protocol upgrade: an `Upgrade` header plus a `Connection`
/// header listing the `upgrade` token.
fn wants_upgrade(lines: &[u8]) -> bool {
    let (mut upgrade, mut connection) = (false, false);
    for line in lines.split(|&b| b == b'\n').skip(1) {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if header_name_is(name, "upgrade") {
            upgrade |= !value.trim_ascii().is_empty();
        } else if header_name_is(name, "connection") {
            connection |= value
                .split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
        }
    }
    upgrade && connection
}

/// Right-most hop of `chain` (peer last) that is not a trusted proxy; `peer` if none parses.
fn visitor_ip(chain: &[String], peer: IpAddr, proxies: &[Cidr]) -> IpAddr {
    for hop in chain.iter().flat_map(|v| v.split(',')).rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        if !proxies.iter().any(|c| c.contains(ip)) {
            return ip;
        }
    }
    peer
}

/// Rewrite only the head; the body prefix after it is passed through untouched.
///
/// With `inject`, every client `X-Forwarded-*` line is removed and our own are appended. When
/// the peer is inside `proxies` (a configured reverse proxy) the removed values are honored:
/// the peer address is appended to the `X-Forwarded-For` chain and the proxy's `Proto`/`Host`
/// win over what this listener saw.
///
/// For a trusted peer the head also gets `Connection: close` (unless it is an upgrade), so a
/// proxy can never reuse one spliced connection for requests that belong to other tunnels.
fn rewrite_head(
    head: &Head,
    peer: IpAddr,
    proto: &str,
    proxies: &[Cidr],
    inject: bool,
) -> Rewritten {
    let trusted = proxies.iter().any(|c| c.contains(peer));
    if !trusted && !inject {
        return Rewritten {
            bytes: head.bytes.clone(),
            client_ip: peer,
        };
    }
    let (h, rest) = head.bytes.split_at(head.head_len);
    // `h` ends with the blank line; httparse guarantees a well-formed head with CRLF endings
    // (a bare-LF head would simply be passed through with our lines appended before the end).
    let body_start = h.strip_suffix(b"\r\n").unwrap_or(h);
    let force_close = trusted && !wants_upgrade(body_start);
    let mut out = Vec::with_capacity(h.len() + 128 + rest.len());
    let mut prior = Upstream::default();
    for (i, line) in body_start.split_inclusive(|&b| b == b'\n').enumerate() {
        let (name, value) = line.split_at(line.iter().position(|&b| b == b':').unwrap_or(0));
        if i > 0 && force_close && header_name_is(name, "connection") {
            continue;
        }
        let kind = if i > 0 { classify(name) } else { None };
        let Some(kind) = kind else {
            out.extend_from_slice(line);
            continue;
        };
        if !inject {
            out.extend_from_slice(line);
        }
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
    let client_ip = if trusted {
        visitor_ip(&prior.chain, peer, proxies)
    } else {
        peer
    };
    if force_close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    if inject {
        prior.chain.push(peer.to_string());
        let proto = prior.proto.as_deref().unwrap_or(proto);
        let host = prior.host.as_deref().unwrap_or(&head.raw_host);
        out.extend_from_slice(
            format!(
                "X-Forwarded-For: {}\r\nX-Forwarded-Proto: {proto}\r\nX-Forwarded-Host: {host}\r\n",
                prior.chain.join(", ")
            )
            .as_bytes(),
        );
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(rest);
    Rewritten {
        bytes: Bytes::from(out),
        client_ip,
    }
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

    let proto = if tls.is_some() { "https" } else { "http" };
    let Rewritten { bytes, client_ip } = rewrite_head(
        &head,
        peer.ip(),
        proto,
        &sh.cfg.trusted_proxies,
        sh.cfg.forwarded_headers,
    );
    let visitor = SocketAddr::new(client_ip, peer.port());
    tracing::debug!(%peer, client_ip = %visitor.ip(), host = %tunnel.hostname, "public connection admitted");
    let conn = PendingConn::new(
        &tunnel,
        sock,
        bytes,
        permit,
        Some(gateway_timeout()),
        &sh.metrics,
    );
    if let Err(p) = pending::submit(&sh, &tunnel, visitor, conn, limits.pending_timeout()) {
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

    fn proxies() -> Vec<Cidr> {
        ["127.0.0.1/32", "::1/128", "10.0.0.0/8"]
            .iter()
            .map(|c| c.parse().unwrap())
            .collect()
    }

    async fn head_of(raw: &[u8]) -> Head {
        let (mut a, mut b) = duplex(4096);
        a.write_all(raw).await.unwrap();
        read_head(&mut b, 16384).await.unwrap()
    }

    #[tokio::test]
    async fn client_ip_is_rightmost_untrusted_hop_for_trusted_peers_only() {
        let raw =
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 198.51.100.4, 10.0.0.2\r\n\r\n";
        let head = head_of(raw).await;
        let ip = |peer: &str, inject| {
            rewrite_head(&head, peer.parse().unwrap(), "http", &proxies(), inject).client_ip
        };
        let want: IpAddr = "198.51.100.4".parse().unwrap();
        assert_eq!(ip("127.0.0.1", true), want);
        assert_eq!(ip("127.0.0.1", false), want);
        // Spoofed XFF from an untrusted peer is ignored.
        let spoof: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(ip("203.0.113.9", true), spoof);
        assert_eq!(ip("203.0.113.9", false), spoof);
        // A spoofed left-most hop does not win over the right-most untrusted one.
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.4\r\n\
            X-Forwarded-For: 10.0.0.2\r\n\r\n";
        let r = rewrite_head(
            &head_of(raw).await,
            "127.0.0.1".parse().unwrap(),
            "http",
            &proxies(),
            true,
        );
        assert_eq!(r.client_ip, want);
        // All hops trusted, junk, or absent: fall back to the peer.
        for xff in ["10.0.0.2", "unknown", ""] {
            let raw = format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: {xff}\r\n\r\n");
            let r = rewrite_head(
                &head_of(raw.as_bytes()).await,
                "127.0.0.1".parse().unwrap(),
                "http",
                &proxies(),
                true,
            );
            assert_eq!(
                r.client_ip,
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "{xff:?}"
            );
        }
    }

    #[tokio::test]
    async fn trusted_proxy_head_is_forced_to_connection_close() {
        let rewrite = |raw: &'static [u8], peer: &'static str, inject: bool| async move {
            let head = head_of(raw).await;
            let out = rewrite_head(&head, peer.parse().unwrap(), "http", &proxies(), inject).bytes;
            String::from_utf8(out.to_vec()).unwrap()
        };
        let raw: &[u8] =
            b"POST / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\n\
            connection: TE\r\n\r\nBODY";
        for inject in [true, false] {
            let text = rewrite(raw, "127.0.0.1", inject).await;
            assert_eq!(text.matches("onnection:").count(), 1, "{text}");
            assert!(text.contains("Connection: close\r\n"), "{text}");
            assert!(!text.contains("keep-alive"), "{text}");
            assert!(text.ends_with("\r\n\r\nBODY"), "{text}");
        }
        // No Connection header at all still gets close.
        let text = rewrite(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", "10.1.2.3", true).await;
        assert!(text.contains("Connection: close\r\n"), "{text}");
        // WebSocket upgrade keeps its Connection header untouched.
        let ws: &[u8] = b"GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\
            Connection: keep-alive, Upgrade\r\n\r\n";
        let text = rewrite(ws, "127.0.0.1", true).await;
        assert!(
            text.contains("Connection: keep-alive, Upgrade\r\n"),
            "{text}"
        );
        assert!(!text.contains("Connection: close"), "{text}");
        // `Upgrade` without a matching `Connection` token is not an upgrade.
        let bogus: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n";
        assert!(rewrite(bogus, "127.0.0.1", true)
            .await
            .contains("Connection: close"));
        // Untrusted peers keep their Connection header.
        let text = rewrite(raw, "203.0.113.9", true).await;
        assert!(text.contains("Connection: keep-alive\r\n"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
        // Untrusted with injection off: head is byte-identical.
        assert_eq!(rewrite(raw, "203.0.113.9", false).await.as_bytes(), raw);
    }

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
        let out = rewrite_head(&head, "203.0.113.9".parse().unwrap(), "https", &[], true).bytes;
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
        let out = rewrite_head(
            &head,
            "127.0.0.1".parse().unwrap(),
            "http",
            &proxies(),
            true,
        )
        .bytes;
        assert_eq!(
            String::from_utf8(out.to_vec()).unwrap(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nAccept: */*\r\nConnection: close\r\n\
             X-Forwarded-For: 198.51.100.4, 10.0.0.2, 127.0.0.1\r\nX-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: app.example.com\r\n\r\n"
        );

        // A trusted proxy that sent nothing, or junk, gets this listener's own view.
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Proto: gopher\r\n\r\n";
        let (mut a, mut b) = duplex(1024);
        a.write_all(raw).await.unwrap();
        let head = read_head(&mut b, 16384).await.unwrap();
        let text = String::from_utf8(
            rewrite_head(&head, "::1".parse().unwrap(), "http", &proxies(), true)
                .bytes
                .to_vec(),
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
