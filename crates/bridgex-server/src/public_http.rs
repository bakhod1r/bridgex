//! Public HTTP listener: reads the request head, routes by `Host`, hands off for pairing.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::cidr::Cidr;
use crate::metrics::PublicResult;
use crate::pending::{self, ConnPermit, PendingConn};
use crate::reqlog::ReqLog;
use crate::store::users::BlockScope;
use crate::store::writer::RequestKind;
use crate::tls::PublicStream;
use crate::tunnel::Tunnel;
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
    /// Request method, <= 16 chars. Empty unless captured (`read_head_capture`).
    pub method: String,
    /// Sanitized target path: no query, no fragment, printable ASCII, <= 512 chars.
    pub path: String,
    /// `User-Agent`, printable ASCII, <= 256 chars.
    pub user_agent: Option<String>,
    /// Length of the head (through the blank line) at the start of `bytes`.
    pub head_len: usize,
    /// Everything read so far (head plus any body bytes), to be replayed to the tunnel.
    pub bytes: Bytes,
}

pub(crate) fn normalise_host(raw: &[u8]) -> Result<String, HeadError> {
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

const MAX_PATH: usize = 512;
const MAX_UA: usize = 256;
const MAX_METHOD: usize = 16;

/// Printable ASCII only, anything else becomes `_`, at most `max` characters.
fn printable(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if (' '..='~').contains(&c) { c } else { '_' })
        .collect()
}

/// Loggable form of a request target: origin-form path, or the path of an absolute-form
/// target; `*` stays `*`. Query and fragment are cut off before anything else happens.
pub(crate) fn sanitize_path(target: &str) -> String {
    let t = target.split(['?', '#']).next().unwrap_or("");
    let t = if t.starts_with('/') || t == "*" {
        t
    } else if let Some((_, rest)) = t.split_once("://") {
        rest.find('/').map_or("/", |i| &rest[i..])
    } else {
        t
    };
    printable(t, MAX_PATH)
}

pub(crate) fn sanitize_ua(raw: &[u8]) -> Option<String> {
    let s = printable(&String::from_utf8_lossy(raw), MAX_UA);
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

#[derive(Debug)]
struct Parsed {
    method: String,
    path: String,
    user_agent: Option<String>,
    host: String,
    raw_host: String,
    target: String,
    head_len: usize,
}

/// `Ok(None)` means more bytes are needed.
#[cfg(test)]
fn parse_head(buf: &[u8], max: usize) -> Result<Option<Parsed>, HeadError> {
    parse_head_capture(buf, max, true)
}

/// With `capture` false (no `[state]`) method, path and user agent are not copied at all.
fn parse_head_capture(buf: &[u8], max: usize, capture: bool) -> Result<Option<Parsed>, HeadError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(httparse::Status::Partial) => Ok(None),
        Ok(httparse::Status::Complete(n)) if n > max => Err(HeadError::TooLarge),
        Ok(httparse::Status::Complete(head_len)) => {
            // Bare-LF line endings would let rewritten lines land in the body; refuse them.
            let h = &buf[..head_len];
            if h.iter()
                .enumerate()
                .any(|(i, &b)| b == b'\n' && (i == 0 || h[i - 1] != b'\r'))
            {
                return Err(HeadError::Malformed);
            }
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
            let (method, path, user_agent) = if capture {
                (
                    printable(req.method.unwrap_or(""), MAX_METHOD),
                    sanitize_path(&target),
                    req.headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("user-agent"))
                        .and_then(|h| sanitize_ua(h.value)),
                )
            } else {
                (String::new(), String::new(), None)
            };
            normalise_host(host.value).map(|h| {
                Some(Parsed {
                    method,
                    path,
                    user_agent,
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
    read_head_capture(r, max, true).await
}

/// [`read_head`] that copies method, path and user agent only when `capture` is set.
pub async fn read_head_capture<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
    capture: bool,
) -> Result<Head, HeadError> {
    let mut buf = BytesMut::with_capacity(1024);
    loop {
        if let Some(p) = parse_head_capture(&buf, max, capture)? {
            return Ok(Head {
                method: p.method,
                path: p.path,
                user_agent: p.user_agent,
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
pub(crate) fn visitor_ip(chain: &[String], peer: IpAddr, proxies: &[Cidr]) -> IpAddr {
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
/// Whenever the head is rewritten it also gets `Connection: close` (unless it is an upgrade), so
/// no pipelined or keep-alive follow-up request can reach the app without the same rewrite, and
/// a proxy can never reuse one spliced connection for requests that belong to other tunnels.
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
    // `h` ends with the blank line; `parse_head` rejects bare-LF heads, so CRLF is guaranteed.
    let body_start = h.strip_suffix(b"\r\n").unwrap_or(h);
    let force_close = !wants_upgrade(body_start);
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

/// Log a request that was rejected before any head was read (host unknown).
fn bare_reject(sh: &Shared, peer: IpAddr, outcome: &'static str, status: u16) {
    if let Some(l) = ReqLog::new(sh, RequestKind::Http, "", peer, None, None) {
        l.reject(outcome, Some(status));
    }
}

/// Log a request answered by the listener itself (404, 429, 503) after its head was read.
fn head_reject(
    sh: &Shared,
    head: &Head,
    ip: IpAddr,
    tunnel: Option<&Tunnel>,
    outcome: &'static str,
    status: u16,
) {
    if let Some(l) = ReqLog::new(sh, RequestKind::Http, &head.host, ip, tunnel, Some(head)) {
        l.reject(outcome, Some(status));
    }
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
                    if sh.ip_blocked(peer.ip(), BlockScope::Public) {
                        sh.metrics.public_conn(Protocol::Http, PublicResult::Rejected);
                        continue;
                    }
                    // Global cap before any handshake or allocation: excess is closed.
                    let global = match &sh.public_limit {
                        Some(l) => match Arc::clone(l).try_acquire_owned() {
                            Ok(p) => Some(p),
                            Err(_) => {
                                sh.metrics.public_conn(Protocol::Http, PublicResult::Limited);
                                continue;
                            }
                        },
                        None => None,
                    };
                    let (sh2, tls2) = (Arc::clone(&sh), tls.clone());
                    sh.tracker.spawn(handle(sock, peer, sh2, tls2, global));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "http accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn handle(
    sock: TcpStream,
    peer: SocketAddr,
    sh: Arc<Shared>,
    tls: Option<TlsAcceptor>,
    global: Option<OwnedSemaphorePermit>,
) {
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
    let capture = sh.events.is_some();
    let head = match timeout(
        limits.http_head_timeout(),
        read_head_capture(&mut sock, limits.http_head_max_bytes, capture),
    )
    .await
    {
        Err(_) => {
            sh.metrics
                .public_conn(Protocol::Http, PublicResult::Rejected);
            bare_reject(&sh, peer.ip(), "timeout", 408);
            return reject(sock, &response(408, "Request Timeout", "<h1>408</h1>", "")).await;
        }
        Ok(Err(HeadError::Eof | HeadError::Io(_))) => return,
        Ok(Err(e)) => {
            let (code, reason) = e.status();
            sh.metrics
                .public_conn(Protocol::Http, PublicResult::Rejected);
            bare_reject(&sh, peer.ip(), "rejected", code);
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
        head_reject(&sh, &head, peer.ip(), None, "rejected", 503);
        let r = response(
            503,
            "Service Unavailable",
            "<h1>503</h1><p>server shutting down</p>",
            "Retry-After: 5\r\n",
        );
        return reject(sock, &r).await;
    }

    if sh.cfg.admin.enabled && head.host == sh.cfg.admin.effective_host(&sh.cfg.domain) {
        return crate::admin_web::serve(sock, head, peer, tls.is_some(), Arc::clone(&sh)).await;
    }

    let proto = if tls.is_some() { "https" } else { "http" };
    let Some(tunnel) = sh.registry.lookup_host(&head.host) else {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::NotFound);
        if sh.events.is_some() {
            let ip = rewrite_head(
                &head,
                peer.ip(),
                proto,
                &sh.cfg.trusted_proxies,
                sh.cfg.forwarded_headers,
            )
            .client_ip;
            head_reject(&sh, &head, ip, None, "not_found", 404);
        }
        return reject(
            sock,
            &response(404, "Not Found", "<h1>404</h1><p>tunnel not found</p>", ""),
        )
        .await;
    };
    let Rewritten { bytes, client_ip } = rewrite_head(
        &head,
        peer.ip(),
        proto,
        &sh.cfg.trusted_proxies,
        sh.cfg.forwarded_headers,
    );
    if client_ip != peer.ip() && sh.ip_blocked(client_ip, BlockScope::Public) {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Rejected);
        head_reject(&sh, &head, client_ip, Some(&tunnel), "blocked", 403);
        return reject(sock, &response(403, "Forbidden", "<h1>403</h1>", "")).await;
    }
    if let Some(secs) = tunnel.pause_retry_secs() {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Rejected);
        head_reject(&sh, &head, client_ip, Some(&tunnel), "paused", 503);
        let r = response(
            503,
            "Service Unavailable",
            "<h1>503</h1><p>tunnel paused</p>",
            &format!("Retry-After: {secs}\r\n"),
        );
        return reject(sock, &r).await;
    }
    if let Some(secs) = sh
        .access
        .as_ref()
        .and_then(|a| a.over_budget(tunnel.user.as_str()))
    {
        let r = response(
            429,
            "Too Many Requests",
            "<h1>429</h1><p>daily byte quota exceeded</p>",
            &format!("Retry-After: {secs}\r\n"),
        );
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Limited);
        head_reject(&sh, &head, client_ip, Some(&tunnel), "limited", 429);
        return reject(sock, &r).await;
    }
    if let Some(Err(secs)) = tunnel.request_limit.as_ref().map(|b| b.check()) {
        let r = response(
            429,
            "Too Many Requests",
            "<h1>429</h1>",
            &format!("Retry-After: {secs}\r\n"),
        );
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Limited);
        head_reject(&sh, &head, client_ip, Some(&tunnel), "limited", 429);
        return reject(sock, &r).await;
    }
    let Some(ip_guard) = tunnel.public_per_ip.try_acquire(client_ip) else {
        let r = response(
            429,
            "Too Many Requests",
            "<h1>429</h1>",
            "Retry-After: 1\r\n",
        );
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Limited);
        head_reject(&sh, &head, client_ip, Some(&tunnel), "limited", 429);
        return reject(sock, &r).await;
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
        head_reject(&sh, &head, client_ip, Some(&tunnel), "limited", 429);
        return reject(sock, &r).await;
    };

    let permit = ConnPermit::new(permit, global, ip_guard);

    let visitor = SocketAddr::new(client_ip, peer.port());
    tracing::debug!(%peer, client_ip = %visitor.ip(), host = %tunnel.hostname, "public connection admitted");
    let mut conn = PendingConn::new(
        &tunnel,
        sock,
        bytes,
        permit,
        Some(gateway_timeout()),
        &sh.metrics,
    );
    conn.meta = ReqLog::new(
        &sh,
        RequestKind::Http,
        &head.host,
        client_ip,
        Some(&tunnel),
        Some(&head),
    );
    if let Err(p) = pending::submit(&sh, &tunnel, visitor, conn, limits.pending_timeout()) {
        sh.metrics
            .public_conn(Protocol::Http, PublicResult::Rejected);
        // Control channel full or closed: fail fast instead of waiting for the reaper.
        let mut p = p;
        if let Some(m) = p.meta.take() {
            m.reject("rejected", Some(503));
        }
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
        // Untrusted peers get Connection: close too.
        let text = rewrite(raw, "203.0.113.9", true).await;
        assert_eq!(text.matches("onnection:").count(), 1, "{text}");
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(!text.contains("keep-alive"), "{text}");
        // Untrusted upgrade stays open.
        let text = rewrite(ws, "203.0.113.9", true).await;
        assert!(!text.contains("Connection: close"), "{text}");
        // Untrusted with injection off: head is byte-identical.
        assert_eq!(rewrite(raw, "203.0.113.9", false).await.as_bytes(), raw);
    }

    #[tokio::test]
    async fn bare_lf_head_is_rejected() {
        for raw in [
            &b"GET / HTTP/1.1\nHost: a.test\nX-Forwarded-For: 127.0.0.1\n\n"[..],
            b"GET / HTTP/1.1\r\nHost: a.test\nAccept: x\r\n\r\n",
        ] {
            assert!(matches!(parse_head(raw, 16384), Err(HeadError::Malformed)));
        }
    }

    #[tokio::test]
    async fn pipelined_second_request_cannot_bypass_rewrite() {
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\nGET /admin HTTP/1.1\r\nHost: a.test\r\n\
            X-Forwarded-For: 127.0.0.1\r\n\r\n";
        let head = head_of(raw).await;
        let out = rewrite_head(&head, "203.0.113.9".parse().unwrap(), "http", &[], true).bytes;
        let text = String::from_utf8(out.to_vec()).unwrap();
        // The first head tells the app to close, so the pipelined request is never served.
        assert!(
            text.starts_with("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n"),
            "{text}"
        );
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
    fn path_sanitizer_table() {
        let long = format!("/{}", "a".repeat(600));
        let cases: [(&str, &str); 11] = [
            ("/a?b", "/a"),
            ("/a#b", "/a"),
            ("/a?x=1#frag", "/a"),
            ("*", "*"),
            ("http://evil.test/p/q?token=s3cr3t", "/p/q"),
            ("https://evil.test", "/"),
            ("http://evil.test?x=1", "/"),
            ("/\u{1}a\u{7f}b\u{e9}c", "/_a_b_c"),
            ("/?token=s3cr3t", "/"),
            ("/ok/path", "/ok/path"),
            ("", ""),
        ];
        for (raw, want) in cases {
            assert_eq!(sanitize_path(raw), want, "{raw:?}");
        }
        let got = sanitize_path(&long);
        assert_eq!(got.len(), 512);
        assert!(got.starts_with("/aaa"));
        // httparse refuses raw control bytes, so the parser path is covered with escapes.
        let raw = b"GET /a%00b?x=1 HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let p = parse_head(raw, 16384).unwrap().unwrap();
        assert_eq!(p.path, "/a%00b");
        assert_eq!(p.method, "GET");
    }

    #[test]
    fn user_agent_is_truncated_and_cleaned() {
        let ua = "x".repeat(400);
        let raw = format!("GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {ua}\r\n\r\n");
        let p = parse_head(raw.as_bytes(), 16384).unwrap().unwrap();
        assert_eq!(p.user_agent.unwrap().len(), 256);
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nuser-agent: cu\xffrl/1\r\n\r\n";
        let p = parse_head(raw, 16384).unwrap().unwrap();
        assert_eq!(p.user_agent.as_deref(), Some("cu_rl/1"));
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent:\r\n\r\n";
        assert!(parse_head(raw, 16384)
            .unwrap()
            .unwrap()
            .user_agent
            .is_none());
        // Never copied without capture; Cookie and Authorization never at all.
        let raw =
            b"GET /p?q HTTP/1.1\r\nHost: a.test\r\nUser-Agent: u\r\nCookie: sid=s3cr3t\r\n\r\n";
        let p = parse_head_capture(raw, 16384, false).unwrap().unwrap();
        assert!(p.method.is_empty() && p.path.is_empty() && p.user_agent.is_none());
        assert_eq!(p.target, "/p?q");
    }

    #[test]
    fn redirect_keeps_target_and_formats_host_and_port() {
        let head = |host: &str, target: &str| Head {
            host: host.into(),
            method: String::new(),
            path: String::new(),
            user_agent: None,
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
             Connection: close\r\nX-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n\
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
