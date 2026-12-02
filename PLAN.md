# bridgex — Implementation Plan

Clean-room Rust (tokio) reimplementation of the *idea* behind jprq (ngrok-like tunnel).
Upstream has no license: **read for concepts only, never copy code, names of internals, or structure verbatim.**

- Repo: `bakhod1r/bridgex`
- Workspace root: `System Design/Tunnel/`
- Rust edition 2021, MSRV 1.80, `#![forbid(unsafe_code)]` in every crate.
- One phase per agent run. Each phase ends green on `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --workspace`.

---

## 1. Architecture overview

```
 browser ──HTTP/HTTPS──► server :80/:443 ──(Host lookup)──► Tunnel
                                    │                         │
                                    │  ConnectionReceived{id} │ (control conn, :4321)
                                    ▼                         ▼
                              pending map ◄── data conn ── client ──► localhost:PORT
                              (id → public socket)   (Pair{id} on private port)
```

1. Client dials control port `4321`, sends `Hello` then `OpenTunnel`.
2. Server authenticates, allocates tunnel: private port (data conns) and, for TCP, a public port. Replies `TunnelOpened`.
3. Public conn arrives (HTTP via Host header on :80/:443, or TCP on public port). Server assigns random `u64` conn id, stores the socket in a pending map with deadline, sends `ConnectionReceived{conn_id, client_ip, client_port}` on control conn.
4. Client dials local service and server private port, sends `Pair{conn_id}` frame, then raw bidirectional copy (`tokio::io::copy_bidirectional`).
5. Server matches id → pending socket, replays buffered request head bytes, splices.

### Upstream flaws and fixes

| Upstream flaw | bridgex fix |
|---|---|
| `sleep(10ms)` polling copy loop | `tokio::io::copy_bidirectional`, event-driven |
| Global maps without locks | `DashMap` / owned registry with `Arc` |
| Partial reads assumed complete | Length-prefixed framing via `read_exact`; HTTP head read until `\r\n\r\n` with cap |
| Naive Host parse | `httparse` with 16 KiB head limit, lowercase, strip port, validate |
| Pairing by 2-byte client port (collisions, spoofable) | Random `u64` id from `rand::rngs::OsRng`, single-use, deadline |
| No heartbeat | `Ping/Pong` every 15 s, drop after 45 s silence |
| No limits | Per-user tunnel cap, per-tunnel `Semaphore` for conns, pending-conn timeout |

---

## 2. Workspace layout

```
Tunnel/
├── Cargo.toml                 # [workspace], shared deps, profile.release (lto="thin", codegen-units=1, strip=true)
├── rust-toolchain.toml        # channel = "stable", components = ["rustfmt","clippy"]
├── rustfmt.toml               # edition = "2021", max_width = 100
├── deny.toml                  # cargo-deny: licenses + advisories (phase 7)
├── Dockerfile
├── .github/workflows/ci.yml
├── .github/workflows/release.yml
├── config/server.example.toml
├── config/tokens.example.toml
├── crates/
│   ├── bridgex-proto/
│   │   └── src/{lib.rs, frame.rs, message.rs, codec.rs, subdomain.rs, error.rs}
│   ├── bridgex-server/
│   │   ├── src/{main.rs, lib.rs, config.rs, auth/{mod.rs,token_file.rs,github.rs},
│   │   │        registry.rs, tunnel.rs, pending.rs, control.rs, public_http.rs,
│   │   │        public_tcp.rs, data.rs, tls.rs, ports.rs, metrics.rs, shutdown.rs}
│   │   └── tests/{e2e_http.rs, e2e_tcp.rs, limits.rs, common/mod.rs}
│   ├── bridgex-client/
│   │   └── src/{main.rs, lib.rs, cli.rs, config.rs, session.rs, forward.rs, reconnect.rs}
│   └── bridgex-debug/         # phase 7
│       └── src/main.rs
└── PLAN.md
```

`bridgex-server` and `bridgex-client` each expose a `lib.rs` (logic) + thin `main.rs` so integration tests can start both in-process.

## 3. Dependencies

Root `Cargo.toml` `[workspace.dependencies]` (pin minor versions):

| Crate | Used by | Purpose |
|---|---|---|
| `tokio` (`full`) | all | runtime, net, io, time, signal, sync |
| `tokio-util` (`codec`, `rt`) | proto, server | `CancellationToken`, `TaskTracker`, optional `LengthDelimitedCodec` |
| `bytes` | proto | buffers |
| `serde`, `serde_json` | proto, server, client | messages, config |
| `thiserror` | proto, server, client | error enums |
| `anyhow` | binaries only (`main.rs`) | top-level errors |
| `tracing`, `tracing-subscriber` (`env-filter`, `json`) | server, client | logs |
| `httparse` | server | Host header parsing |
| `dashmap` | server | concurrent registry/pending maps |
| `tokio-rustls`, `rustls-pemfile` | server | TLS on :443 |
| `rand` | server | conn ids, random subdomains |
| `prometheus` | server | metrics registry |
| `hyper` (`server`,`http1`) + `hyper-util` | server | tiny `/metrics` + `/healthz` admin endpoint |
| `toml` | server, client | config files |
| `clap` (`derive`, `env`) | server, client, debug | CLI |
| `dirs` | client | `~/.config/bridgex/` |
| `subtle` | server | constant-time token compare |
| `sha2`, `hex` | server | store token hashes, not plaintext |
| `reqwest` (`rustls-tls`, `json`) | server (phase 6) | GitHub OAuth |
| dev: `tokio` test-util, `reqwest`, `tempfile` | tests | e2e |

---

## 4. Wire protocol (`bridgex-proto`)

### 4.1 Framing

```
+----------------+---------------------------+
| u32 BE length  | JSON payload (UTF-8)      |
+----------------+---------------------------+
```

- `MAX_FRAME = 64 KiB`; larger → `ProtoError::FrameTooLarge`, connection closed.
- Read: `read_exact(4)` → len → check cap → `read_exact(len)` → `serde_json::from_slice`.
- Write: serialize to `Vec`, write len + payload in one `write_all`, then `flush`.
- `PROTOCOL_VERSION: u16 = 1`. Every connection's first frame is `Hello`; server rejects mismatched major with `Error{code: VersionMismatch}`.

```rust
pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T, ProtoError>;
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<(), ProtoError>;
```

### 4.2 Messages

Internally tagged enums (`#[serde(tag = "type", rename_all = "snake_case")]`), `#[serde(deny_unknown_fields)]` off so newer minor versions can add optional fields.

```rust
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol { Http, Tcp }

/// client → server, control conn
pub enum ClientMsg {
    Hello      { version: u16, client: String },          // "bridgex-client/0.1.0"
    OpenTunnel { protocol: Protocol, subdomain: Option<String>,
                 cname: Option<String>, token: String },
    Ping       { nonce: u64 },
    Pong       { nonce: u64 },
    Close,
}

/// server → client, control conn
pub enum ServerMsg {
    Welcome           { version: u16, server: String, heartbeat_secs: u32 },
    TunnelOpened      { tunnel_id: String, hostname: String, protocol: Protocol,
                        public_port: Option<u16>, private_port: u16 },
    ConnectionReceived{ conn_id: u64, client_ip: IpAddr, client_port: u16 },
    Ping              { nonce: u64 },
    Pong              { nonce: u64 },
    Error             { code: ErrorCode, message: String },
    Shutdown          { reason: String, retry_after_secs: u32 },
}

/// client → server, first (only) frame on data conn to private port
pub struct Pair { pub conn_id: u64, pub tunnel_id: String }

pub enum ErrorCode {
    VersionMismatch, Unauthorized, SubdomainInvalid, SubdomainTaken,
    TunnelLimit, ConnLimit, RateLimited, Internal,
}
```

Error replaces upstream's `error` string field in `TunnelOpened`. Rate limiting signalled by not sending `ConnectionReceived` (public side gets 429/close), so no `rate_limited` flag needed.

### 4.3 Subdomain validation (`subdomain.rs`)

- Lowercase ASCII; regex-free check: `^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$`, length 3–63.
- No `--` at positions 2–3 (punycode `xn--`).
- Reserved list: `www, api, admin, mail, ftp, ns1, ns2, status, metrics, dashboard, bridgex, root, localhost`.
- `None` → server generates random 8-char `[a-z0-9]`, retry on collision (max 5).
- `cname` (custom domain): valid hostname, ≤253 chars, each label rule above; verified by DNS CNAME lookup in phase 6 (accepted unverified only if `allow_unverified_cname = true`).

---

## 5. Server design (`bridgex-server`)

### 5.1 Config (`config.rs`, TOML + CLI overrides)

```toml
domain          = "bridgex.example.com"
control_addr    = "0.0.0.0:4321"
http_addr       = "0.0.0.0:80"
https_addr      = "0.0.0.0:443"     # optional
admin_addr      = "127.0.0.1:9090"  # /metrics, /healthz
tls_cert        = "/etc/bridgex/fullchain.pem"
tls_key         = "/etc/bridgex/privkey.pem"
private_port_range = [20000, 29999]
public_tcp_port_range = [30000, 39999]
tokens_file     = "/etc/bridgex/tokens.toml"
[limits]
tunnels_per_user      = 3
conns_per_tunnel      = 64
pending_timeout_secs  = 10
http_head_max_bytes   = 16384
http_head_timeout_secs= 5
heartbeat_secs        = 15
heartbeat_miss_limit  = 3
shutdown_grace_secs   = 30
```

### 5.2 Core types

```rust
struct Registry {
    by_host:  DashMap<String, Arc<Tunnel>>,   // "foo.bridgex.example.com" or cname
    by_id:    DashMap<String, Arc<Tunnel>>,
    per_user: DashMap<UserId, usize>,         // inc/dec under entry() lock
    ports:    PortAllocator,                  // Mutex<BTreeSet<u16>> free list
}

struct Tunnel {
    id: String, user: UserId, hostname: String, protocol: Protocol,
    private_port: u16, public_port: Option<u16>,
    control_tx: mpsc::Sender<ServerMsg>,      // single writer task owns control socket write half
    pending: DashMap<u64, PendingConn>,
    conn_limit: Arc<Semaphore>,
    cancel: CancellationToken,                // child of global shutdown token
}

struct PendingConn {
    socket: PublicStream,                     // enum { Plain(TcpStream), Tls(TlsStream<TcpStream>) }
    prefix: Bytes,                            // already-read HTTP head bytes to replay
    permit: OwnedSemaphorePermit,
    created: Instant,
}
```

- `Tunnel` removal is RAII: a `TunnelGuard` dropped when the control task ends removes host/id entries, decrements `per_user`, returns ports, cancels token. Prevents leaks on any exit path.
- Control socket: split into read loop + writer task fed by `mpsc` (bounded 256). Nobody else touches the socket.

### 5.3 Control flow (`control.rs`)

1. Accept on :4321 → `timeout(5s, read Hello)` → send `Welcome`.
2. `timeout(5s, read OpenTunnel)` → `auth.verify(token) -> Result<UserId>`.
3. Check `per_user < tunnels_per_user` → else `Error{TunnelLimit}`.
4. Validate/claim hostname (`by_host.entry()` vacant → insert; occupied → `SubdomainTaken`).
5. Allocate private port, bind `TcpListener`; for TCP also public port listener. Spawn `data.rs` acceptor and (TCP) `public_tcp.rs` acceptor, both tied to `tunnel.cancel`.
6. Send `TunnelOpened`. Enter loop: `select!` on read frame, heartbeat ticker, cancel token.
7. Heartbeat: send `Ping{nonce}` every `heartbeat_secs`; track `last_seen` updated on any inbound frame; if `now - last_seen > heartbeat_secs * miss_limit` → close.

### 5.4 Public HTTP (`public_http.rs`)

1. Accept on :80 (and :443 after TLS handshake with `timeout(5s)`).
2. Read into `BytesMut` until `httparse::Request::parse` returns `Complete` or buffer > `http_head_max_bytes` (→ 431) or timeout (→ 408). Loop handles partial reads.
3. Extract `Host` (case-insensitive), strip `:port`, lowercase, trim trailing `.`. Missing → 400.
4. `registry.by_host.get(host)` → none → 404 with small HTML body "tunnel not found".
5. `tunnel.conn_limit.clone().try_acquire_owned()` → fail → 429 + `Retry-After: 1`.
6. Optional: inject `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` — phase 5 (rewrite head only, body untouched).
7. `conn_id = OsRng.next_u64()` (retry if present), insert `PendingConn`, send `ConnectionReceived` via `control_tx.try_send` (full → 503).
8. Spawn reaper: `sleep(pending_timeout)`; if id still in `pending` → remove, write 504, drop. (Alternatively one periodic sweeper per tunnel every 1 s; pick per-conn `tokio::spawn` + `sleep` for simplicity.)

HTTP is proxied at TCP level per connection: keep-alive requests on the same public socket all go through the same paired data conn (Host is only read from the first request — documented limitation, same as upstream).

### 5.5 Public TCP (`public_tcp.rs`)

Accept on tunnel's public port → same steps 5, 7, 8 without HTTP parsing; `prefix` empty; on timeout just close.

### 5.6 Data conns (`data.rs`)

1. Accept on tunnel's private port → `timeout(5s, read_frame::<Pair>)`.
2. Verify `pair.tunnel_id == tunnel.id`; `tunnel.pending.remove(&conn_id)` → none → close (late/unknown/forged).
3. Write `prefix` to data conn, then `copy_bidirectional(public, data)`. Permit dropped at end. Record bytes in metrics.
4. Optional idle timeout (wrap streams; 10 min no traffic → close) — phase 5.

Security note: private ports are reachable by anyone; the unguessable 64-bit single-use id + 10 s window + tunnel_id check is the pairing auth. Phase 6 option: HMAC(conn_id, session_secret) in `Pair`.

### 5.7 Auth

- `trait Authenticator: Send + Sync { async fn verify(&self, token: &str) -> Result<UserId, AuthError>; }` (use `async-trait` or return `BoxFuture`).
- Phase 2 `TokenFileAuth`: `tokens.toml` holds `[[user]] id = "alice" token_sha256 = "<hex>"`. Load at start, reload on `SIGHUP`. Compare hash with `subtle::ConstantTimeEq`.
- Phase 6 `GithubAuth`: device flow — see phase 6.

### 5.8 Metrics (`metrics.rs`)

Prometheus registry served on `admin_addr`:
`bridgex_tunnels_active{protocol}`, `bridgex_control_conns_total`, `bridgex_public_conns_total{protocol,result}` (result: paired/not_found/limited/timeout), `bridgex_pending_conns`, `bridgex_bytes_total{direction}`, `bridgex_pair_latency_seconds` (histogram), `bridgex_auth_failures_total`.
`/healthz` → 200 `ok` while not shutting down, 503 after.

### 5.9 Graceful shutdown (`shutdown.rs`)

- Root `CancellationToken` + `TaskTracker`. `SIGINT`/`SIGTERM` → cancel.
- On cancel: stop all acceptors; send `Shutdown{reason, retry_after_secs: 5}` to every control conn; stop creating new pending; let in-flight `copy_bidirectional` run up to `shutdown_grace_secs`; then `tracker.close(); timeout(grace, tracker.wait())`; exit.

---

## 6. Client design (`bridgex-client`)

### 6.1 CLI (`cli.rs`, clap derive)

```
bridgex auth <TOKEN>                              # saves ~/.config/bridgex/config.toml (0600)
bridgex http <PORT> [-s|--subdomain NAME] [--cname HOST] [--local-host 127.0.0.1]
bridgex tcp  <PORT> [--local-host 127.0.0.1]
global: --server <host:port> (env BRIDGEX_SERVER, default from config)  --token (env BRIDGEX_TOKEN)
        -v/-q, --log-format pretty|json, --no-reconnect
```

Prints on open:
```
bridgex  http  https://foo.bridgex.example.com  ->  127.0.0.1:3000
```

Phase 6: `bridgex auth --github` (device flow).

### 6.2 Session (`session.rs`)

1. Dial control, `Hello` → `Welcome` (version check), `OpenTunnel` → `TunnelOpened` | `Error`.
2. Loop `select!`: frames, ctrl-c, heartbeat watchdog.
   - `ConnectionReceived` → spawn `forward::handle(conn_id)`.
   - `Ping` → reply `Pong`. Server silent > `3 × heartbeat` → treat as disconnect.
   - `Shutdown` → reconnect after `retry_after_secs`.
3. `forward::handle`: concurrently dial `local_host:PORT` and `server_host:private_port` (`tokio::try_join!`, 5 s timeout each). If local dial fails: still pair, write a minimal `502 Bad Gateway` (HTTP mode) onto the data conn and close, so the browser sees an error instead of hanging. Else send `Pair{conn_id, tunnel_id}`, `copy_bidirectional`.
4. Track active forwards with `TaskTracker`; ctrl-c → send `Close`, wait ≤ 5 s for forwards.

### 6.3 Reconnect (`reconnect.rs`)

- Exponential backoff with jitter: 0.5 s → ×2 → cap 30 s; reset after 60 s healthy session.
- Retry on IO errors, heartbeat timeout, `Shutdown`. Do **not** retry on `Unauthorized`, `SubdomainInvalid`, `VersionMismatch` (exit code 2). `SubdomainTaken` on reconnect: retry up to 30 s (server may not have reaped old tunnel yet), then exit.
- Re-request the same subdomain on reconnect so URL stays stable.

---

## 7. Testing strategy

- **Unit (proto):** frame round-trip for every message variant; oversize frame rejected; truncated frame → `UnexpectedEof`; subdomain valid/invalid table tests; JSON snapshot of each message (lock wire format; break = version bump).
- **Unit (server):** Host extraction (port, case, missing, duplicated, oversized head, head split across reads using `tokio_test::io::Builder`); registry claim/release; port allocator exhaustion; `TunnelGuard` cleanup.
- **Integration (`tests/common/mod.rs`):** `spawn_server(cfg) -> TestServer { control_addr, http_addr, shutdown }` binding all ports on `127.0.0.1:0`; `spawn_echo() -> SocketAddr` (TCP echo) and `spawn_http_hello()` (hyper, returns `hello from <path>`); `spawn_client(args)`. Tokens file via `tempfile`.
  - `e2e_http`: `GET http://127.0.0.1:{http}/x` with `Host: foo.test.local` → body `hello from /x`. 50 concurrent requests all succeed.
  - `e2e_tcp`: connect public port, write 1 MiB random, read back identical.
  - `limits`: 4th tunnel for same user → `TunnelLimit`; conns over semaphore → 429; client that never pairs → public sees 504 within `pending_timeout + 1s`; bad token → `Unauthorized`; taken subdomain → `SubdomainTaken`; unknown host → 404.
  - `heartbeat`: client stops responding (test hook) → server drops tunnel, host returns 404.
  - `reconnect`: restart server on same ports → client re-opens same subdomain.
  - `shutdown`: cancel server mid-transfer → transfer completes within grace, client gets `Shutdown`.
- Use `tokio::time::timeout` around every test await (no hanging CI). Paused time (`start_paused`) only in unit tests.

---

## 8. CI / release / Docker

### `.github/workflows/ci.yml` (push + PR to main)
Jobs on `ubuntu-latest` with `Swatinem/rust-cache`:
1. `cargo fmt --all --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace`
4. (phase 7) `cargo deny check` + `cargo audit`
Matrix test on `macos-latest` too.

### `.github/workflows/release.yml` (tag `v*`)
Matrix build via `cross` / native: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc` (client only). Upload `bridgex-<target>.tar.gz` (+ `.zip` windows) and `SHA256SUMS` to GitHub Release. Build/push Docker image `ghcr.io/bakhod1r/bridgex-server:<tag>` multi-arch.

### `Dockerfile` (server)
```dockerfile
FROM rust:1.80-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release -p bridgex-server --locked

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/bridgex-server /usr/local/bin/bridgex-server
EXPOSE 80 443 4321
USER nonroot
ENTRYPOINT ["/usr/local/bin/bridgex-server", "--config", "/etc/bridgex/server.toml"]
```
Note: binding 80/443 as nonroot → map ports in compose (`80:8080`) or grant `cap_net_bind_service`. Private/public TCP port ranges must be published or use `network_mode: host`. Container name `bridgex` (no `-1` suffix).

---

## 9. Phases

Each phase: implement → tests → fmt/clippy/test green. Do not start next phase in same run. Acceptance criteria are the done-definition.

### Phase 1 — Workspace + protocol crate
Tasks:
- Create workspace `Cargo.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `.gitignore` (`/target`), empty server/client crates with `main.rs` printing version.
- `bridgex-proto`: `Protocol`, `ClientMsg`, `ServerMsg`, `Pair`, `ErrorCode`, `PROTOCOL_VERSION`, `MAX_FRAME`, `read_frame`/`write_frame`, `ProtoError` (thiserror: Io, FrameTooLarge, Decode, Encode), `validate_subdomain`, `random_subdomain`.
- Basic `ci.yml` (fmt, clippy, test).
Acceptance:
- Round-trip test for every variant via `tokio::io::duplex`.
- Oversize (`MAX_FRAME+1`) → `FrameTooLarge` without allocating payload.
- JSON snapshot tests pin `{"type":"open_tunnel",...}` shapes.
- Subdomain table test ≥ 15 cases incl. reserved, `xn--`, leading/trailing `-`, 2-char, 64-char.

### Phase 2 — Server core: control, registry, token auth, HTTP routing
Tasks:
- `config.rs` (TOML + clap `--config`, `--domain`, etc.), `tracing` init.
- `TokenFileAuth`, `Authenticator` trait.
- `Registry`, `PortAllocator`, `Tunnel`, `TunnelGuard`.
- `control.rs` handshake + `TunnelOpened`, writer task via mpsc.
- `public_http.rs` (plain :80 only), `pending.rs` with timeout reaper, `data.rs` pairing + `copy_bidirectional`.
- `lib.rs` exposes `pub async fn run(cfg, shutdown: CancellationToken) -> Result<()>` and a variant returning bound addrs for tests.
Acceptance:
- Integration test with a hand-rolled fake client (uses proto directly): HTTP request through tunnel to echo HTTP server returns correct body.
- Unknown host → 404; bad token → `Unauthorized`; duplicate subdomain → `SubdomainTaken`; unpaired → 504 after timeout.
- Head split across 3 reads parsed correctly; 17 KiB head → 431.
- Dropping control conn removes tunnel (host → 404 within 1 s), port returned to allocator.

### Phase 3 — Client CLI: http + auth
Tasks:
- clap CLI (`auth`, `http`, `tcp` stub), config file at `dirs::config_dir()/bridgex/config.toml` with 0600 perms on unix.
- `session.rs`, `forward.rs` (parallel dials, 502 fallback), ctrl-c handling.
- Replace fake client in tests with real `bridgex_client::run`.
Acceptance:
- `e2e_http`: single and 50-concurrent requests via real client succeed.
- Local service down → public gets 502 quickly (< 1 s), not 504.
- `bridgex auth X` then `bridgex http 3000` reads token from config; `--token`/env override works.
- Manual: `cargo run -p bridgex-server -- --config config/server.example.toml` + `cargo run -p bridgex-client -- http 8000` + `curl -H 'Host: foo.localhost' localhost:80` works (document in README section of PLAN or crate docs).

### Phase 4 — TCP tunnels + TLS
Tasks:
- Public TCP port allocation, `public_tcp.rs`, client `tcp` subcommand.
- `tls.rs`: load PEM cert/key (wildcard cert for `*.domain`), `TlsAcceptor`, :443 listener feeding the same HTTP routing (`PublicStream` enum or generic `AsyncRead+AsyncWrite` boxed).
- Optional `--http-redirect`: :80 returns 308 to https when TLS configured.
Acceptance:
- `e2e_tcp`: 1 MiB echo byte-identical; 20 concurrent TCP conns.
- TLS test with `rcgen`-generated self-signed cert (dev-dep) and `reqwest` with custom root: HTTPS request through tunnel succeeds.
- TLS handshake timeout (client sends nothing) closes in ≤ 6 s.

### Phase 5 — Limits, heartbeat, metrics, forwarding headers
Tasks:
- `tunnels_per_user` enforcement; per-tunnel `Semaphore` (429 HTTP / immediate close TCP).
- Heartbeat both sides; server-side `last_seen` watchdog.
- `X-Forwarded-For/Proto/Host` injection on first request head (config toggle).
- Idle timeout on spliced conns.
- Prometheus metrics + admin `/metrics`, `/healthz`.
- Per-IP control-conn rate limit (simple token bucket in `DashMap<IpAddr, Bucket>`, 10/min) to slow token brute force.
Acceptance:
- `limits` tests all pass (tunnel cap, conn cap → 429, rate limit).
- `heartbeat` test: muted client dropped within `heartbeat × miss_limit + 1s`.
- `/metrics` exposes all names in §5.8; counters move in e2e test.
- Forwarded headers visible to local HTTP echo server.

### Phase 6 — Reconnect, graceful shutdown, GitHub OAuth
Tasks:
- Client `reconnect.rs` with backoff/jitter and non-retryable errors; same subdomain on reconnect.
- Server `shutdown.rs`: `Shutdown` broadcast, grace period, `TaskTracker` drain; `/healthz` → 503.
- `SIGHUP` token-file reload.
- `GithubAuth`: server exposes `POST /auth/github/device` + poll endpoint on admin/public API (or client does GitHub device flow directly with public client id, sends GitHub access token; server validates via `GET https://api.github.com/user`, caches login → UserId for 10 min, optional `allowed_orgs`). Prefer the latter (no server-side OAuth secret). Client: `bridgex auth --github`.
- `Authenticator` chain: token-file first, then GitHub.
- Optional CNAME DNS verification (`hickory-resolver`).
Acceptance:
- `reconnect` test: server restarted on same ports → client back online, same hostname, within 5 s.
- `shutdown` test: in-flight 1 MiB transfer completes; new conns refused; process exits ≤ grace.
- `Unauthorized` → client exits code 2 without retry loop.
- GitHub auth unit-tested against a mock HTTP server (`wiremock` dev-dep); no live GitHub calls in CI.

### Phase 7 — Debug tool, packaging, release
Tasks:
- `bridgex-debug`: `bridgex-debug frames <host:port>` (connect, Hello, print decoded frames as JSON), `bridgex-debug bench --conns N --bytes M` (load test through a TCP tunnel, prints throughput + p50/p99 pair latency).
- `Dockerfile`, `docker-compose.example.yml` (container_name `bridgex`), `release.yml`, `deny.toml`, `cargo deny`/`cargo audit` in CI.
- `README.md` (install, server setup with wildcard DNS `*.domain A <ip>` + wildcard cert, client usage, protocol doc link), `LICENSE` (MIT OR Apache-2.0), `docs/PROTOCOL.md` generated from §4.
Acceptance:
- `docker build .` succeeds; container starts and serves `/healthz`.
- Tag dry-run (`workflow_dispatch`) produces all target artifacts + SHA256SUMS.
- Bench: ≥ 1,000 concurrent paired conns on a laptop without errors; numbers recorded in README.
- CI green including deny/audit.

---

## 10. Non-goals (v1)

- HTTP/2 or WebSocket-aware routing beyond raw TCP splice (WebSockets work because splice is byte-level).
- Multiplexing streams over the control conn (each public conn = one data conn, like upstream). Revisit with `yamux`-style mux in v2.
- Web dashboard / request inspector (could build on `bridgex-debug` later).
- gob/jprq wire compatibility.
