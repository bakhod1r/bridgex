# bridgex — Roadmap (v0.1.1 → v0.5)

v0.1 is live: nginx edge in front, token-file + GitHub auth, TLS control/data, HTTP+TCP tunnels,
metrics, inspector, CI/CD. This file ranks what comes next.

Rules (same as PLAN.md):
- One **task group** (`G-x.y`) per agent run. Each one ends green on
  `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Protocol changes are **additive only**: new optional fields with `#[serde(default)]`, new message
  variants only after a `Welcome` capability check. `PROTOCOL_VERSION` stays `1` until v0.4 G-4.3.
  Old clients must keep working against a new server, and the other way round. Every group that
  touches `bridgex-proto` adds a JSON snapshot test for the new shape.
- Every acceptance criterion below is an automated test unless it says **manual**.

---

## 1. Bugs and weak spots found in the v0.1 code

| # | Where | Problem | Severity | Fixed in |
|---|---|---|---|---|
| W1 | `control.rs` `TunnelOpened.tls = sh.https_port.is_some()` → `bridgex-client/src/lib.rs` `public_url()` | Behind nginx (`https_addr` unset) the client banner prints `http://foo.domain`, but nginx serves `https://`. Users copy the wrong URL. | High (UX, every user) | G-1.1 |
| W2 | `pending.rs` `submit()` sends `client_ip: peer.ip()` | Behind nginx every `ConnectionReceived` (and every log line) says `127.0.0.1`. The real visitor IP is only in the `X-Forwarded-For` chain, which `public_http.rs` already parses for trusted peers. | Medium | G-1.1 |
| W3 | `public_http.rs` routes on the **first** request's `Host` only | If nginx ever reuses upstream connections (`upstream { keepalive N; }` + `proxy_set_header Connection ""`), requests for **different** tunnels or visitors share one spliced conn and go to the wrong tunnel. Nothing stops that config today; the README nginx snippet is safe only because `$connection_upgrade` maps to `close`. This also defeats any per-request check (basic auth, allow-list) added later. | High (cross-tunnel leak if misconfigured) | G-1.1 |
| W4 | `lib.rs` loads certs once (`tls::load_acceptors`); SIGHUP reloads tokens only | Wildcard cert renewal (certbot + `deploy/hetzner-dns-hook.sh`) needs a server restart, which drops every tunnel. | High (ops, every 60-90 days) | G-1.2 |
| W5 | `data.rs` `accept_loop` spawns one task per accepted socket, no cap | Private ports are open to the internet. Anyone can open thousands of sockets and park them in TLS handshake + 5 s `PAIR_TIMEOUT`. No per-IP or per-tunnel cap on unpaired data conns, and they are not counted in metrics. | Medium (cheap DoS on one tunnel) | G-1.2 |
| W6 | `config/server.docker.toml` `admin_addr = "0.0.0.0:9090"` with host networking | `/metrics` (unauthenticated; leaks hostnames via logs/labels later) is reachable on the public IP unless the host firewall blocks 9090. | Medium | G-1.1 |
| W7 | `bridgex-debug frames` | Plaintext only, so it cannot inspect the production server (TLS control). | Low | G-1.3 |
| W8 | `bridgex-debug inspect` default `--listen 127.0.0.1:8081` | Same port as the server's `http_addr` in the docker config. Running both on one box fails with `AddrInUse`. | Low | G-1.3 |
| W9 | PLAN phase 7 | `bridgex-debug bench` was specified (and "≥ 1,000 concurrent conns, numbers in README") but never built. No load numbers exist. | Medium (unknown capacity) | G-3.4 |
| W10 | Per-tunnel private port (`private_port_range`, 1000 ports in docker config) | Caps the server at 1000 tunnels, needs a 1000-port firewall hole, and each port is a separate attack surface. Pairing already checks `tunnel_id`, so one shared data port would work. | Medium | G-4.1 |
| W11 | Pairing cost | Every public conn waits for: control frame → client dials server (TCP RTT) → TLS handshake (1 RTT with resumption, 2 without) → `Pair`. That adds 2-3 client↔server RTTs to every request (and every keep-alive-less browser request). | Medium (latency) | G-4.2 |
| W12 | Subdomain ownership | Names are first-come. When `alice` disconnects, any user (any GitHub user with `allow_any_user`) can claim `alice-app` and serve phishing on it. | Medium | G-2.2 |
| W13 | `config.rs` (client) non-unix branch | On Windows the token file gets no ACL restriction; Windows build is released but never tested in CI. | Low | G-3.3 |
| W14 | `Registry` per-user count | `tunnels_per_user` is the only per-user limit: no bandwidth or request-rate limit, so one user can saturate the server uplink. | Medium | G-4.4 |

---

## 2. Candidate evaluation

Scores: Value / Effort / Risk on H-M-L. Rank = order of milestones below.

| Candidate | V | E | R | Verdict | Why |
|---|---|---|---|---|---|
| Fix W1-W8 | H | L | L | **v0.1.1** | Real bugs in the deployed system, small diffs. |
| Hot TLS cert reload | H | L | L | **v0.1.1** | Removes a restart every renewal (W4). |
| Per-tunnel `--auth user:pass` (basic auth) | H | L | L | **v0.2** | Biggest safety win for "Anything you tunnel is public". Server already parses the head. Needs W3 fix first. |
| Per-tunnel IP allow-list | M | L | L | **v0.2** | Same code path as basic auth; also works for TCP tunnels (peer IP check). |
| OAuth-gated tunnels (visitor logs in with GitHub) | M | H | H | **Not doing (0.x)** | Server becomes an OAuth web client (client secret, callback host, signed cookies per subdomain, CSRF). Basic auth + allow-list cover most cases. Revisit after admin API. |
| Reserved subdomains (stateless, in `tokens.toml`) | H | L | L | **v0.2** | Fixes W12 with no new state: `subdomains = ["myapp"]` per user, reloaded on SIGHUP. |
| Reserved subdomains + usage in SQLite | M | M | M | **Superseded by ADMIN_PLAN.md (A1/A5)** | Reversed 2026-12-02: SQLite holds users, reservations, usage rollups and the audit log for the admin console. Hot path never awaits the DB (bounded event queue); `tokens.toml` stays as fallback. |
| Per-user usage metrics (bytes, conns) | M | L | L | **v0.2** | Label by user id in Prometheus (cardinality = number of users in tokens file; GitHub users capped). |
| Structured audit log | M | L | L | **v0.2** | JSON lines for tunnel open/close, auth fail, rejects, admin actions. Needed for abuse handling. |
| Per-user bandwidth limit (rate) | M | M | L | **v0.4** | Token bucket in `splice::Metered`. Do after the data path is reworked (G-4.1/4.2) to avoid doing it twice. |
| Per-user byte quotas (monthly) | L | M | M | **Soft quota via ADMIN_PLAN.md (A5/A7)** | Persistence now exists (SQLite). `bytes_per_day` is a soft per-user quota enforced by the rules engine from rollups, not a hard monthly meter. |
| `bridgex start` (many tunnels from one config) | H | M | L | **v0.3** | Common need (web + api + db). Client already supports concurrent sessions; one control conn per tunnel is fine. |
| `bridgex service install` (launchd/systemd) | M | M | L | **v0.3** | Pairs with `bridgex start`; generate unit/plist, no root on macOS (LaunchAgent). |
| Shell completions | M | L | L | **v0.3** | `clap_complete`, one subcommand. Add to Homebrew formula. |
| Self-update | L | M | M | **Not doing** | Homebrew, cargo and release tarballs already cover updates; self-replacing binaries need signature checks and break package managers. Instead: `bridgex version --check` prints if a newer release exists (in G-3.2). |
| Windows support | M | L | L | **v0.3 (CI only)** | Binary already ships. Add a `windows-latest` test job and an ACL for the config file. No Windows service support. |
| Inspector: keep-alive multi-request capture | H | M | L | **v0.3** | Today only the first request per conn is shown; browsers reuse conns, so most requests are invisible. |
| Inspector: replay | M | L | L | **v0.3** | Re-send a captured request to upstream from the UI. |
| Inspector: UI auth token | M | L | L | **v0.3** | Random token in URL (like Jupyter) since captures hold secrets. |
| Inspector: persistent history | L | L | L | **v0.3 (optional flag)** | `--history file.jsonl`; off by default (secrets on disk). |
| Inspector: HTTP/2 | L | H | M | **Not doing** | Local apps behind a tunnel speak HTTP/1.1; nginx talks HTTP/1.1 upstream. h2c capture is a lot of code for no users. |
| Pre-warmed data connection pool | H | M | M | **v0.4** | Cuts W11 latency without a new protocol layer: client keeps N idle, TLS'd, pre-authenticated data conns; server hands each pending public conn to an idle one. |
| Single shared data port | H | M | M | **v0.4** | Fixes W10; simplifies firewall and docker config. Prerequisite for the pool. |
| Multiplexing (yamux over one conn) | M | H | H | **v0.5 (maybe)** | Best latency, but head-of-line blocking on one TCP conn, per-stream flow control and a new failure mode. Do only if pool numbers (G-3.4 bench) are not good enough. |
| QUIC transport | M | H | H | **Not doing** | UDP often blocked on corp networks, nginx edge is TCP, `quinn` adds big surface. |
| UDP tunnels | L | H | M | **Not doing** | Needs datagram framing + mux; niche (game servers, DNS). |
| Built-in ACME / wildcard renewal | M | H | M | **Not doing** | nginx terminates public TLS; certbot + DNS hook already renew the wildcard. Hot reload (G-1.2) closes the remaining gap. |
| Custom-domain CNAME verification | L | M | M | **v0.5** | Useful only if the operator also provisions certs for those domains in nginx; for a single-operator server `allow_unverified_cname` + allow-listed users is enough. Do TXT-ownership check, not just CNAME. |
| Admin API (list/kick tunnels, ban user) | M | M | M | **v0.4, folded into ADMIN_PLAN.md (A6)** | Web API under `/admin/api` plus a loopback-only bearer API on `admin_addr` for `tokens.toml` entries with `admin = true`. |
| Admin web dashboard | L | M | L | **Superseded by ADMIN_PLAN.md (A2-A9)** | Reversed 2026-12-02: embedded console on the apex host, GitHub OAuth login for `admin_users`, approval queue, live tunnels/kick, statistics, audit log. |
| Google login provider | L | M | M | **Later, via the `Authenticator` trait** | Reversed: a Google (browser extension) login slots in as another identity provider after the console ships (ADMIN_PLAN.md sections 6 and 16). Not part of A0-A11. |
| Fuzzing | M | L | L | **v0.3** | `parse_head`, `inject_forwarded`, `FrameReader`, subdomain/cname validators are parsers of untrusted input. |
| Benchmarks + load test | M | M | L | **v0.3** | Builds missing `bridgex-debug bench` (W9); gives the baseline for v0.4. |
| mTLS option for clients | L | M | M | **Not doing** | Tokens over TLS already authenticate; cert lifecycle for users is worse UX than tokens. |
| Pairing HMAC | L | L | L | **Not doing** | `conn_id` is 64-bit random, single use, 10 s window, and only ever sent over the TLS control conn. Forging needs ~2^63 guesses in 10 s. Unpaired-socket DoS (W5) is the real data-port risk and is fixed by caps. |
| Abuse/rate controls (public side) | M | L | L | **v0.2** | Per-tunnel request-rate limit (429), `banned_users` list, optional interstitial page for `allow_any_user` GitHub tunnels. |
| Docs site | M | L | L | **v0.3** | `docs/index.html` + Pages already exist; add pages for config reference, nginx edge, protocol, security model. Plain HTML, no generator. |
| Tunnel-side request logging in client (`--log-requests`) | M | L | L | **v0.3** | Print `GET /path 200 12ms` per request in the client terminal (ngrok-style). Reuses inspector parser. |
| Client `--host-header rewrite` | M | L | L | **v0.2** | Many local dev servers (Vite, Django `ALLOWED_HOSTS`) reject `Host: foo.domain`. Rewrite to `localhost:PORT` on the first head (client side). |

---

## 3. Milestones

### v0.1.1 — Fix what's deployed (patch release, no protocol change)

**G-1.1 Proxy-correctness fixes (W1, W2, W3, W6)**
Tasks:
- Server config `public_https: Option<bool>` (default: `https_addr.is_some()`). Set `true` in
  `config/server.docker.toml`. `TunnelOpened.tls` uses it. README row added.
- `pending::submit` takes the visitor address: for trusted peers, the right-most
  `X-Forwarded-For` entry that is not inside `trusted_proxies`; otherwise `peer`. Return it from
  `inject_forwarded` (or a sibling fn) so the chain is parsed once. TCP tunnels unchanged.
  Use the same address in the `tracing` span for the public conn.
- When the peer is a trusted proxy, rewrite the request head to `Connection: close` unless it
  is an upgrade (`Upgrade` header present + `Connection` contains `upgrade`). README nginx
  section: explicit warning "never enable upstream keepalive to bridgex".
- `config/server.docker.toml`: `admin_addr = "127.0.0.1:9090"`; update compose healthcheck if it
  depends on it.
Acceptance:
- Unit: banner is `https://` when `public_https = true` and `https_addr` unset.
- Unit: trusted peer `127.0.0.1` with `X-Forwarded-For: 198.51.100.4, 10.0.0.2` and
  `trusted_proxies = [127.0.0.1/32, 10.0.0.0/8]` → `client_ip = 198.51.100.4`; untrusted peer
  with spoofed XFF → `client_ip = peer`.
- Integration: trusted-proxy request with `Connection: keep-alive` reaches the local echo
  server with `Connection: close`; a WebSocket upgrade head keeps `Connection: Upgrade`.
- Existing e2e suite still green.

**G-1.2 Hot cert reload + data-port caps (W4, W5)**
Tasks:
- Wrap cert/key in a `rustls::server::ResolvesServerCert` backed by `ArcSwap` (or
  `RwLock<Arc<CertifiedKey>>`). SIGHUP reloads tokens **and** certs; a bad cert logs an error
  and keeps the old one. Optional `tls_reload_secs` mtime poll (default off) for setups that
  can't send signals.
- Per-tunnel `Semaphore` for unpaired data conns (`limits.unpaired_data_conns_per_tunnel`,
  default `2 × conns_per_tunnel`), acquired before the TLS handshake, released on pair or
  timeout. Over the cap: close immediately.
- Shorten the data-side TLS handshake + `Pair` read to one combined 5 s deadline (today it is
  handshake timeout + 5 s).
- Metric `bridgex_data_conns_rejected_total{reason}` (`cap`, `timeout`, `bad_pair`).
Acceptance:
- Integration: start with cert A, replace files with cert B, send SIGHUP (call the reload fn
  directly in-process); a new TLS control conn sees cert B; an existing tunnel stays up and
  keeps serving.
- Corrupt cert file + reload → old cert still served, error logged, server alive.
- Integration: open `cap + 10` raw TCP sockets to a tunnel's private port; the extra 10 are
  closed within 100 ms; a real public request still pairs and succeeds.

**G-1.3 Debug tool fixes (W7, W8)**
Tasks:
- `bridgex-debug frames`: reuse client transport rules (`--ca-cert`, `--insecure-plaintext`,
  TLS by default for non-loopback). Move `Dialer` into a small shared module or re-export from
  `bridgex-client` lib.
- `inspect` default `--listen 127.0.0.1:8090`; README updated.
Acceptance:
- Test: `frames` against an in-process TLS server (rcgen cert, `--ca-cert`) prints `welcome`.
- `bridgex-debug inspect --help` shows `8090`.

---

### v0.2 — Protect tunnels, own names, see usage

**G-2.1 Per-tunnel basic auth + IP allow-list** (depends on G-1.1 `Connection: close`)
Tasks:
- `OpenTunnel` gets optional `access: Option<Access>`:
  `Access { basic_auth: Option<BasicAuth{ user: String, password_sha256: String }>, allow_cidrs: Vec<String> }`.
  Client hashes the password before sending (server never sees it in plaintext logs/memory
  beyond the head check).
- Client flags: `--auth user:pass` (HTTP only; also `BRIDGEX_TUNNEL_AUTH`), `--allow-ip CIDR`
  (repeatable, HTTP + TCP).
- Server, HTTP: after Host routing, check visitor IP (G-1.1 address) against `allow_cidrs`
  (403), then `Authorization: Basic` (401 + `WWW-Authenticate: Basic realm="bridgex"`).
  Constant-time compare. Strip the `Authorization` header before forwarding when it matched
  (config `strip_tunnel_auth = true`).
- Server, TCP: check peer IP against `allow_cidrs`; close on miss.
- Reject invalid CIDRs with `SubdomainInvalid`-style error code `InvalidAccess` (new
  `ErrorCode` variant; old clients never trigger it).
- Old client (no `access`) → unchanged behavior.
Acceptance:
- Integration: no creds → 401 with `WWW-Authenticate`; wrong → 401; right → 200 and local app
  does not see the `Authorization` header.
- Allow-list `10.0.0.0/8` with visitor `127.0.0.1` → 403 (HTTP), close (TCP); allow-list
  containing `127.0.0.1/32` → 200.
- Behind a trusted proxy, allow-list is checked against the XFF-derived address.
- Snapshot test for `open_tunnel` with `access`.

**G-2.2 Reserved subdomains + abuse controls (W12)**
_Absorbed by ADMIN_PLAN.md (A5: reserved names, blocks, quotas; A7: rules engine). Stateless `tokens.toml` reservations below remain the no-DB fallback._
Tasks:
- `tokens.toml`: `[[user]] subdomains = ["myapp", "myapi"]`. GitHub users: `[github]
  reserved = { "octocat" = ["octo"] }`. Reloaded on SIGHUP.
- Registry: a reserved name can only be claimed by its owner (`SubdomainTaken` with message
  "reserved" otherwise). Random names never collide with reserved ones.
- Optional `reserved_only = true` per user: that user may only use their reserved names.
- `banned_users = ["login"]` in server config (reload on SIGHUP): rejected as `Unauthorized`;
  on reload, live tunnels of banned users are closed.
- `limits.requests_per_tunnel_per_sec` (default 0 = off): token bucket per tunnel on public
  HTTP conns → 429.
- Optional `[github] anonymous_interstitial = true`: first visit to a tunnel owned by an
  `allow_any_user` login (not in `allowed_users`) gets an HTML warning page with a
  continue-button that sets a cookie for that host.
Acceptance:
- alice owns `myapp`: bob claiming `myapp` → `SubdomainTaken` "reserved"; alice → ok.
- Reload adds bob to `banned_users` → his open tunnel's host returns 404 within 1 s.
- Request-rate limit 5/s: 20 rapid requests → some 429 with `Retry-After`.
- Interstitial: first request → warning page; request with cookie → proxied.

**G-2.3 Audit log + per-user metrics**
_Audit log and per-user usage absorbed by ADMIN_PLAN.md (A1 audit hash chain, A3/A7 usage rollups)._
Tasks:
- `audit_log = "/var/log/bridgex/audit.jsonl"` (or `"-"` for stdout via `tracing` target
  `audit`). Events: `tunnel_open`, `tunnel_close` (duration, bytes in/out, conns),
  `auth_failure` (ip, provider), `rejected` (reason), `banned`, `reload`. One JSON object per
  line, RFC 3339 timestamps, never tokens.
- Metrics with `user` label: `bridgex_user_bytes_total{user,direction}`,
  `bridgex_user_conns_total{user}`, `bridgex_user_tunnels_active{user}`. Cap distinct label
  values (config `metrics_max_users`, default 1000; overflow → `user="_other"`).
- Tunnel-level byte counters (needed for `tunnel_close`): add to `Tunnel`, fed by `Metered`.
Acceptance:
- e2e: open tunnel, 3 requests, close → audit file has `tunnel_open` and `tunnel_close` with
  `conns = 3` and non-zero bytes; `grep -c token` on the file is 0.
- `/metrics` shows `bridgex_user_bytes_total{user="alice",...}` increasing.
- 1001 distinct users → series count bounded (unit test on the label mapper).

**G-2.4 Client host-header rewrite**
Tasks:
- `bridgex http 3000 --host-header rewrite|<value>`: client rewrites `Host` in the first request
  head it receives on each data conn before writing to the local socket (head parsing reused
  from a small shared module in `bridgex-proto` or a new `bridgex-http` crate).
  `X-Forwarded-Host` keeps the public name.
Acceptance:
- Local echo server sees `Host: localhost:3000` with `rewrite`, custom value with a literal.
- Body bytes after the head are untouched (POST with 1 MiB body round-trips).

---

### v0.3 — Ergonomics, inspector, quality baseline

**G-3.1 `bridgex start` multi-tunnel config**
Tasks:
- Client config gains `[tunnels.<name>]` tables: `proto = "http"|"tcp"`, `port`, `local_host`,
  `subdomain`, `auth`, `allow_ip`, `host_header`.
- `bridgex start [NAMES...] [--all] [--config PATH]`: runs one supervised session per tunnel on
  one runtime, prints a table of `name  public_url  -> local`. One failing tunnel does not
  kill the others (except fatal auth: exit 2).
- `bridgex tunnels list` prints the configured tunnels.
Acceptance:
- e2e: config with 2 HTTP + 1 TCP tunnel → all three reachable; killing the server and
  restarting → all three come back with the same names.
- Bad subdomain on one tunnel → others keep running, process exit code reflects the error
  only on shutdown.

**G-3.2 Service install, completions, version check**
Tasks:
- `bridgex service install|uninstall|status [--config PATH]`: macOS writes
  `~/Library/LaunchAgents/dev.bridgex.client.plist` (`bridgex start --all`, KeepAlive, logs to
  `~/Library/Logs/bridgex.log`); Linux writes `~/.config/systemd/user/bridgex.service` and
  prints the `systemctl --user enable --now` command (does not run it). `--dry-run` prints
  the file.
- `bridgex completions bash|zsh|fish|powershell` via `clap_complete`; Homebrew formula
  installs them (`scripts/gen-formula.sh`).
- `bridgex version --check`: queries GitHub releases API, prints newer version if any. No
  auto-download.
Acceptance:
- Unit: generated plist and unit file match golden files (paths templated).
- `service install --dry-run` writes nothing.
- `bridgex completions zsh` output contains `_bridgex`.
- Version check tested against `wiremock`.

**G-3.3 Windows CI + config ACL (W13)**
Tasks:
- `windows-latest` job in `ci.yml`: `cargo test -p bridgex-proto -p bridgex-client`.
- Non-unix `config.rs`: restrict the config file to the current user (use `windows-acl` or
  `icacls` fallback; if neither is safe, print a warning that the file is readable by other
  local users).
- Mark tests that need unix signals with `#[cfg(unix)]`.
Acceptance:
- CI windows job green.
- **manual**: `bridgex.exe http 3000` against production works.

**G-3.4 Benchmarks, load test, fuzzing (W9)**
Tasks:
- `bridgex-debug bench --server ... --conns N --bytes M --mode http|tcp`: opens a tunnel to an
  in-process echo, drives N concurrent public conns, prints throughput, p50/p90/p99 pair
  latency and error count; `--json` output.
- `criterion` benches: `parse_head`, `inject_forwarded`, frame encode/decode.
- `fuzz/` crate (cargo-fuzz) with targets: `parse_head`, `inject_forwarded`, `FrameReader`,
  `validate_subdomain`, `validate_cname`. CI job builds fuzz targets and runs each for 60 s
  on nightly (allowed to be non-blocking).
- Record results in README "Performance" (laptop + production box).
Acceptance:
- `bench --conns 1000 --bytes 65536 --mode tcp` against local server: 0 errors.
- Each fuzz target runs 60 s without crash locally; corpus committed under `fuzz/corpus/`.
- README has a numbers table with date, hardware, p50/p99 pair latency.

**G-3.5 Inspector upgrades**
Tasks:
- Parse the full HTTP/1.1 stream per conn: request/response pairs, `Content-Length` and
  `chunked` bodies, stop parsing (raw passthrough) after `101 Switching Protocols`. Each
  exchange is its own entry, grouped by conn id.
- UI token: random 128-bit token printed at start; UI and API require `?token=` or cookie.
  `--no-auth` to disable on loopback.
- Replay: `POST /api/entries/{id}/replay` re-sends the captured request (head + captured body)
  to upstream, records it as a new entry tagged `replay`; edit-before-replay of method/path/
  headers/body.
- `--history FILE.jsonl` appends finished entries; loaded on start (cap by `--max-entries`).
- Client `--log-requests`: one line per request in the client terminal (`GET /x 200 12ms`),
  using the same parser in the forward path (read-only tap, no buffering beyond heads).
Acceptance:
- Test: 5 requests on one keep-alive conn → 5 entries; chunked response body reassembled.
- WebSocket upgrade → one entry, then passthrough; echo still works.
- UI without token → 401.
- Replay of a POST hits upstream again with identical body.

**G-3.6 Docs site**
Tasks:
- Extend `docs/` (plain HTML, existing Pages workflow): `config.html` (server + client
  reference generated from README table), `nginx.html` (edge setup, keepalive warning,
  `public_https`), `security.html` (threat model: private ports, pairing, auth, admin),
  `protocol.html` (frames, messages, capability negotiation), `cli.html`.
- Link check in CI (`lychee` on `docs/`).
Acceptance:
- Pages deploy green; lychee reports 0 broken links.

---

### v0.4 — Data path rework, limits, admin

**G-4.1 Single shared data port (W10)**
Tasks:
- Server config `data_addr = "0.0.0.0:4322"` (optional). When set, all tunnels pair through it;
  `Pair.tunnel_id` routes to the tunnel via `registry.by_id`. `TunnelOpened.private_port`
  carries the shared port, so old clients work unchanged.
- Per-IP cap on unpaired conns on the shared port (replaces G-1.2 per-tunnel cap there).
- Keep `private_port_range` as fallback when `data_addr` is unset.
- Update docker config, README firewall section (one port instead of 1000).
Acceptance:
- Full e2e suite passes in both modes (parametrized).
- 2000 tunnels open concurrently on a server with `data_addr` set (no port range needed).
- Unknown `tunnel_id` on the shared port → closed, counted as `bad_pair`.

**G-4.2 Pre-warmed data connection pool (W11)** (depends on G-4.1)
Tasks:
- `Welcome` gains `capabilities: Vec<String>`; server advertises `"data_pool"`. Client sends
  `OpenTunnel.pool = Some(n)` (default 4, max server-configured `limits.pool_max`).
- New data-conn first frame variant `PoolJoin { tunnel_id, pool_secret }` (secret from
  `TunnelOpened.pool_secret`, 32 random bytes, compared constant time). Server parks joined
  conns in a per-tunnel idle queue.
- On a public conn: if an idle pooled conn exists, server writes a 1-frame `Assign{conn_id}`
  header on it and splices immediately; the client reads `Assign`, dials local, splices, and
  opens a replacement pool conn. No idle conn → fallback to today's `ConnectionReceived` path.
- Idle pool conns get keepalive (TCP keepalive + server-side idle drop at 5 min).
Acceptance:
- Bench (G-3.4) p50 pair latency against a remote server drops by at least one RTT vs v0.3
  baseline (**manual**, record numbers in README).
- Integration: old client (no `pool`) against new server works; new client against server
  without the capability falls back.
- Burst of 3 × pool size concurrent requests all succeed (pool + fallback mix).
- Killing the client closes pooled conns; tunnel host → 404 within 1 s.

**G-4.3 Protocol version 2 bookkeeping**
Tasks:
- Document the capability list and bump `PROTOCOL_VERSION` to `2` only if G-4.2 needed any
  breaking change; otherwise leave at 1 and document capabilities as the extension mechanism
  in `docs/protocol.html`. Server accepts versions 1 and 2.
Acceptance:
- Version-matrix test: client v1 ↔ server v2 and client v2 ↔ server v1 (fixture of old frame
  JSON) both open a tunnel.

**G-4.4 Per-user bandwidth limits (W14)**
Tasks:
- `limits.user_bytes_per_sec` (0 = off) and per-user override in `tokens.toml`
  (`bytes_per_sec = 10_000_000`). Shared token bucket per user applied in `splice::Metered`
  `poll_read`/`poll_write` (async wait when empty, no busy loop).
- Metric `bridgex_user_throttled_seconds_total{user}`.
Acceptance:
- 10 MiB transfer with 1 MiB/s limit takes 9-12 s; two concurrent tunnels of the same user
  share the limit; another user is unaffected.

**G-4.5 Admin API**
_Absorbed by ADMIN_PLAN.md (A6): `/admin/api` plus loopback bearer API for `tokens.toml` `admin = true`._
Tasks:
- On `admin_addr`, behind `admin_token_sha256` (bearer): `GET /api/tunnels` (id, user, host,
  protocol, opened_at, bytes, conns, client ip), `DELETE /api/tunnels/{id}` (close),
  `POST /api/users/{id}/ban` / `unban` (in-memory override until next reload, audit-logged),
  `POST /api/reload` (same as SIGHUP).
- `/metrics` and `/healthz` stay unauthenticated; `/api/*` returns 404 when no admin token is
  configured.
- `bridgex-debug admin tunnels|kick|ban` thin CLI over it.
Acceptance:
- No token → 401; wrong token → 401; right token → JSON list matches open tunnels.
- `DELETE` → client sees close and reconnects; ban → reconnect gets `Unauthorized`, exit 2.
- Every admin action appears in the audit log.

---

### v0.5 — Optional, only if demand shows up

**G-5.1 Custom domains with ownership check**
- `bridgex http 3000 --cname app.example.org`: server requires `TXT _bridgex.app.example.org =
  "bridgex-verify=<user-hash>"` and a CNAME/A to the server (via `hickory-resolver`), cached for
  10 min. `allow_unverified_cname` remains the escape hatch. TLS for those names is the
  operator's job (nginx); documented.
- Acceptance: mock resolver tests for missing TXT (rejected), wrong user hash (rejected), valid
  (accepted); real DNS never hit in CI.

**G-5.2 Stream multiplexing (yamux)** — only if G-4.2 numbers are not good enough
- Capability `"mux"`: one long-lived data conn carries yamux streams; each public conn = one
  stream. Benchmark against pool; keep pool as default unless mux wins p99 under load.
- Acceptance: bench shows mux p99 ≤ pool p99 at 1000 conns; flow-control test (one slow
  stream does not stall others).

---

## 4. Not doing (and why)

| Item | Reason |
|---|---|
| OAuth-gated tunnels (visitor login) | Turns the server into an OAuth web app (secret, callback domain, cookies, CSRF). Basic auth + IP allow-list cover the need. Reconsider after v0.4 admin API exists. |
| ~~SQLite / any database~~ | Reversed by ADMIN_PLAN.md: SQLite is used for the admin console state only; tunnel hot path never waits on it. |
| Hard monthly byte quotas | Soft daily quota via the rules engine exists in ADMIN_PLAN.md; a hard monthly meter is still not planned. |
| UDP tunnels | Datagram framing + mux + firewall work for a niche use. |
| QUIC transport | UDP blocked on many networks; nginx edge is TCP; large dependency surface. |
| Built-in ACME | nginx terminates public TLS and certbot + DNS hook renew the wildcard; hot reload (G-1.2) is the missing piece. |
| Self-update | Package managers already update; self-replacement needs signing and fights brew. `version --check` instead. |
| ~~Admin web dashboard~~ | Reversed by ADMIN_PLAN.md: built as the embedded admin console. |
| ~~Google / other login providers~~ | Reversed: Google is planned later through the same `Authenticator` trait (ADMIN_PLAN.md). Other providers stay out. |
| mTLS client certs | Worse UX than tokens; tokens over TLS already authenticate. |
| Pairing HMAC | 64-bit single-use id over TLS within 10 s is not forgeable in practice; the real data-port risk (unpaired socket flood) is fixed by caps in G-1.2/G-4.1. |
| Inspector HTTP/2 | Local apps and nginx upstream speak HTTP/1.1. |
| Windows service install | Low demand; `bridgex start` in a terminal or Task Scheduler is enough. |

---

## 5. Order of work (one group per run)

1. G-1.1 → G-1.2 → G-1.3 → tag `v0.1.1`
2. G-2.1 → G-2.2 → G-2.3 → G-2.4 → tag `v0.2.0`
3. G-3.4 (baseline numbers first) → G-3.1 → G-3.2 → G-3.3 → G-3.5 → G-3.6 → tag `v0.3.0`
4. G-4.1 → G-4.2 → G-4.3 → G-4.4 → G-4.5 → tag `v0.4.0`
5. v0.5 groups only on demand.
6. Admin console: ADMIN_PLAN.md phases A0 → A1 → A2 → A3/A4 → A5 → A6 → A7 → A8 → A9 → A10, then A11 (user self-service). Runs in parallel with the groups above; A0 is config and docs only.

Every group: update README config table and `docs/` for new keys/flags in the same run;
deploy via existing `deploy/bridgex-deploy` after each tagged release (**manual**).
