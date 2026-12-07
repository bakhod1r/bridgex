# bridgex admin console — implementation plan

Status: 2026-12-07. A0-A10 built (deviations and open items are noted per phase: only the 4-stream SSE cap is not built). Separate Statistics page (`admin-ui/pages/stats.js`, route `#/stats`, e2e `08-statistics.spec.js`, UNVERIFIED: not run), `docs/admin.html`, `docs/privacy.html` and `CHANGELOG.md` written 2026-12-07; Overview keeps its charts. Abuse rules engine (`abuse.rs`, `store/rules.rs`, migration 0006 with disabled default rules, `/rules` writes, `rule` SSE event, Setup page editor), `PUT /roles/{role}` (admin only, audited) and `bridgex-server prune-audit --older-than <days> [--dry-run]` (checkpoint in `meta`, `audit.pruned` row, `verify` still passes) are built; see the notes under A7 and A10. UNVERIFIED in this pass: full `cargo test --workspace`, clippy and the Playwright e2e (the build disk filled up); `cargo test --lib` and `--test admin_stats|admin_api` passed. Owner decisions below are fixed; this file turns them into phases.
Supersedes these ROADMAP.md verdicts: "SQLite / any database" (Not doing), "Reserved
subdomains + usage in SQLite" (Rejected), "Admin web dashboard" (Not doing), and absorbs
G-2.2 (reserved names, bans), G-2.3 (audit log, per-user usage) and G-4.5 (admin API).
Phase A0 updates ROADMAP.md to say so.

Rules (same as ROADMAP.md):
- One phase per agent run (Sonnet). Each phase ends green on
  `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Agents never run `git commit`, `git push` or `rm`. Not a git repo workflow for agents; the owner commits.
- Protocol changes additive only (`#[serde(default)]`). This plan needs **no** `bridgex-proto`
  change: pending/blocked users are rejected with the existing `ErrorCode::Unauthorized` and a
  message.
- Every acceptance criterion is an automated test unless marked **manual**.
- Tunnel hot path (public accept → pair → splice) never awaits the DB, never takes a lock held
  across `.await`, never allocates unbounded memory for the console.

---

## 1. Fixed decisions (owner)

| Topic | Decision |
|---|---|
| Hosting | Served by `bridgex-server` itself, JSON API under `/admin/api`. Recommended console host: a separate registrable domain or a dedicated host tunnels cannot take (§7e, M7). Serving on the tunnel apex (`https://bridgex.com/admin`) is allowed but is a documented risk (M7). The console host is never a tunnel host. nginx unchanged. |
| State | SQLite: users, tokens (SHA-256 hashes), reserved subdomains, usage rollups, request log (~30 d), append-only audit log, admin sessions. `tokens.toml` stays as bootstrap/fallback. |
| UI | Embedded static SPA, small, no CDN, self-hosted fonts, Preact (vendored) following `design-system/bridgex-console/`. Assets embedded with `rust-embed`. |
| Registration | Approval queue: user logs in with GitHub through the existing device-flow provider, lands in `pending`, admin approves and sets quotas. Google added later through the same `Authenticator` trait. |
| Admin login | GitHub OAuth web flow restricted to `admin_users`; `__Host-` HttpOnly Secure SameSite=Strict session cookie; CSRF token; strict CSP; no default credentials. |
| Console | Live tunnels + kick; users (pending/active/blocked, tokens shown once, quotas); activity feed (metadata only); statistics with SSE; audit log; abuse controls (block user/IP, auto-suspend rules). |
| Privacy | Metadata only. Never bodies, `Authorization`/`Cookie`/`Set-Cookie` headers, or query strings. Retention configurable and documented. |

## 2. Facts from the current code that shape the design

- `public_http::handle` reads only the **first** request head (`read_head`), routes on `Head.host`,
  then splices raw bytes (`data::pair` → `copy_bidirectional`). There is no HTTP server on the
  public port today. Behind nginx (production) every request head gets `Connection: close`
  (`rewrite_head`, trusted peer), so **one public conn = one request** except WebSockets. For
  untrusted direct peers with keep-alive only the first request is visible: documented limit of
  the activity feed.
- Response status is never parsed. The response travels client→server on the data conn and is
  written into the public socket through `splice::Metered::poll_write`; that is where a status
  tap goes (first bytes `HTTP/1.1 NNN`).
- `Registry` has no list/kick API; `Tunnel::close()` cancels `cancel` + `closed`, and
  `control::tunnel_loop` exits on `tunnel.closed`, dropping the `TunnelGuard`. So **kick =
  queue `ServerMsg::Shutdown{reason,retry_after_secs}` then `tunnel.close()`**.
- `Registry::resolve` can never produce the bare domain for HTTP (subdomain → `s.domain`,
  custom names inside the domain rejected; TCP tunnels are not in `by_host`). The apex is thus
  free; A2 adds a test that keeps it so.
- `Authenticator::verify(token) -> UserId` with `UserId` strings `"<id>"` (tokens file) and
  `"github:<login>"` (GitHub). `ChainAuth` tries backends in order. GitHub allow-list logic lives
  inside `GithubAuth::is_allowed`.
- `limits.tunnels_per_user` is global and baked into `Registry` at start.
- `ratelimit::RateLimiter` (per-IP token bucket) exists and can be reused for login.
- `visitor_ip()` in `public_http.rs` already derives the real client IP from `X-Forwarded-For`
  for `trusted_proxies`; reuse it for the activity log and the admin login limiter.
- systemd unit: `ProtectSystem=strict`, `ReadOnlyPaths=/opt/bridgex`: no writable path today.
  Docker compose: `read_only: true`, no volume for state.
- hyper 1.x (`server`, `http1`), `reqwest` (rustls), `sha2`, `subtle`, `rand`, `serde_json` are
  already dependencies. `deny.toml` allows MIT/Apache/BSD/ISC/Zlib: `rusqlite` (MIT, bundled
  SQLite is public domain) and `rust-embed` (MIT) pass.

## 3. Architecture

```
public :8081 (nginx) ──> public_http::handle ──read_head──┐
                                                         ├─ host == admin host ──> admin_web (hyper on Prefixed<stream>)
                                                         │      /admin/            static SPA (rust-embed)
                                                         │      /admin/auth/*      GitHub OAuth web flow
                                                         │      /admin/api/*       JSON API + SSE
                                                         └─ tunnel host ──> pending/pair/splice (unchanged)
                                                                   │  RequestMeta (owned, small)
                                                                   v  at splice end: try_send(Event)
                                                 bounded mpsc (cap 8192) ── drop + count when full
                                                                   v
                                         writer thread (std::thread, owns the write Connection)
                                           batch ≤500 events or 1 s → one transaction
                                           in-memory minute rollups → upsert every 60 s
                                           broadcast::Sender<LiveTick> for SSE
                                                                   v
                                                  SQLite (WAL) in state_dir/bridgex.db
                                                                   ^
                                    admin_web reads: small read pool (spawn_blocking)
```

New modules in `crates/bridgex-server/src/`:

| Module | Role |
|---|---|
| `store/mod.rs` | `Store` handle: open, migrate, read pool, typed queries. |
| `store/migrations/NNNN_*.sql` | Embedded with `include_str!`, applied by `PRAGMA user_version`. |
| `store/writer.rs` | Event queue, batched writer thread, rollups, retention job. |
| `store/snapshot.rs` | In-memory, swap-on-change snapshots read by the hot path: users (status, quotas), token hashes, reserved names, IP blocks. `RwLock<Arc<T>>`, read = clone the `Arc`. |
| `gate.rs` | `GatedAuth`: wraps the authenticator chain, applies registration/status/quotas. |
| `admin_web/mod.rs` | Router, security headers, static assets. |
| `admin_web/session.rs` | OAuth web flow, sessions, CSRF, login rate limit. |
| `admin_web/api.rs` | JSON handlers. |
| `admin_web/sse.rs` | `/admin/api/stream`. |
| `abuse.rs` | Rules engine (auto-suspend), anomaly detection. |
| `admin-ui/` (crate dir, not `src/`) | SPA source = embedded files (no build step, see §9). |

Existing `admin.rs` (`/metrics`, `/healthz` on `admin_addr`) stays as is; it is not the console.

## 4. Data model (SQLite)

Pragmas on every connection: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`,
`busy_timeout=5000`, `temp_store=MEMORY`. DB created with `auto_vacuum=INCREMENTAL`.
File mode 0600, directory 0700. Timestamps: INTEGER unix milliseconds UTC. IDs: INTEGER
PRIMARY KEY unless noted.

Migrations: `store/migrations/0001_init.sql`, `0002_...`; `Store::open` runs each file with
index > `PRAGMA user_version` inside one transaction, then sets `user_version`. Refuses to start
if `user_version` > newest known (downgrade protection, see §15 rollback). Before applying any
migration to an existing DB, copies it to `bridgex.db.pre-v<N>.bak` with `VACUUM INTO`.

```sql
-- users: one row per identity that ever tried to log in, plus tokens.toml mirror rows (source='file').
CREATE TABLE users (
  id            INTEGER PRIMARY KEY,
  user_key      TEXT NOT NULL UNIQUE,      -- exactly the UserId string: 'github:octocat', 'alice', later 'google:<sub>'
  provider      TEXT NOT NULL,             -- 'github' | 'token' | 'file' | 'local' | 'google'
  subject       TEXT NOT NULL,             -- provider-side stable id (google: `sub`; local: username); never an email
  display_name  TEXT,
  email         TEXT,                      -- attribute only (Google), never used as identity key
  role          TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','member','viewer')),  -- console role (§7a)
  source        TEXT NOT NULL DEFAULT 'db' CHECK (source IN ('db','file')),
  status        TEXT NOT NULL CHECK (status IN ('pending','active','blocked','suspended','rejected')),
  status_reason TEXT,
  suspended_until INTEGER,                 -- for auto-suspend; NULL = indefinite
  max_tunnels   INTEGER,                   -- NULL = server default limits.tunnels_per_user
  max_conns_per_tunnel INTEGER,            -- NULL = default; enforced as min(default, value)
  requests_per_min INTEGER,                -- NULL = off
  bytes_per_day INTEGER,                   -- NULL = off; soft quota via rules engine
  reserved_only INTEGER NOT NULL DEFAULT 0,
  note          TEXT,
  created_at    INTEGER NOT NULL,
  approved_at   INTEGER,
  approved_by   TEXT,                      -- admin login
  last_seen_at  INTEGER,
  UNIQUE (provider, subject)
);
CREATE INDEX users_status ON users(status, created_at);

CREATE TABLE api_tokens (                  -- bridgex tunnel tokens issued from the panel
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label       TEXT NOT NULL,
  token_sha256 BLOB NOT NULL UNIQUE,       -- 32 bytes; plaintext shown once, never stored
  prefix      TEXT NOT NULL,               -- first 6 chars after 'bx_' for identification in UI
  created_at  INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  last_used_at INTEGER,
  revoked_at  INTEGER
);
CREATE INDEX api_tokens_user ON api_tokens(user_id);

CREATE TABLE reserved_subdomains (
  name       TEXT PRIMARY KEY,             -- validated with bridgex_proto::validate_subdomain
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL
);
CREATE INDEX reserved_user ON reserved_subdomains(user_id);

CREATE TABLE ip_blocks (
  id         INTEGER PRIMARY KEY,
  cidr       TEXT NOT NULL UNIQUE,         -- parsed with crate::cidr::Cidr
  scope      TEXT NOT NULL CHECK (scope IN ('public','control','all')),
  reason     TEXT,
  expires_at INTEGER,                      -- NULL = permanent
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL                 -- admin login or 'system:<rule>'
);

CREATE TABLE abuse_rules (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  enabled     INTEGER NOT NULL DEFAULT 0,
  metric      TEXT NOT NULL CHECK (metric IN ('requests_per_min','error_5xx_ratio','bytes_per_hour','auth_failures_per_ip_10m','distinct_ips_per_min')),
  threshold   REAL NOT NULL,
  window_secs INTEGER NOT NULL,
  min_volume  INTEGER NOT NULL DEFAULT 0,  -- ignore low-traffic noise (ratio rules)
  action      TEXT NOT NULL CHECK (action IN ('flag','suspend_user','block_ip')),
  action_secs INTEGER,                     -- suspension/block duration; NULL = until manual
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE TABLE tunnel_sessions (             -- history of opened tunnels (live list comes from Registry)
  tunnel_id  TEXT PRIMARY KEY,             -- Tunnel.id (16 hex)
  user_key   TEXT NOT NULL,
  hostname   TEXT NOT NULL,
  protocol   TEXT NOT NULL,
  client_ip  TEXT,                         -- control peer
  opened_at  INTEGER NOT NULL,
  closed_at  INTEGER,
  close_reason TEXT,                       -- 'client','dead','shutdown','kicked'
  conns      INTEGER NOT NULL DEFAULT 0,
  bytes_in   INTEGER NOT NULL DEFAULT 0,
  bytes_out  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX tunnel_sessions_user ON tunnel_sessions(user_key, opened_at);
CREATE INDEX tunnel_sessions_opened ON tunnel_sessions(opened_at);

CREATE TABLE request_log (                 -- metadata only, ~30 d retention
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,            -- head received
  kind        TEXT NOT NULL CHECK (kind IN ('http','ws','tcp')),
  user_key    TEXT,                        -- NULL for 404 (no tunnel)
  tunnel_id   TEXT,
  host        TEXT NOT NULL,               -- normalised Host (or 'tcp:<port>')
  client_ip   TEXT NOT NULL,               -- visitor_ip(); optionally truncated (§12)
  method      TEXT,                        -- <= 16 chars
  path        TEXT,                        -- query and fragment stripped, <= 512 chars, sanitized
  status      INTEGER,                     -- parsed from response head; NULL if none (tcp, aborted)
  outcome     TEXT NOT NULL,               -- 'paired','not_found','limited','timeout','rejected','blocked'
  bytes_in    INTEGER NOT NULL,
  bytes_out   INTEGER NOT NULL,
  ttfb_ms     INTEGER,                     -- paired → first response byte
  duration_ms INTEGER NOT NULL,            -- head received → conn end
  user_agent  TEXT                         -- <= 256 chars, printable ASCII only
);
CREATE INDEX request_log_ts ON request_log(ts);
CREATE INDEX request_log_user_ts ON request_log(user_key, ts);
CREATE INDEX request_log_tunnel_ts ON request_log(tunnel_id, ts);
CREATE INDEX request_log_ip_ts ON request_log(client_ip, ts);

-- Rollups: complete even when request_log is sampled or capped.
-- lat_hist: fixed log-scale histogram, 24 u32 buckets little-endian (bucket i upper bound = 2^(i/2) ms, last = +inf).
CREATE TABLE usage_minute (
  minute    INTEGER NOT NULL,              -- unix seconds / 60
  user_key  TEXT NOT NULL,                 -- '' for unrouted (404)
  host      TEXT NOT NULL,
  requests  INTEGER NOT NULL, s2xx INTEGER NOT NULL, s3xx INTEGER NOT NULL,
  s4xx      INTEGER NOT NULL, s5xx INTEGER NOT NULL, s_none INTEGER NOT NULL,
  bytes_in  INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  lat_hist  BLOB NOT NULL,
  PRIMARY KEY (minute, user_key, host)
) WITHOUT ROWID;
CREATE INDEX usage_minute_user ON usage_minute(user_key, minute);
-- usage_hour: identical columns with `hour` (unix seconds / 3600) instead of `minute`,
-- PRIMARY KEY (hour, user_key, host) WITHOUT ROWID, index (user_key, hour). Written out in full
-- in the migration; hour rows are folded from minute rows by the writer.

CREATE TABLE audit_log (                   -- append-only
  id        INTEGER PRIMARY KEY,
  ts        INTEGER NOT NULL,
  actor     TEXT NOT NULL,                 -- 'admin:<provider>:<subject>', 'system', 'system:rule:<name>', 'cli'
  action    TEXT NOT NULL,                 -- 'login','login_denied','logout','user.approve','user.block',
                                           -- 'token.create','token.revoke','tunnel.kick','ip.block',
                                           -- 'rule.update','retention.prune','registration.pending',...
  target    TEXT,                          -- 'user:github:x', 'tunnel:<id>', 'ip:1.2.3.0/24'
  details   TEXT NOT NULL DEFAULT '{}',    -- JSON, never secrets
  ip        TEXT,
  prev_hash BLOB NOT NULL,                 -- hash chain: sha256(prev_hash || canonical row)
  hash      BLOB NOT NULL
);
CREATE INDEX audit_ts ON audit_log(ts);
CREATE INDEX audit_actor ON audit_log(actor, ts);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;

CREATE TABLE admin_sessions (
  id_sha256   BLOB PRIMARY KEY,            -- sha256(cookie value); raw id never stored
  identity    TEXT NOT NULL,               -- '<provider>:<subject>' (e.g. 'local:alice', 'github:alice', 'google:1084...'); never a bare login
  bound_ip    TEXT,                        -- first-session binding for temporary passwords (§7b)
  csrf_sha256 BLOB NOT NULL,
  created_at  INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,            -- absolute
  ip          TEXT,
  user_agent  TEXT
) WITHOUT ROWID;

CREATE TABLE admin_credentials (           -- local login only (§7b)
  identity       TEXT PRIMARY KEY,         -- 'local:<username>'
  phc_hash       TEXT NOT NULL,            -- '$argon2id$...' only
  must_change    INTEGER NOT NULL DEFAULT 1,
  temp_used_at   INTEGER,                  -- set on first successful use of a temporary password
  temp_expires_at INTEGER,                 -- temporary password lifetime (24 h)
  failed_count   INTEGER NOT NULL DEFAULT 0,
  locked_until   INTEGER,
  updated_at     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;  -- e.g. writer checkpoints
```

Audit chain (S1-3, M11): `state.audit_key_file` (0600, 32+ bytes) makes the chain HMAC-SHA256. Rows below
`meta.audit_keyed_from_id` (first row appended after the key was introduced) stay plain SHA-256; the
boundary is MAC'd and cannot be removed or bypassed (unkeyed appends are refused). `meta` holds the
chain anchor (last id and hash, MAC'd when keyed), moved in the same transaction as each append;
`verify_chain` compares it with the real tail, so deleted trailing rows fail. The writer logs each new
anchor with `tracing::info!(target = "audit_anchor")` for shipping to journald or a remote log.

Audit log pruning is never automatic. `bridgex-server db prune-audit --before <date>` (CLI,
A10) drops the delete trigger, deletes, recreates it in one transaction, and appends an
`audit.pruned` row whose hash chain restarts from a recorded anchor.

## 5. Event pipeline (hot path never blocked)

Types (`store/writer.rs`):

```rust
pub enum Event {
    Request(Box<RequestEvent>),          // one per public conn (http/ws/tcp)
    TunnelOpened(TunnelOpenedEvent),
    TunnelClosed(TunnelClosedEvent),
    AuthFailure { ip: IpAddr, ts: i64 },
    LastSeen { user_key: Arc<str>, ts: i64 },
    Register { user_key: Arc<str>, display: Option<String>, auto_approve: bool, ip: IpAddr, ts: i64 },
}
pub struct EventSink { tx: std::sync::mpsc::SyncSender<Event>, dropped: IntCounter }  // bounded
impl EventSink { pub fn emit(&self, e: Event) { if self.tx.try_send(e).is_err() { self.dropped.inc() } } }
```

- Capacity `state.event_queue` (default 8192). `emit` is sync, never awaits. Full → drop + metric
  `bridgex_console_events_dropped_total`. Rollups are computed in the writer, so dropped
  events are under-counted; the system page shows the drop counter so this is visible.
- `Shared` gets `events: Option<EventSink>` (None when `[state]` is absent: zero cost, console
  disabled, behavior identical to today).
- Writer = dedicated `std::thread` fed by a `crossbeam-channel`-style bounded channel is not
  needed: use `std::sync::mpsc::sync_channel(cap)` (`try_send` from async code is non-blocking,
  `recv_timeout` in the writer gives the flush deadline). Collects up to 500 events or 1 s, then one
  `BEGIN IMMEDIATE` transaction with cached prepared statements.
- Rollups: `HashMap<(minute,user_key,host), Agg>` in the writer; upsert
  (`INSERT ... ON CONFLICT DO UPDATE SET requests=requests+excluded.requests, ...`, histogram
  merged in Rust) for every closed minute and every 10 s for the current minute; hour rows
  folded when the hour closes. Cap map size (10k keys); overflow host → `_other`.
- Live: after each batch, writer sends `LiveTick { at, requests, bytes_in, bytes_out, s4xx, s5xx,
  lat_hist_delta, active_tunnels }` and up to 50 recent request summaries on a
  `tokio::sync::broadcast` (cap 64). SSE subscribers read it.
- Shutdown: on `sh.shutdown`, the writer drains for at most 3 s, flushes rollups, `PRAGMA
  wal_checkpoint(TRUNCATE)`, closes. `RunningServer::wait` joins it after the tunnel drain.
- Retention job (in the writer thread, every 10 min, `DELETE ... WHERE id IN (SELECT id ...
  LIMIT 5000)` loops so no long lock): `request_log` older than `retention.request_log_days`
  and beyond `retention.request_log_max_rows`; `usage_minute` > `retention.minute_rollup_days`;
  `usage_hour` > `retention.hour_rollup_days`; `tunnel_sessions` > `retention.tunnel_history_days`;
  expired `admin_sessions`, expired `ip_blocks`; then `PRAGMA incremental_vacuum(1000)`.

Hot-path instrumentation (A3):
- `Head` gains `method: String` (≤16), `path: String` (target up to first `?`/`#`, ≤512,
  non-printable → `_`), `user_agent: Option<String>` (≤256, printable ASCII). Parsed in
  `parse_head` from httparse; `Cookie`, `Authorization`, query string are never copied.
- `RequestMeta { ts, kind, user_key, tunnel_id, host, client_ip, method, path, user_agent,
  started: Instant }` built in `public_http::handle` after routing; boxed into `PendingConn`
  (`meta: Option<Box<RequestMeta>>`). Early rejects (404/429/408/blocked/504 timeout) emit
  directly with `outcome`.
- `Metered` gains per-conn `Arc<ConnStats { bytes_in, bytes_out: AtomicU64, first_write:
  OnceLock<Instant>, status: AtomicU16 }>`; `poll_write` sets `first_write` and parses status
  from the first ≤16 bytes (`HTTP/1.x NNN`; a 101 marks `kind='ws'`). No allocation per write.
- `data::pair` emits `Event::Request` after the `select!` on every exit path (normal end, idle,
  tunnel closed) using `ConnStats`; prefix bytes added to `bytes_in`.
- `Tunnel` gains `opened_at`, `control_ip`, and `stats: TunnelStats { conns, bytes_in,
  bytes_out: AtomicU64 }` (fed in `pair`); needed for the live list and `TunnelClosed`.
- `public_tcp`: one `Event::Request` with `kind='tcp'`, method/path NULL.

## 6. Authentication of tunnel users (registration gate)

`GatedAuth` (new, `gate.rs`) implements `Authenticator` and wraps the existing chain:

```
ChainAuth[ ReloadableTokenAuth (tokens.toml), DbTokenAuth (api_tokens snapshot), GithubAuth(identity mode) ]
        └── GatedAuth: identity → users snapshot → decision
```

- **Extension point.** Identity providers stay `Authenticator`s returning `UserId` strings of the
  form `"<provider>:<subject>"`. `GatedAuth` derives `(provider, subject)` by splitting on the
  first `:`; IDs without a prefix are tokens-file users (`provider='file'`). Google later =
  new `GoogleAuth: Authenticator` for `google:<id_token>` returning `"google:<sub>"` pushed into
  the chain; nothing else changes. `DbTokenAuth` returns the owning user's `user_key`, so a
  GitHub user who also has a panel token is one user.
- **GitHub identity mode.** When `registration = "approval"`, `GithubAuth` is built with
  `allow_any_user = true` semantics for identity (any valid GitHub account authenticates), and
  authorization moves to the gate. Existing `github.allowed_users` / `allowed_orgs` become
  **auto-approve** lists (user created as `active`). Org check still happens inside
  `GithubAuth`; expose the verdict by returning `github:<login>` plus an `auto_approve` flag via a
  small `IdentityHint` side table (DashMap keyed by user_key, short TTL) to avoid changing the
  trait signature. Default `registration = "allow_list"` keeps today's behavior exactly.
- **Decisions** (from the in-memory snapshot, never a DB read on the control path):
  - tokens.toml user: always allowed (fallback), unless a `users` row with `source='file'` is
    `blocked`/`suspended` (admin can still block file users; tokens.toml is not edited).
  - unknown identity: `registration="approval"` → emit `Event::Register` (writer inserts
    `pending`, audit `registration.pending`) and reject `Unauthorized` with message
    `"account pending approval; ask the server admin"`. Client exits 2 (existing behavior).
  - `pending` / `rejected` → same rejection; `blocked` → `"account blocked"`; `suspended` with
    `suspended_until` in the future → `"account suspended until <RFC3339>"`.
  - `active` → allowed; quotas attached.
- **Quotas.** `Registration` gains `limits: UserLimits { max_tunnels, max_conns_per_tunnel,
  reserved_only }`; `Registry::acquire_slot` uses the per-user value; `Tunnel.conn_limit` is
  sized `min(default, user value)`. `requests_per_min` → token bucket per tunnel on public HTTP
  (429 + `Retry-After`), reusing `RateLimiter` keyed by tunnel. `bytes_per_day` (A7, built):
  a per-user counter of bytes in both directions per UTC day, charged from the data path about
  every second while a splice runs (the splice is closed once the budget is crossed) and the
  remainder when it ends, and restored from today's `usage_minute` rows (and today's
  `quota.exceeded` audit rows, so a restart does not audit twice) at startup. Over budget, public HTTP gets 429 with
  `Retry-After` until UTC midnight, TCP connections are dropped and new tunnels are refused at
  sign-in; one `quota.exceeded` audit row (actor `system`) per user per day. `0` or unset =
  unlimited; changing the limit applies at once.
- **Reserved names.** `Registry` gets `reserved: Arc<RwLock<Arc<HashMap<String, UserKey>>>>`.
  A subdomain reserved by another user → `RegistryError::HostTaken` with message `"reserved"`;
  random names skip reserved ones; `reserved_only` users may only claim their own names.
- **Snapshot refresh.** Every admin mutation goes through `Store`, which rebuilds the affected
  snapshot after commit (users ≤ 10k rows: full rebuild is fine). SIGHUP also rebuilds.
- **Block = enforce now.** Blocking/suspending a user kicks all their live tunnels (§7 kick).

## 7. Admin web: routing, auth, session, CSRF

Routing (A2): in `public_http::handle`, right after `read_head` and before `lookup_host`:
`if let Some(admin) = &sh.admin_web && head.host == admin.host { return admin.serve(sock, head, client_ip).await }`.
`admin.host` = `admin.host` config (default `cfg.domain`). The socket plus already-read bytes
are wrapped in a `Prefixed<PublicStream>` (`AsyncRead` that replays `head.bytes` first) and
handed to `hyper::server::conn::http1::Builder` with keep-alive on, header read timeout 5 s,
max headers 64. Apex paths: `/` → 302 `/admin/`; `/admin`, `/admin/*` → console; anything else
404. Admin requests are **not** written to `request_log` (they are audited separately).

HTTPS requirement: the request counts as HTTPS when served on `https_addr` or when the peer is in
`trusted_proxies` and sent `X-Forwarded-Proto: https`. Otherwise every console path answers 403
`"admin console requires HTTPS"`, except when `admin.dev_insecure_http = true` and the peer is
loopback (tests and local dev). Client IP for limits/audit = `visitor_ip()` (same rules as
tunnels).

Admin login (GitHub OAuth web flow, separate from the CLI device flow):
1. `GET /admin/auth/github/start` (rate-limited) → generate `state` (32 B) and PKCE verifier
   (32 B); set `__Host-bx_oauth=<state>.<verifier>` (Secure, HttpOnly, SameSite=Lax, Path=/,
   Max-Age=600; Lax is required because GitHub's redirect back is a cross-site top-level
   navigation); 302 to `https://github.com/login/oauth/authorize?client_id=..&redirect_uri=https://<host>/admin/auth/github/callback&scope=read:user&state=..&code_challenge=..&code_challenge_method=S256&allow_signup=false`.
2. `GET /admin/auth/github/callback?code&state` → constant-time compare `state` with cookie;
   POST `https://github.com/login/oauth/access_token` (client_id, client_secret, code,
   code_verifier, redirect_uri), `Accept: application/json`, redirects disabled, 10 s timeout,
   body cap 64 KiB; then `GET {api_base}/user`; login lowercase-validated (reuse
   `valid_login`). The GitHub access token is used once and dropped (never stored/logged).
   Not in `admin.admin_users` → audit `login_denied`, 403 page. In list → create session,
   audit `login`, clear the oauth cookie, 303 to `/admin/`.
3. The SPA shell (`/admin/`, assets) is public static content; auth state comes only from
   `GET /admin/api/session` (same-origin fetch, so the Strict cookie is sent even when the page
   load followed a cross-site redirect).

Session cookie: `__Host-bx_session=<base64url 32 random bytes>; Secure; HttpOnly;
SameSite=Strict; Path=/` (no Domain, no Max-Age → session cookie; server enforces expiry). DB
stores `sha256(id)`. Idle timeout `admin.session_idle_mins` (30), absolute
`admin.session_max_hours` (12). `last_seen_at` updated at most once per minute (in-memory
debounce). Logout deletes the row and sends an expired cookie. Sessions are revoked when the
login is removed from `admin_users` (checked on every request against the reloaded config).

CSRF: per-session random token; `GET /admin/api/session` returns it; SPA sends
`X-CSRF-Token` on every non-GET/HEAD. Server checks: (a) header equals stored hash
(constant-time), (b) `Origin` present and equal to `https://<admin host>` (or `Sec-Fetch-Site:
same-origin` when Origin is absent on same-origin GET — mutations require Origin), (c)
`Content-Type: application/json` for bodies. SSE and GETs need no CSRF header but still need
the session.

Login rate limit: `RateLimiter` per client IP on `/admin/auth/*`: `admin.login_per_min` (10);
over → 429. Failed callbacks also count toward `auth_failures_per_ip_10m` rule metric.

Security headers (all `/admin*` responses):
```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self' https://github.com;
  frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000          (only when HTTPS)
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store            (API, HTML); assets: public, max-age=31536000, immutable (hashed names)
```
`form-action` is `'self'` plus only the OAuth origins that are configured: `https://github.com` when GitHub
sign-in is configured, `https://accounts.google.com` when Google is (or the configured `*_oauth_base` origin, https
or loopback http). A local-login-only console gets `form-action 'self'`.
No inline scripts or styles anywhere (no `style=""` attributes; dynamic chart geometry uses SVG
attributes, which CSP does not restrict). API never reflects input into HTML.

Fallback admin ("tokens.toml stays as bootstrap/fallback"): the loopback `admin_addr` listener
gains `/api/*` (ROADMAP G-4.5 shape) authenticated by a bearer token whose SHA-256 matches a
tokens.toml entry with new optional field `admin = true` (additive; `Entry` gets
`#[serde(default)] admin: bool`). Reachable only via SSH port-forward. Endpoints: list/kick
tunnels, approve/block user, list pending. Same handlers as the web API, actor `cli:<id>`, all
audited. Plus `bridgex-server admin approve|block|list-pending|grant --db <path>` subcommands that
work with the server stopped. No credentials exist until the operator writes one.

### 7a. Roles and server-side authorization (M9)

Roles: `admin`, `member`, `viewer`; stored in `users.role` (default `viewer`; the first bootstrap
identity is `admin`). Permissions (same keys as `console-mock`): `view_dashboard`, `view_tunnels`,
`view_activity`, `pause`, `kick`, `manage_users`, `view_audit`, `manage_setup`.

| Role | Default permissions |
|---|---|
| admin | all eight (cannot be reduced; `pause` is admin only) |
| member | `view_dashboard`, `view_tunnels`, `view_activity` |
| viewer | `view_dashboard`, `view_tunnels` |

The role-to-permission map lives in SQLite (`meta` key `role_perms`, JSON), seeded with the defaults.
Changing a user's role (`PATCH /users/{id}` with `role`) or a role's permissions
(`PUT /roles/{role}`, admin row immutable) needs `manage_users`, is CSRF-protected, and writes an
audit row (`role.change` / `role.permission`, details `{from,to}`) in the same transaction. A role
change deletes that user's other sessions. Server-side only: the mock and SPA hide buttons as a
convenience; the server checks the permission on every request, in middleware keyed by a static
route table in `admin_web/api.rs`. Missing permission gives `403 {"error":{"code":"forbidden"}}`
(no session gives 401); routes absent from the table are denied.

| Route (under `/admin/api`) | Permission |
|---|---|
| `GET /session` | any valid session |
| `GET /stats/*`, `GET /anomalies`, `GET /system` | `view_dashboard` |
| `GET /tunnels`, `GET /tunnels/history` | `view_tunnels` |
| `GET /activity` | `view_activity` |
| `GET /stream` | per topic: `stats`=`view_dashboard`, `tunnels`=`view_tunnels`, `activity`=`view_activity` (unauthorised topic dropped or 403) |
| `POST /tunnels/{host}/kick` | `kick` |
| `POST /tunnels/{host}/pause`, `POST /tunnels/{host}/resume` | `pause` (admin only, always) |
| `GET /users`, `GET /users/{id}`, `GET /roles` | `manage_users` |
| `POST /users` (and `disable`/`enable`/`reset-password` of local users: the `local:super` session only, others get 403 `protected`), `PATCH /users/{id}`, `POST /users/{id}/approve\|reject\|reconsider\|block\|unblock\|disable\|enable\|reset-password`, `POST\|DELETE /users/{id}/tokens*`, `PUT /roles/{role}` | `manage_users` |
| `GET /audit`, `GET /audit/verify` | `view_audit` |
| `GET\|POST\|DELETE /reserved-names`, `/ipblocks`, `/rules`, `PATCH /rules/{id}`, setup and sign-in settings | `manage_setup` |

### 7b. Local login (M10)

- Hash: argon2id only (`$argon2id$` PHC; other algorithms rejected on load). Parameters (OWASP
  minimum): memory 19456 KiB (19 MiB), iterations 2, parallelism 1; raising them is allowed, lowering is a
  config error. Rehash on login when stored parameters are weaker than configured.
- Compare: argon2 verify is constant time; unknown usernames verify against a fixed dummy hash so
  timing and response are identical. Same message for unknown user and wrong password.
- Limits: per-account exponential backoff (1 s doubling per consecutive failure to a 15 min cap,
  stored in `admin_credentials.failed_count/locked_until`, reset on success; a locked account
  answers 429 without checking the password). Per-IP limit `admin.login_per_min` (10) with IPv6 keyed on
  its /64. Global limit `admin.login_global_per_min` (60) across all IPs; over it answers 429.
  Every failure writes audit `login_failed` (identity, truncated IP; no password material).
- Setup token: with `local_login` and no credential row, startup prints a one-time setup token
  (32 random bytes, base64url, stdout only, valid 24 h, stored as SHA-256). The first sign-in needs
  username, the setup token and a new password (min 12 characters, not equal to the temporary one);
  the token is burned in the same transaction (`temp_used_at`), so it cannot be used twice, and the
  resulting session is bound to the client IP and the creating session id (`bound_ip`). The file hash
  (`super_admin_password_hash_file`) is refused once `meta.local_bootstrap_done` is set, so a DB reset
  never re-enables the temporary password; recovery is the CLI `bridgex-server admin reset-local`.
- Forced change: `must_change = 1` allows only `POST /admin/auth/password`, `GET /session` and
  logout; every other route returns 403 `password_change_required`.
- Admin reset: `POST /users/{id}/password-reset` (`manage_users`) generates a random temporary
  password (shown once in the response, never logged), sets `must_change = 1`, `temp_expires_at`
  = now + 24 h, deletes that user's sessions, and writes audit `password.reset`. The temporary
  password works once (burned on first successful sign-in) and must be rotated before anything else.
- Password change: needs the current password, min 12 characters, new hash replaces old, and all
  other sessions of that identity are deleted (the current session is rotated to a new id).
  Audit `password.change`.
- Logs and audit never contain passwords, hashes or setup tokens (grep test on captured logs).

### 7c. Google OIDC (M12)

Authorization-code flow with PKCE (S256), `state` and `nonce`, bound in the `__Host-bx_oauth` cookie.
Callback checks, all required: ID token signature verified against Google's JWKS (cached, refetched
on unknown `kid`, `alg` RS256 only); `iss` is `https://accounts.google.com`; `aud` equals
`google_client_id`; `exp` in the future (skew 60 s) and `iat` sane; `nonce` equals the cookie value;
`email_verified == true`. Identity is `google:<sub>`; `email` is stored only as an attribute
(`users.email`) and never matched for login. `admin_emails` is used once to bind a first admin
(sets `users.role='admin'` for that `sub`); later logins match on `sub`. Optional `admin.google_hd`:
when set, the `hd` claim must equal it, else 403. Denied logins audit `login_denied` with the reason
class (no token contents).

### 7d. Identities keyed by `provider:subject`

Every identity is `<provider>:<subject>` (`github:alice`, `google:<sub>`, `local:alice`, `file:<id>`)
in `users.user_key`, `admin_sessions.identity`, audit `actor` (`admin:<provider>:<subject>`),
revocation checks and role lookups. A bare login is never a key: local `alice` and GitHub `alice`
never share a session or role. Token-file ids must not contain `:` (enforced in
`auth/token_file.rs`, L8, S1-1), so a file user cannot alias a prefixed identity.

### 7e. Console origin (M7)

Recommended: serve the console on a separate registrable domain (e.g. `console.example.net`) or a
dedicated host that tunnels cannot take (name added to the reserved list, not the tunnel apex, own
certificate), with `__Host-` cookies (no `Domain`). The apex option (`admin.host == domain`) works
but is risk M7: every tunnel is same-site, so `SameSite=Strict` does not isolate it, tunnels can set
`Domain=.<domain>` cookies (cookie-bomb lockout) and host look-alike login pages. When
`admin.host == domain`, startup logs a warning naming M7, and the console ignores non-`__Host-`
cookies before parsing and rejects `Cookie` headers over 8 KiB. Documented mitigation: submit the
domain to the Public Suffix List.

## 8. API (`/admin/api`, JSON, session required)

Implemented in A6 (`admin_web/api.rs`). Order of checks for every call: valid session (401) ->
CSRF token and `Origin` on every non-GET (403 `csrf`) -> password-change gate -> permission from the
route table (403 `forbidden`; unlisted routes are `forbidden` too) -> body (413 over 4 KiB, 415 for
a non-JSON `Content-Type`, 400 `bad_request` for malformed JSON or unknown fields) -> validation
(400 `validation`) -> work. Every response is `Cache-Control: no-store` plus the section 7 security
headers; a handler is cut off after 15 s.

Errors: `{ "error": { "code": "...", "message": "..." } }`, codes `unauthorized` (401), `forbidden`,
`csrf`, `protected` (403: self / role above yours), `local_users_disabled` (403), `password_change_required`
(403), `not_found` (404), `conflict` (409), `last_admin` (409), `validation`, `weak_password`,
`bad_request` (400), `unsupported_media_type` (415), `timeout` (503), `internal` (500).

Lists: keyset pagination, newest first: `?limit=50` (1..=200) `&cursor=<opaque>` ->
`{ "items": [...], "next_cursor": string|null }`. A cursor is HMAC-signed with a per-process key and
bound to its endpoint and filters; an edited, foreign or pre-restart cursor is 400. Unknown or
repeated query parameters are 400.

| Method + path | Permission | Purpose |
|---|---|---|
| `GET /session` | any | `{ identity, role, permissions, must_change, csrf_token, expires_at, server }` |
| `POST /logout` | any | end the session |
| `GET /tunnels` | `view_tunnels` | live: `id, host, owner, protocol, public_port, since, conns, bytes_in, bytes_out, paused, paused_until` |
| `POST /tunnels/{host}/kick` | `kick` | body `{reason?}`; `{host}` is a hostname or a tunnel id (TCP tunnels share the apex hostname); audit `tunnel.kick`; the client receives the reason, history shows `kicked` |
| `POST /tunnels/{host}/pause` | `pause` | body exactly one of `{duration_secs}` (1..=604800) or `{until}` (unix ms, within 7 days); new public connections get 503 + `Retry-After` (TCP: dropped); lifts itself; audit `tunnel.pause`; not persisted across restarts |
| `POST /tunnels/{host}/resume` | `pause` | 409 when not paused; audit `tunnel.resume` |
| `GET /users?status=&q=&limit=&cursor=` | `manage_users` | `q` matches key, display name or email (literal substring) |
| `GET /users/{id}` | `manage_users` | user, limits, token metadata (never a hash), reserved names, live tunnels, local credential flags |
| `POST /users/{id}/approve\|reject\|reconsider\|block\|unblock` | `manage_users` | `reject` and `block` take `{reason?}` (<= 200 chars); `block` also ends the user's live tunnels (`kicked_tunnels`) |
| `PATCH /users/{id}` | `manage_users` | `{role?, limits?}`; `limits` merges into the current set (absent field = unchanged, `null` = unlimited / server default; `reserved_only` is an optional bool): `max_tunnels` 0..=100000, `max_conns_per_tunnel` 0..=1000000, `requests_per_min` 0..=100000000, `bytes_per_day` 0..=2^50, `reserved_only` bool |
| `POST /users/{id}/tokens` | `manage_users` | `{label}` -> 201 `{id, label, prefix, token}`; the only place the plaintext ever appears |
| `DELETE /users/{id}/tokens/{tid}` | `manage_users` | revoke; 404 unless it is that user's live token |
| `POST /users` | `manage_users` | needs `admin.local_users`: `{username, password, role?}` creates a local console user (must change the password at first sign-in) and its registry row |
| `POST /users/{id}/disable\|enable` | `manage_users` | local users; disabling ends their sessions |
| `POST /users/{id}/reset-password` | `manage_users` | local users; `{password}` (>= 12 chars) becomes a temporary password, forces a change, ends their sessions |
| `GET /activity?host=&user=&status=&since=&limit=&cursor=` | `view_activity` | `request_log` rows (client IP as stored, truncated per `request_log.ip_mode`); `status` is `200` or a class `5xx`; `since` unix ms |
| `GET /audit?limit=&cursor=` | `view_audit` | audit rows (no hash columns) |
| `GET /audit/verify` | `view_audit` | `{ ok, rows, first_bad }` |
| `GET /ipblocks`, `POST /ipblocks`, `DELETE /ipblocks/{id}` | `manage_setup` | `{cidr, scope?: public\|control\|all, reason?, expires_at?}` |
| `GET /reserved-names`, `POST /reserved-names`, `DELETE /reserved-names/{name}` | `manage_setup` | `{name, user_id}` |

Account protections (checked server-side for every user-targeted action): you cannot change, block,
disable or reset your own account; you cannot act on an account whose role is above yours or grant
a role above yours (`protected`); an action that would remove the last admin who can still sign in
is refused (`last_admin`).

Every mutation writes its audit row in the same transaction as the change (store functions in
`store/users.rs`, `store/local.rs`); kick, pause and resume change in-memory state, so their audit
row is written first and the action happens only if it was stored. Account actions audit with
actor `admin:<identity>`.

Added in A7 (`admin_web/api/stats.rs`, `admin_web/sse.rs`, `store/stats.rs`; all GET, no-store):

| Method + path | Permission | Purpose |
|---|---|---|
| `GET /stats/overview?range=1h\|24h\|7d\|30d` | `view_dashboard` | default `24h`; `totals` (requests, bytes, status classes, `error_rate` = 5xx / requests or null), `previous` (the period before, same shape), `active_users`, `latency_ms` (p50/p95/p99 as the upper bound of the histogram bucket, null when empty), `series` (1h: 60 x 1 min, 24h: 96 x 15 min from minute rollups; 7d: 168 x 1 h, 30d: 120 x 6 h from hour rollups; each point has status classes and latency percentiles), `top_users` and `top_tunnels` (10 by requests), `top_paths` (10, from `request_log`, only for 1h/24h and only when `request_log.enabled` and `log_paths`; else null), `live` (tunnels, paused, users). The database part is cached 5 s per range |
| `GET /tunnels/history?user=&host=&limit=&cursor=` | `view_tunnels` | closed tunnels, newest opened first (keyset on the row id): `id, owner, host, protocol, opened_at, closed_at, duration_ms, close_reason, conns, bytes_in, bytes_out`; no addresses |
| `GET /system` | `view_dashboard` | `version`, `uptime_secs`, `db` (size, WAL size, user count), `events` (queue depth/capacity, `dropped_total` = `bridgex_console_events_dropped_total`), `retention` (config), `last_rollup_at`, `last_retention_at`, `audit` (rows, last id, anchor id, `anchor_current`, `keyed`; no hashes), `live` (tunnels, stream clients). No paths or secrets |
| `GET /anomalies` | `view_dashboard` | `items: [{kind, severity, key, message, evidence}]` plus the active `thresholds`. Detectors: `error_spike` (5xx share of the window >= `anomaly_5xx_ratio` with >= `anomaly_min_requests`; critical from 50%), `traffic_spike` (window requests >= `anomaly_traffic_factor` x the average window of the previous hour, same volume floor; critical at twice that), `auth_failures` (`login_denied`/`login_failed` audit rows per stored address prefix in 10 min), `tunnel_churn` (tunnels one user opened in 10 min). Cached 5 s |
| `GET /roles` | `manage_users` | permission list, `admin_only` (`pause`), per role its permissions, `editable` and identity count |
| `GET /rules` | `manage_setup` | `registration`, `limits`, per-user quota overrides (up to 1000), `quota_notes` and the stored `abuse_rules` rows; `abuse_engine` is `not_running` |
| `GET /stream` | any session; per topic | see 9a |

`/stats/summary|timeseries|status|latency|top` from the first draft were folded into
`/stats/overview` and are no longer routes. Writes to `/rules` and `/roles` still answer 501.

Not built yet (later phases): the rules engine (`abuse.rs`) and rule writes, `PUT /roles/{role}`
beyond what exists, creating non-local users (`provider`, `subject`), the fallback bearer API on
`admin_addr` and the `admin` CLI subcommands.

### 9a. SSE design

Built in A7 (`admin_web/sse.rs`, tests in `tests/admin_stats.rs`).

- `GET /admin/api/stream[?topics=stats,tunnels,activity]`: `Content-Type: text/event-stream`,
  `Cache-Control: no-store`, `X-Accel-Buffering: no`, `Connection: keep-alive`, plus the
  section 7 security headers (CSP). Topics map to permissions: `stats` = `view_dashboard`,
  `tunnels` = `view_tunnels`, `activity` = `view_activity`. Without `topics` the stream carries
  every topic the session may see; asking for a topic the role lacks is 403, an unknown topic or
  parameter 400, no session 401.
- Events: `hello` (topics, tick), `stats` (every `admin.sse_tick_secs`: live tunnels, paused,
  conns, bytes, dropped events, queue depth; from memory, no query), `tunnel` (`opened`,
  `closed`, `kicked`, `paused`, `resumed`; a pause that runs out produces `resumed` with detail
  `expired`), `request` (activity summaries from the writer's batches: user, host, method, path,
  status, duration; no address; capped at 20/s per client, the rest folded into
  `{"dropped":N}`), `anomaly` (each finding once while it persists), `resync` (the client
  lagged on a broadcast: refetch snapshots), `bye` (`session` or `shutdown`, then the stream
  ends). `: ping` comment every 15 s, `retry: 3000`. No `Last-Event-ID` replay.
- Every tick re-validates the session without extending its idle timer (a stream alone does not
  keep a session alive) and recomputes the permitted topics from the current role map: a logout,
  expiry, removed identity or lost permission ends the stream within one tick; events of a topic
  that is no longer permitted are never rendered.
- Backpressure: events go through a 64-slot channel into the response body; a client that does
  not drain it is closed and `bridgex_console_events_dropped_total` is incremented. Nothing is
  buffered without bound.
- Limits: `admin.sse_max_clients` (32) open streams in total, more get 503 `too_many_streams`
  with `Retry-After: 5`. (The planned 4 streams per session cap is not built.)
- Shutdown cancels every stream task first, so a graceful stop never waits for a stream.
- Payloads are the same metadata as the REST feed; never more.

## 9. SPA structure and build

Choice: **Preact + htm, vendored ES modules, no bundler, no npm in CI.** Rationale: zero Node
toolchain in a Rust repo, CSP-clean (htm parses templates without `eval`), ~5 KB of framework.
Optional later: an `esbuild` minify step behind `scripts/build-admin-ui.sh` whose output is
committed; not required for v1.

```
crates/bridgex-server/admin-ui/
  index.html                 # shell; <link rel=stylesheet>, <script type=module src=app.js>; no inline code
  app.js                     # router (hash-less, History API under /admin/), session bootstrap, SSE client
  api.js                     # fetch wrapper: credentials 'same-origin', X-CSRF-Token, error → toast
  sse.js                     # EventSource wrapper, pause/resume, reconnect, resync
  format.js                  # Intl.NumberFormat, bytes/ms autoscale, relative time
  components/                # Table (sortable, sticky header), StatCard, Sparkline, AreaChart, StackedBars,
                             # LineChart, HBar, Modal (focus trap), Toast, ConfirmDialog, Skeleton, EmptyState,
                             # TokenReveal (copy once), Chip, Icon (Lucide sprite <use>)
  pages/                     # login.js, tunnels.js, users.js, user-detail.js, activity.js, statistics.js,
                             # audit.js, abuse.js, system.js
  styles/tokens.css          # copied from design-system/bridgex-console/tokens.css (A8 adds a test that they match)
  styles/app.css             # layout + components, token vars only
  vendor/preact.module.js, vendor/hooks.module.js, vendor/htm.module.js   # pinned versions, LICENSE files kept
  fonts/FiraSans-{400,500,600}.woff2, fonts/FiraCode-{400,500}.woff2, fonts/OFL.txt   # latin subset
  icons/lucide.svg           # sprite with only the icons used; ISC license file
```

- Embedded with `rust-embed` (`#[folder = "admin-ui/"]`, feature `debug-embed` on so debug and
  release builds both embed; no disk reads at runtime). Served under
  `/admin/assets/...` with `ETag` (sha256 of content) and long cache; `index.html` no-store.
  SPA routes (`/admin/users/42`) fall back to `index.html`; `/admin/api/*` never falls back.
- Size budget (test-enforced, A8): all `.js` + `.css` ≤ 150 KB uncompressed; fonts ≤ 250 KB;
  total embedded ≤ 450 KB.
- Design-system rules applied (MASTER.md + pages/statistics.md): dark tokens, Fira Code
  headings/numbers (tabular figures), Fira Sans body, density 8, SVG Lucide icons with
  `aria-hidden` when decorative and `aria-label` on icon-only buttons, `cursor:pointer` on
  clickables, 150-300 ms transitions, visible focus ring (`--color-ring`), `prefers-reduced-motion`
  disables streaming easing and transitions, 44 px touch targets, breakpoints 375/768/1024/1440,
  tables scroll inside a wrapper. MASTER's component snippets that use light values
  (`.modal { background: white }`, `.input { border: #E2E8F0 }`, `.card { background: #0F172A }`)
  are replaced by token vars (`--color-card`, `--color-border`); GSAP from MASTER is not used
  (no dependency; CSS transitions only). Light theme: optional `prefers-color-scheme: light`
  token overrides, contrast ≥ 4.5:1 checked in A9.
- Pages:
  - **Tunnels**: live table (host, user, proto, age, conns, bytes in/out, client IP), filter,
    Kick (confirm dialog with reason), SSE `tunnel` events update rows.
  - **Users**: tabs Pending (badge count) / Active / Blocked+Suspended; Approve dialog with
    quotas (max tunnels, conns/tunnel, req/min, bytes/day, reserved names, reserved_only);
    detail page: tokens (create → TokenReveal shows once with copy button and "I saved it"),
    revoke, live tunnels, 24 h sparkline, block/unblock.
  - **Activity**: streaming table (time, user, tunnel, client IP, method, path, status, bytes,
    duration, UA truncated with title), Pause/Resume, filters, "load older" keyset paging.
  - **Statistics**: exactly `pages/statistics.md` (range chips, live toggle, 5 KPI cards,
    traffic area chart SVG/Canvas >1000 pts, stacked status bars with patterns, top users/
    tunnels HBar + table, latency p50/p95/p99 dash styles, anomalies list as keyboard
    fallback, "Show data" table toggle and text summary per chart).
  - **Audit**: filterable table, chain status indicator.
  - **Abuse**: IP blocks (add CIDR, scope, expiry), rules editor (metric, threshold, window,
    min volume, action, duration, enabled), recent rule hits.
  - **System**: version, uptime, DB size, queue/drops, retention settings (read-only).

## 10. Abuse controls

- **IP blocks**: snapshot of `ip_blocks` (`Vec<Cidr>` per scope). Checked in
  `public_http::handle` right after `client_ip` is known (403, outcome `blocked`, logged with
  status 403) and in `public_tcp`/`control_accept` (`control`/`all` scopes; drop). Expired
  blocks removed by retention job and snapshot refresh.
- **Block user**: §6 + kick.
- **Rules engine** (`abuse.rs`, tokio task every 60 s, reads rollups via the read pool,
  never the hot path): evaluates enabled `abuse_rules` per user (or per IP for
  `auth_failures_per_ip_10m`, `distinct_ips_per_min` from `request_log`). Hit → action:
  `flag` (audit + anomaly entry), `suspend_user` (status `suspended`, `suspended_until = now +
  action_secs`, kick tunnels), `block_ip` (insert `ip_blocks` with expiry). Actor
  `system:rule:<name>`. Idempotent: no repeated action while the subject is already suspended/
  blocked. Shipped default rules exist but are **disabled**.
- **Anomalies** (statistics page): per series, flag buckets where value > median + 6×MAD of the
  previous 60 buckets with a minimum absolute volume; computed on query, not stored.

## 11. Config keys (new)

```toml
[state]
dir = "/var/lib/bridgex"            # required to enable the console; DB at <dir>/bridgex.db
event_queue = 8192
writer_batch = 500
writer_flush_ms = 1000

[retention]
request_log_days = 30
request_log_max_rows = 5_000_000    # oldest rows pruned beyond this
minute_rollup_days = 7
hour_rollup_days = 400
tunnel_history_days = 90
# audit_log: never pruned automatically (CLI only)

[request_log]
enabled = true
ip_mode = "truncated"               # "truncated" (default; /24 IPv4, /48 IPv6) | "full"
log_paths = true                    # false: store only the first path segment ("/api/…")
sample_rate = 1.0                   # 0.0-1.0, applies to request_log rows only, never to rollups

[admin]
enabled = false
host = ""                           # default: domain (the apex)
admin_users = []                    # GitHub logins; empty + enabled = config error
github_client_id = ""
github_client_secret_file = "/opt/bridgex/github_oauth_secret"   # 0600, refused if group/other readable
github_oauth_base = "https://github.com"   # tests point this at a mock
google_client_id = ""               # Google group: client id + secret file + admin_emails, all-or-none
google_client_secret_file = ""
google_oauth_base = "https://accounts.google.com"   # tests point this at a mock
admin_emails = []                   # lowercased on load
local_login = false                 # needs super_admin_password_hash_file (PHC hash, temporary password)
super_admin_password_hash_file = ""
local_users = false                 # needs local_login; super admin creates more users
session_idle_mins = 30
session_max_hours = 12
login_per_min = 10
login_global_per_min = 60           # all-IP cap on /admin/auth/*
google_hd = ""                      # optional hosted-domain restriction (§7c)
sse_max_clients = 32
sse_tick_secs = 2
dev_insecure_http = false           # loopback-only HTTP for tests/dev

[registration]
mode = "allow_list"                 # "allow_list" (today's behavior) | "approval"
default_max_tunnels = 0             # 0 = limits.tunnels_per_user
```

Validation: `admin.enabled` requires `[state]` and at least one sign-in method (GitHub, Google or
`local_login`, see §17);  `registration.mode="approval"` requires `[state]` and `github.enabled`; `admin.host` must
not be a subdomain pattern that tunnels could take (must equal `domain` or be outside it).
`[state]` absent → everything in this plan is off and the server behaves exactly like v0.1.x.
README config table + `docs/` updated in the phase that adds each key.

## 12. Privacy (documented in `docs/privacy.html` and README "Security notes")

- Logged per public request: time, tunnel/user, client IP (from trusted `X-Forwarded-For`),
  method, path without query/fragment, status, bytes, TTFB, duration, user agent.
- Never logged or stored: request/response bodies, any header other than `Host` and
  `User-Agent` (explicitly: `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`),
  query strings, TCP payloads, GitHub access tokens, bridgex tokens (hash only), session ids
  (hash only).
- Retention defaults and knobs (§11), `ip_mode="truncated"` (default), `log_paths=false`,
  `request_log.enabled=false` (rollups only). Audit log retained until pruned via CLI.
- IP truncation: every persisted IP (`request_log.ip`, `tunnel_sessions.client_ip`, `audit_log.ip`,
  `admin_sessions.ip`) goes through the single `truncate_ip()` helper (IPv4 /24, IPv6 /48) when
  `ip_mode = "truncated"`; no other code path writes an address to disk. Docs and README use the
  value `"truncated"` (not `"truncate"`).
- Who can see it: console users holding the matching permission (§7a). Data stays on the server; no telemetry.

## 13. Security checklist (verified by tests in the listed phase)

| Item | Phase |
|---|---|
| CSP header exactly as §7 on every `/admin*` response; no inline script/style in `admin-ui/` (test greps for `<script>` without `src`, `style=`, `on*=` attributes) | A2, A8 |
| `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain` on session cookie | A4 |
| CSRF: missing/wrong token → 403; wrong/missing `Origin` on mutation → 403; token bound to session | A4 |
| OAuth `state` mismatch/missing cookie → 400; PKCE verifier sent; GitHub redirects not followed; token never logged (grep test on captured logs) | A4 |
| Login rate limit per IP → 429 | A4 |
| Non-allow-listed GitHub login → 403 + `login_denied` audit; removed admin's sessions die on next request | A4 |
| No default credentials: `admin.enabled` without `admin_users` fails validation; fresh install has zero admin access | A1, A4 |
| Console refuses plain HTTP (403) unless `dev_insecure_http` + loopback | A2 |
| Every mutating endpoint writes exactly one audit row (table-driven test over all routes) | A6 |
| Audit log UPDATE/DELETE rejected by trigger; hash chain verifies | A1 |
| Tokens/sessions stored as SHA-256 only; token plaintext appears in exactly one response | A5, A6 |
| Request log never contains query strings, `Authorization`, `Cookie` (e2e with secrets in all three; `SELECT` + file grep of DB) | A3 |
| SSE limited per session/global; ends on logout | A7 |
| Body size limit on API requests (64 KiB) and JSON depth limit; unknown fields rejected | A6 |
| Apex can never be registered as a tunnel host | A2 |
| Secret file permission check (refuse group/other readable) | A4 |
| Roles: table-driven test, every route in the §7a table returns 403 for each role lacking its permission and 2xx with it; `pause` admin only; unlisted route denied; mock-only hiding is not relied on | A4, A6 |
| Role change and role-permission change persist in SQLite, write an audit row, and drop the user's other sessions | A6 |
| Local login: only `$argon2id$` accepted, m>=19456 KiB, t>=2, p>=1; weaker parameters rejected on load | A4 |
| Local login: per-account backoff (1 s doubling to 15 min) returns 429 while locked; global limit returns 429; IPv6 /64 shares a bucket; unknown user and wrong password are indistinguishable; `login_failed` audited | A4 |
| Setup token / temporary password works exactly once (second use 401), expires after 24 h, session bound to first client; file hash refused after `local_bootstrap_done`; DB reset does not re-enable it | A4 |
| `must_change` session can reach only the password-change endpoint (else 403); admin reset issues one-time temporary password, forces rotation, drops sessions, audits `password.reset` | A4, A6 |
| Password change drops all other sessions of the identity; no password, hash or setup token in logs or audit (grep test) | A4 |
| Google OIDC: bad signature, wrong `iss`, wrong `aud`, expired, wrong `nonce`, missing PKCE or `email_verified=false` each give 403; identity matched on `sub`, email change keeps access; `hd` mismatch gives 403 when configured | A4 |
| Console origin: startup warning when `admin.host == domain` (M7); with a separate host, tunnel cannot claim it (reserved); oversized or non-`__Host-` cookies ignored | A2, A4 |
| `provider:subject` everywhere: local `alice` and GitHub `alice` get distinct sessions and roles; revoking one leaves the other; token-file id containing `:` rejected | A4, A5 |
| Privacy: `ip_mode` sample parses as `"truncated"`, `"truncate"` is rejected; every persisted IP (`request_log`, `tunnel_sessions`, `audit_log`, `admin_sessions`) equals `truncate_ip()` output (DB scan test) | A3, A6 |
| `admin-ui/` has no `innerHTML` or inline handlers (grep test, L12); mock escapes all interpolated fields | A8 |
| Hot path: queue full does not block or slow a request (test with 1-capacity queue and stalled writer) | A3 |

## 14. Testing strategy

- **Unit**: migrations (fresh + upgrade from each previous version fixture), rollup merge and
  percentile math, histogram bucket edges, path/UA sanitizer table, status tap parser (split
  writes, `HTTP/1.0`, 101, garbage), CIDR block matching, rule evaluation (fake clock),
  cookie/CSRF helpers, OAuth URL builder.
- **Integration** (`crates/bridgex-server/tests/`, in-process server like existing tests,
  `tempfile` state dir, `dev_insecure_http = true` on loopback, GitHub mocked with the local
  hyper mock pattern from `tests/github_auth.rs`; `github.api_base` and `admin.github_oauth_base` point
  at the mock):
  - `admin_auth.rs`: full OAuth round trip, denied login, state mismatch, rate limit, session
    idle/absolute expiry (paused tokio clock where possible, else injected clock), logout,
    CSRF matrix, cookie attributes.
  - `admin_api.rs`: every endpoint happy path + 401 without session + 403 without CSRF; audit
    row per mutation; token shown once.
  - `registration.rs`: unknown GitHub user → pending + client gets Unauthorized message;
    approve → tunnel opens; block → live tunnel closed within 1 s and host 404; quotas
    (max_tunnels, reserved names, reserved_only, requests_per_min 429).
  - `request_log.rs`: requests through a real tunnel (trusted proxy XFF) → rows with correct IP,
    method, path sans query, status, bytes, ttfb; no secrets; 404/429/504 outcomes; WebSocket
    row `kind='ws'`; TCP row.
  - `retention.rs`: rows older than retention deleted, newer kept, max_rows cap, rollups
    survive request_log pruning, expired sessions/blocks removed, audit untouched.
  - `sse.rs`: stream receives `stats` tick and a `request` event after a tunneled request;
    `X-Accel-Buffering: no`; limit 429; ends on logout.
  - `hotpath.rs`: stalled writer + queue cap 1: 200 requests all succeed with p99 within 2× of
    console-disabled baseline; `bridgex_console_events_dropped_total` > 0.
  - `fallback_admin.rs`: tokens.toml `admin = true` bearer on `admin_addr` works; non-admin
    token 401; console disabled → `/api/*` 404.
- **a11y**: A9 runs `@axe-core/playwright` (or `axe-core` injected via Playwright) on each page:
  0 serious/critical violations; keyboard-only walkthrough of Users approve + token reveal and
  Statistics "Show data"; contrast check of token pairs (script reading `tokens.css`, WCAG 4.5:1).
- **Playwright smoke** (A9, feasible: separate `e2e/admin/` folder with its own
  `package.json`, run locally and in an optional non-blocking CI job): server started with
  `dev_insecure_http`, a test-only `admin.test_login_token` (compiled only with
  `--features e2e-test-login`, never in release) to skip GitHub; flows: login → tunnels list
  shows a live tunnel → kick → users approve pending → token create/reveal → statistics renders
  KPIs and live tick → logout. Screenshots at 375/768/1440.
- **manual**: production OAuth login, nginx SSE passes through (no buffering), systemd
  StateDirectory permissions.

## 15. Deploy impact and rollback

Deploy:
- systemd `deploy/systemd/bridgex.service`: add `StateDirectory=bridgex`,
  `StateDirectoryMode=0700` (creates `/var/lib/bridgex` owned by `bridgex`, writable despite
  `ProtectSystem=strict`). Keep `ReadOnlyPaths=/opt/bridgex`. `UMask=0077`.
  `MemoryDenyWriteExecute=yes` and `SystemCallFilter=@system-service` are fine for SQLite
  (no JIT). Secret file `/opt/bridgex/github_oauth_secret` (root:bridgex 0640 → loosen check to
  "not world-readable, not writable by others" to allow group read; document).
- `install-server.sh` / `deploy/bridgex-deploy`: unit file update; `bridgex-deploy` runs
  `bridgex-server db check --config ...` before switching the symlink (fails on newer
  `user_version`), and copies the DB with `bridgex-server db backup` (online `VACUUM INTO`
  `/var/lib/bridgex/backups/bridgex-<tag>-<ts>.db`, keep last 5) before restart.
- Docker: compose gets a named volume `bridgex-state:/var/lib/bridgex` (container stays
  `read_only: true`); `config/server.docker.toml` gets a commented `[state]`/`[admin]` block.
- nginx: unchanged. Apex already proxied to `127.0.0.1:8081` (**manual** check that the apex
  `server_name` is in the nginx server block; if not, that is the only edit). SSE relies on
  `X-Accel-Buffering: no`.
- GitHub: create OAuth App (or reuse the device-flow app) with callback
  `https://bridgex.com/admin/auth/github/callback` (**manual**).

Rollback:
1. Console off without downgrade: set `[admin] enabled = false` (and/or `registration.mode =
   "allow_list"`) and restart → tunnels behave as before; DB untouched.
2. Full off: remove `[state]` → server ignores the DB entirely (v0.1.x behavior); tokens.toml
   users keep working the whole time, so tunnel access never depends on the DB.
3. Binary rollback: `bridgex-deploy` keeps previous releases. Old binaries ignore the new
   `[state]`/`[admin]`/`[retention]`/`[request_log]`/`[registration]` sections because top-level
   `Config` has no `deny_unknown_fields` (only `GithubConfig` does). Caveat: a new key inside
   `[github]` (`oauth_base`) would break old binaries, so A0 puts it under `[admin]`
   (`admin.github_oauth_base`) instead. A0 adds a test pinning this (old-shape `Config` struct
   parses a new config). Tokens-file `admin = true` is likewise rejected by old binaries
   (`Entry` has `deny_unknown_fields`): rollback runbook removes that field first.
4. Schema rollback: binaries refuse a DB with a newer `user_version`; restore
   `bridgex.db.pre-v<N>.bak` or the deploy backup, or point `[state] dir` at a fresh directory.
5. Users approved only in the DB lose access if the console is turned off: documented; the
   rollback runbook says to add critical users to tokens.toml first.

---

## 16. Phases (one Sonnet run each)

Order: A0 → A1 → A2 → A3 → A4 → A5 → A6 → A7 → A8 → A9 → A10. A3 and A4 are independent of
each other once A2 is done; everything else is sequential.

### A0 — Roadmap/docs alignment and config skeleton
Tasks:
- ROADMAP.md: mark the superseded verdicts (§ header of this file) and point G-2.2/G-2.3/G-4.5
  at this plan; add ADMIN_PLAN.md to "Order of work".
- `config.rs`: add `StateConfig`, `RetentionConfig`, `RequestLogConfig`, `AdminConfig`,
  `RegistrationConfig` (all `Option`/`#[serde(default)]`, `deny_unknown_fields` on the new
  structs), validation rules from §11, `admin.github_oauth_base` (default `https://github.com`; not in `[github]`, see §15 step 3).
- Tokens file `Entry` gains `#[serde(default)] admin: bool` (unused until A6).
Acceptance:
- Unit: shipped configs still parse; config with all new sections parses; each validation rule
  has a failing case (admin without admin_users, admin without state, approval without github,
  admin host inside domain as subdomain).
- Unit: a struct mirroring the old `Config` (no new fields) parses a config containing the new
  sections (rollback safety).
- `cargo test --workspace` green; no behavior change.

### A1 — Store: SQLite, migrations, writer, retention
Tasks:
- Add `rusqlite = { version = "0.32", features = ["bundled"] }` (workspace dep), check
  `cargo deny check`.
- `store/mod.rs` (`Store::open(dir)`: dir 0700, file 0600, pragmas, migrations with pre-migration
  backup, downgrade refusal, read pool of 4 connections used via `spawn_blocking`),
  `0001_init.sql` exactly per §4.
- `store/writer.rs`: `Event`, `EventSink` (bounded, `try_send`, drop metric registered in
  `Metrics`), writer thread with batching, rollups (minute + hour fold, histogram), live
  broadcast, shutdown drain, retention job.
- Audit append helper with hash chain + `verify_chain()`.
- Not wired into the server yet except `Shared.events: Option<EventSink>` (None).
Acceptance:
- Fresh DB → `user_version = 1`, all tables/indexes/triggers present.
- DB with `user_version = 99` → open fails with a clear error.
- 10k synthetic events → all rows written in ≤ 25 transactions; rollup counts equal inputs;
  p95 from histogram within one bucket of exact.
- UPDATE/DELETE on `audit_log` fails; `verify_chain()` ok, and detects a row edited with the
  trigger dropped.
- Retention test (§14 `retention.rs` cases at store level) with an injected clock.
- Queue cap 1 + blocked writer: `emit` returns immediately 10k times; drop counter = 9999+.

### A2 — Apex routing, admin HTTP skeleton, static assets, headers
Tasks:
- `admin_web/mod.rs`: `Prefixed<S>` reader, hyper http1 serving on the routed socket, router
  skeleton (`/` → `/admin/`, `/admin/` shell, `/admin/assets/*`, `/admin/api/*` → 401 JSON for
  now, other apex paths 404), security headers (§7), HTTPS detection + 403, client IP via
  `visitor_ip`.
- `rust-embed` dependency; `admin-ui/index.html` placeholder + `styles/tokens.css` copy.
- `public_http::handle`: route `head.host == admin.host` to the console when enabled; otherwise
  current behavior (apex → 404 as today).
- Wire `Store` + `EventSink` + writer into `start()`/`wait()` when `[state]` set.
Acceptance:
- Integration: `GET http://127.0.0.1:<http>/admin/` with `Host: <domain>` and trusted XFP https
  → 200, CSP header exact string, `X-Content-Type-Options`, `Referrer-Policy`, no-store.
- Same without XFP https (non-loopback dev flag off) → 403.
- `Host: <domain>` `/other` → 404; tunnel hosts unaffected (existing e2e green).
- Registering subdomain equal to apex impossible (unit on `Registry`); a client asking
  `--cname <domain>` rejected.
- Console disabled → apex behaves exactly as before (404 "tunnel not found").
- Shutdown with `[state]` set: writer thread joined, DB closed cleanly (WAL checkpointed).

### A3 — Hot-path instrumentation and request log
Tasks: §5 "Hot-path instrumentation" in full: `Head` method/path/UA, `RequestMeta` in
`PendingConn`, `ConnStats` + status/TTFB tap in `Metered`, emit on every exit path in
`data::pair` and early rejects, `Tunnel` opened_at/control_ip/stats, `TunnelOpened/Closed`
events in `control::run`, TCP events, `LastSeen`, `ip_mode`/`log_paths`/`sample_rate`.
Acceptance:
- `request_log.rs` integration (§14) all cases.
- Secrets test: request with `?token=s3cr3t`, `Authorization: Bearer s3cr3t`,
  `Cookie: sid=s3cr3t`, body `s3cr3t` → DB file bytes contain no `s3cr3t`.
- `hotpath.rs` (§14) passes.
- Head parsing unit table for path sanitizing (`/a?b`, `/a#b`, `*`, absolute-form, 600-char
  path, control chars) and UA truncation.
- With `[state]` absent, no `RequestMeta` is built (unit/bench assertion: `sh.events.is_none()`
  short-circuits) and all existing tests pass unchanged.

### A4 — Admin authentication: OAuth, sessions, CSRF, rate limit
Tasks: §7 login flow, `WebLoginProvider` trait (`authorize_url(state, challenge)`,
`exchange(code, verifier) -> Identity { provider, subject, display }`) with a GitHub impl (Google
slots in later), secret-file loading with permission check, `admin_sessions` CRUD, cookie
helpers, CSRF middleware, Origin check, per-IP login limiter, `GET /admin/api/session`,
logout, audit rows (`login`, `login_denied`, `logout`), admin-list reload on SIGHUP.
Acceptance: `admin_auth.rs` (§14) all cases; security checklist rows marked A4.

A4 as built (GitHub path; Google OIDC and local login are A4b, see the A4b paragraph below): the session identity is
`github:<numeric id>` (the allow-list matches the login, which is kept in `admin_identities.display`
and re-checked on every request). Migration 0003 adds `admin_identities` (identity, provider,
display, role) and renames `admin_sessions.login` to `identity` and adds `bound_ip` (0001 had the
pre-amendment shape). The CSRF token is derived from the session cookie
(`b64url(sha256("bridgex-csrf-v1:" || cookie))`) so `GET /session` can re-issue it while only its
hash is stored. Logout is `POST /admin/api/logout`. Routes in the §7a table whose handlers do not
exist yet pass authorization and answer 501 `not_implemented`. `meta.role_perms` is read with
defaults when absent (no seed row). Extra audit actions: `session.revoked`. Config:
`admin.login_global_per_min`.

A4b as built (Google OIDC and local login). Differences from the §7b/§7c text are deliberate:
- Local login: `POST /admin/auth/local` (JSON `{username,password}`, `Origin` must equal the console
  origin and the content type must be JSON; there is no session yet, so no CSRF token). The super
  admin is username `super`, identity `local:super`, role admin. Until a password change the hash
  comes from `super_admin_password_hash_file` (argon2id PHC, mode 0600, read once at startup; other
  algorithms or a memory cost above 1 GiB refuse startup) and the session has `must_change`. The
  setup-token flow of §7b is not built. Migration 0005 adds `admin_credentials` (identity,
  username, phc, must_change, disabled) and `admin_sessions.must_change`; the database hash
  overrides the file hash from the first change, so the bootstrap password stops working. Hashes
  written by the server use m=19456, t=2, p=1; rehash on login is not built.
- Lockout is per submitted username (known or not, so the response never reveals existence): 5
  failures lock it for 15 minutes (429 `locked`, password not checked), kept in memory (a restart
  clears it). Unknown, disabled and wrong-password logins all run one argon2 verify (unknown ones
  against a startup-generated dummy hash) and answer the same 401. Per-IP and global limits are the
  existing `login_per_min` / `login_global_per_min`. Audit: `login`, `login_failed`
  (`bad_credentials`|`locked`), `login_locked`, `login_denied` (`origin`), `password.change`,
  `password.change_failed`; never password material.
- `must_change` sessions get 403 `password_change_required` on every console API route except
  `GET /session` (so the SPA can tell) and `POST /logout`, plus `POST /admin/auth/password`
  (`{current,new}`, session + CSRF header + Origin, new >= 12 chars and different, the current
  password counts toward the lockout). A change keeps the calling session (not rotated), clears its
  flag and deletes the identity's other sessions. Local sessions die when `local_login` is turned off.
- Local users: store functions `store::local::{create_user,set_disabled}` (audited
  `local_user.create|disable|enable`; created users start with `must_change`); HTTP routes arrive
  with A6.
- Google: discovery (`/.well-known/openid-configuration`, issuer must equal `google_oauth_base`) gives
  the token endpoint and JWKS URI, cached 1 h, JWKS refetched on an unknown `kid` at most every 30 s.
  The oauth cookie is `state.verifier.nonce`; the pending server-side entry also stores
  `sha256(verifier.nonce)`, so a cookie with the right state but altered verifier or nonce is refused
  without burning the flow. Allow-list: lowercased `admin_emails` (reloaded on `SIGHUP`), identity
  `google:<sub>`, display = email, re-checked on every request. `google_hd` is not implemented.

### A5 — Registration gate, panel tokens, quotas, reserved names, blocks
Tasks: §6 in full: `GatedAuth`, `DbTokenAuth`, snapshots, identity mode for GitHub with
auto-approve lists, `Event::Register` → pending row + audit, per-user `UserLimits` in
`Registry`/`Tunnel`, per-tunnel request rate limit, reserved names in `Registry`, kick API on
`Registry` (`list()`, `get(id)`, `kick(id, reason)`), block → kick, IP block snapshot enforced in
`public_http`/`public_tcp`/`control_accept`.
Acceptance: `registration.rs` (§14) all cases; tokens.toml user keeps working with DB present
and with the DB directory made unwritable (writer errors logged, auth unaffected);
`registration.mode = "allow_list"` reproduces today's behavior (existing `github_auth.rs` green).

### A6 — Admin JSON API + fallback admin
Status: the JSON API half is DONE (section 8, `tests/admin_api.rs`); the fallback bearer API on
`admin_addr`, the `admin` subcommands, `/roles`, `/rules` and pre-creating non-local users remain.
Tasks: every endpoint in §8 except `/stats/*`, `/anomalies`, `/stream`; JSON error shape,
pagination, body limits, `deny_unknown_fields` on request DTOs, audit row per mutation in the
same transaction; fallback bearer API on `admin_addr` (§7) and `bridgex-server admin ...`
subcommands.
Acceptance: `admin_api.rs` and `fallback_admin.rs` (§14); table-driven test enumerating all
mutating routes asserts exactly one new audit row each; token plaintext only in the create
response (search all other responses and DB).

### A7 — Statistics API, SSE, anomalies, rules engine
Status: DONE except the 4-per-session stream cap. Rules engine built later: `abuse.rs` runs every 60 s;
rule writes are `POST /rules`, `PATCH|PUT /rules/{id}` (PUT needs every field), `DELETE /rules/{id}` (`manage_setup`,
CSRF, audit `rule.create|update|delete`); hits write `rule.flag` / `user.suspend` / `ip.block` rows as
`system:rule:<name>` and a `rule` SSE event on the `stats` topic; `GET /rules` adds `abuse_recent_hits`. Deviations:
flags are not repeated for one rule+subject within max(window, 10 min); admins are flagged, never suspended;
loopback prefixes are never blocked; `block_ip` blocks the stored prefix (/24 or /48) with scope `public`;
`unblock` also lifts a suspension. `PUT /roles/{role}` is admin-only (stricter than `manage_users`), refuses `admin`
and `pause`, audits `role.permission`. Built: `/stats/overview`, `/tunnels/history`, `/system`, `/anomalies`, `/roles`,
`/rules` (read-only), `/stream`, the `bytes_per_day` budget, the pause-expiry audit row
(`tunnel.resume`, actor `system`, `reason: pause_expired`), migration not needed (rollups
already hold the 24-bucket latency histogram). Tests: `tests/admin_stats.rs`, unit tests in
`gate.rs` and `admin_web/sse.rs`.
Original tasks: `/stats/*` queries over rollups (minute ≤ 24 h, hour beyond; previous-period deltas;
sparkline 60 pts; histogram merge → p50/p95/p99), top users/tunnels, anomalies (§10), SSE
endpoint (§9a), `abuse.rs` rules engine with actions, `/rules` + `/system` endpoints.
Acceptance: seeded-rollup tests for each stats endpoint (known answers, empty range, single
bucket); `sse.rs` (§14); rule tests with fake clock: `requests_per_min` over threshold →
user suspended + tunnels kicked + audit `system:rule:<name>`; suspension expires; disabled rule
does nothing; `block_ip` rule adds expiring block that is enforced.

### A8 — SPA shell and operational pages
**Built (differs from the text below):** dependency-free vanilla ES modules (no Preact/htm, no fonts, no vendor dir),
hash routing (`/admin/users/42` is rewritten to `/admin/#/users/42`), `theme.js` classic script for the
pre-paint theme, `styles/app.css` (mock colours; `tokens.css` is still embedded but not linked).
Assets carry a SHA-256 `ETag` (304 on `If-None-Match`) and `no-cache` (names are not hashed); the shell is `no-store`;
any other `GET /admin/...` path outside `api/`, `auth/`, `assets/` serves the shell. New public
`GET /admin/auth/methods` returns `{github, google, local}`. Tests: `tests/admin_ui.rs`. Pages: Overview (with
anomalies), Tunnels, Activity, Users (+detail dialog), Roles (read-only), Setup (IP blocks, reserved names, rules, system), Audit.
Not built: separate Statistics page and zoom (A9), rule/role editing, fonts, icons sprite file.
Tasks: §9 structure, vendored Preact/htm (pinned, license files), fonts (latin subset woff2, OFL),
Lucide sprite, tokens.css, layout/nav, login page (button → `/admin/auth/github/start`),
session bootstrap, api/sse modules, components, pages Tunnels, Users (+ detail, approve dialog,
TokenReveal), Activity, Audit, Abuse, System. Light-theme token overrides.
Acceptance:
- Rust test: embedded asset set contains `index.html`, `app.js`, fonts; size budget (§9) holds;
  no `<script>` without `src`, no `style=` / `on…=` attributes in any embedded file; every
  referenced asset path exists; `admin-ui/styles/tokens.css` equals
  `design-system/bridgex-console/tokens.css`.
- Integration: `/admin/users/42` returns the shell; `/admin/api/nope` returns JSON 404, not
  the shell; asset `ETag` + 304 on `If-None-Match`.
- **manual**: pages render against a local server with seeded data, checked against
  MASTER.md pre-delivery checklist.

### A9 — Statistics page, accessibility, Playwright smoke
**Status: DONE with deviations.** Playwright lives in `e2e/` (not `e2e/admin/`): auth, pages, tunnels, users, axe a11y
and responsive specs, run by the `e2e` CI job. There is no separate Statistics page or zoom (statistics are on Overview)
and no `e2e-test-login` cargo feature; deferred to a later phase together with the rules engine.
Tasks: Statistics page per `pages/statistics.md` (charts as Preact SVG components, Canvas path
for >1000 pts with downsampling, live mode via SSE with 300 s buffer and Pause, reduced-motion,
"Show data" tables, text summaries, keyboard focus values, +/- zoom and Reset), `e2e/admin/`
Playwright project with axe checks and the smoke flow (§14), contrast check script,
`e2e-test-login` cargo feature.
Acceptance: Playwright smoke passes locally (`npx playwright test` in `e2e/admin/`); axe: 0
serious/critical on all pages; contrast script passes for both themes; release build
(`cargo build --release`) does not contain the test-login route (test asserts feature off →
404).

### A10 — Deploy, docs, backup, rollback rehearsal
**Status: DONE (repo artifacts), 2026-12-07; the production rehearsal is still manual.** Built: `bridgex-server backup <file>` and
`restore-check <file>` (top-level subcommands, not `db backup|check`; `src/store/backup.rs`: `VACUUM INTO` snapshot, 0600,
no overwrite, integrity_check, schema version, audit chain + anchor), the existing pre-migration `bridgex.db.pre-v<N>.bak` and
newer-schema refusal (tested), `deploy/bridgex-backup` + `bridgex-backup.{service,timer}` (daily, keep 14), pre-deploy backup
and symlink rollback in `deploy/bridgex-deploy`, `deploy/bridgex-rollback <tag>`, harnesses `deploy/test-deploy.sh` and
`deploy/test-backup.sh`, `StateDirectory=bridgex` + `StateDirectoryMode=0700` in the unit, README "Admin console" runbook,
completed `config/server.example.toml`, a `deploy-scripts` CI job. `prune-audit` is built as a top-level
subcommand: `bridgex-server prune-audit --older-than <days> [--dry-run] [--config|--state-dir] [--audit-key-file]`
(no default; the flag is required). It verifies the chain, removes the leading run of rows older than the cutoff (the newest
row always stays), stores a checkpoint (`audit_prune_id|hash|mac` in `meta`, MAC'd when keyed) that `verify_chain`
starts from, appends `audit.pruned`, re-verifies and rolls back on failure. No API endpoint (CLI only, as planned). Not built: `docs/admin.html`,
`docs/privacy.html`, lychee link check, CHANGELOG, compose volume changes, `systemd-analyze verify` as a hard CI gate.
Tasks: systemd unit (§15), `install-server.sh` and `deploy/bridgex-deploy` (db check + backup),
docker compose volume, `config/server.example.toml` + `server.docker.toml` commented blocks,
`bridgex-server db backup|check|prune-audit` subcommands, README (config table rows for every new
key, "Admin console" section, privacy summary), `docs/admin.html`, `docs/privacy.html`, docs link
check, CHANGELOG/version bump note.
Acceptance:
- `systemd-analyze verify` on the unit (CI job on ubuntu) passes; unit contains
  `StateDirectory=bridgex`.
- Test: `db backup` produces a DB that opens and passes `verify_chain()`; `db check` fails on a
  newer `user_version`; `prune-audit` leaves a valid chain with an `audit.pruned` row.
- Test: config with `[admin] enabled=false` + `[state]` → console 404, tunnels fine; config
  without `[state]` → no file created in the state dir.
- lychee: 0 broken links in `docs/`.
- **manual**: deploy to production, OAuth login as `admin_users` member, approve a pending user,
  watch live stats over nginx (SSE not buffered), then rehearse rollback steps 1-4 of §15.

## 17. Decisions (owner delegated: "pick the right one")

1. **tokens.toml fallback admin: yes.** Entries with `admin = true` may use the admin API with a bearer
   token, but only on the separate loopback `admin_addr` listener (127.0.0.1), never on the public HTTP
   listener. nginx also connects from loopback, so the bearer API must not live on the proxied listener.
2. **Second GitHub OAuth app** for the web login (callback `https://<domain>/admin/callback`, client
   secret only on the server, under `[admin]`). The device-flow app stays unchanged and is used only by
   the CLI.
3. **Client IPs: truncated by default** (`ip_mode = "truncated"`: IPv4 /24, IPv6 /48 are persisted). Full
   addresses exist only in memory (live rate limits, blocks, current sessions) and are never written to
   disk unless the operator opts in with `ip_mode = "full"`. The README documents the trade-off.
4. **User self-service page: yes, as a later phase (A11)** after the admin console ships: approved users
   see their own tokens (hash prefix, created, last used), usage and quotas, and can revoke tokens.

Multi-method sign-in (added 2026-12-03): the console accepts any of GitHub OAuth, Google OAuth or local login; at least one must be configured when `admin.enabled`. GitHub (`admin_users`, client id, secret file) and Google (`admin_emails`, client id, secret file) are all-or-none groups. `local_login` needs `super_admin_password_hash_file` (a PHC hash of a temporary super-admin password, forced change at first sign-in); `local_users` (needs `local_login`) lets the super admin create more users. Secrets stay in `*_file` paths, never inline. `registration.mode = "approval"` still requires `[github] enabled`.

Console origin (S1-2, M7): recommended `admin.host` is a separate registrable domain or a dedicated reserved host that tunnels cannot take, with `__Host-` cookies. Hosting on the tunnel apex remains supported only as a documented risk with a startup warning (§7e). Roles, local-login hardening, Google OIDC checks and `provider:subject` keys are specified in §7a-§7d.
