# Changelog

All notable changes to bridgex are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Release dates are not recorded in this file.

## [Unreleased]

## [0.1.4]

Workspace version in `Cargo.toml`.

### Added
- Abuse rules engine: metrics `requests_per_min`, `error_5xx_ratio`, `bytes_per_hour`, `distinct_ips_per_min` and `auth_failures_per_ip_10m`; actions `flag`, `suspend_user` and `block_ip`. Default rules ship disabled. Rules are edited on the Setup page.
- Role permission editing: admins change the member and viewer permission sets on the Roles page or with `PUT /admin/api/roles/{role}`; changes are audited.
- Documentation: admin console page (`docs/admin.html`) and CHANGELOG.
- Separate Statistics page with a range selector (1h, 24h, 7d, 30d), per-metric charts and tables.
- `bridgex-server prune-audit --older-than <days> [--dry-run]` with a verifiable checkpoint.
- Documentation: privacy notice, `docs/robots.txt`, `docs/sitemap.xml` and a 404 page.

### Security
- Updated `serde_json` to 1.0.157 (RUSTSEC-2026-0649 and RUSTSEC-2026-0650).

## [0.1.3]

Tagged before the abuse rules engine, role editing, `prune-audit` and the Statistics page; those are in 0.1.4.

### Added
- Admin console (ADMIN_PLAN phases A2-A10): an embedded single-page app and JSON API under `/admin`, served by `bridgex-server` itself and off unless `[admin]` and `[state]` are configured. Pages: Overview, Statistics, Tunnels, Activity, Users, Roles, Setup and Audit log, with light and dark themes and an accessibility-tested UI.
- Embedded SQLite state (`[state]`): users, hashed tunnel tokens, reserved names, IP blocks, request log, usage rollups, tunnel history, admin sessions and an append-only audit log. Writes go through a bounded queue and a batching writer thread; the tunnel hot path never waits on the database.
- Console sign-in: local login (argon2id, super admin plus optional local users, forced password change, per-account backoff, per-IP and global rate limits), Google (OIDC with PKCE, state and nonce) and GitHub OAuth. Sessions use a `__Host-` cookie and CSRF token.
- Registration approval mode: new users wait in a pending queue until an admin approves them and sets quotas (tunnels, requests per minute, bytes per day).
- Live updates over server-sent events (`/admin/api/stream`) for stats, tunnels, activity and anomaly events.
- Statistics: traffic, status classes, latency percentiles, top users, tunnels and paths over 1 hour, 24 hours, 7 days and 30 days (shown on Overview).
- Anomaly detection: error spikes, traffic spikes, repeated sign-in failures and tunnel churn.
- Audit log hash chain (HMAC with `audit_key_file`) and chain verification.
- Backups: `bridgex-server backup` and `restore-check`, the `bridgex-backup` script with a systemd timer, and automatic `bridgex.db.pre-v<N>.bak` copies before schema migrations.
- Deploy tooling: `bridgex-deploy` (pre-deploy database backup, health check, rollback on failure), `bridgex-deploy-ssh` forced command, and `bridgex-rollback <tag>`.
- `bridgex-server hash-password` for creating the super admin hash.
- CI workflows for build, test and release (`.github/workflows`).

### Changed
- Console-related security hardening: strict CSP, `no-store` shell, SHA-256 ETags on assets, secret files must be mode 0600, client addresses truncated by default (`request_log.ip_mode = "truncated"`).
- The systemd unit gained hardening options and a state directory.

### Fixed
- Per-IP connection cap on data-port and public connections (security audit S0-5).
- Several flaky tests.

## [0.1.2]

Release notes for this version were not recorded in the repository. It is the version that 0.1.3 deployed over and the target of `bridgex-rollback 0.1.2`.

## [0.1.1]

Patch release from the ROADMAP ("fix what's deployed", no protocol change). Contents as planned in ROADMAP.md groups G-1.1 to G-1.3; check the git history for the exact set that shipped.

### Fixed
- Client banner printed `http://` instead of `https://` behind an nginx edge (`public_https`).
- Behind a trusted proxy the real visitor address is taken from `X-Forwarded-For`, and request heads get `Connection: close` unless they are upgrades.
- Hot certificate reload on SIGHUP, and caps on unpaired data connections.
- `admin_addr` in the Docker config binds to loopback; `bridgex-debug frames` supports TLS and `inspect` uses a non-conflicting default port.

## [0.1.0]

First deployed release.

### Added
- HTTP and raw TCP tunnels with subdomains and WebSocket upgrades.
- TLS (rustls) on control and data channels; tokens never cross the network in plaintext.
- Token-file and GitHub (device flow) authentication with allow-lists.
- Per-user and per-tunnel limits, timeouts, per-IP rate limits and trusted-proxy aware `X-Forwarded-*`.
- Prometheus `/metrics` and `/healthz`, graceful shutdown with drain, systemd unit.
- `bridgex-debug` request inspector.
- One static binary per side; installers for macOS, Linux and Windows; Docker image; release CI/CD.
