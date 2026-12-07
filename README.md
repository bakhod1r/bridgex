<p align="center">
  <img src="docs/assets/logo.png" alt="bridgex" width="300">
</p>

<p align="center"><b>Self-hosted tunnels in Rust.</b> Put a service on your laptop at
<code>https://name.your-domain.com</code> or on a public TCP port, through a server you control.</p>

<p align="center">
  <a href="https://github.com/bakhod1r/bridgex/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bakhod1r/bridgex/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/bakhod1r/bridgex/releases"><img alt="release" src="https://img.shields.io/github/v/release/bakhod1r/bridgex?include_prereleases"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-success">
  <a href="https://bakhod1r.github.io/bridgex/"><img alt="docs" src="https://img.shields.io/badge/site-bridgex-orange"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#run-your-own-server">Run a server</a> ·
  <a href="#admin-console">Admin console</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#configuration-reference-servertoml">Config</a> ·
  <a href="#security-notes">Security</a> ·
  <a href="#debug-tools-bridgex-debug">Debug tools</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

## Features

- **HTTP and raw TCP tunnels**: subdomains, WebSocket upgrades, any TCP protocol (SSH, databases).
- **Encrypted by default**: control and data channels use TLS (rustls); tokens never cross the network in plaintext.
- **One static binary per side.** Without the console there is no database: tokens live in a file, state lives in memory. With the console, state lives in one SQLite file.
- **Safe to run in public**: per-user and per-tunnel limits, timeouts, per-IP rate limits, trusted-proxy aware `X-Forwarded-*`.
- **Operable**: Prometheus `/metrics`, `/healthz`, graceful shutdown with drain, hardened systemd unit, pre-deploy backups, rollback-on-failure deploys.
- **Admin console** (optional): live tunnels, users and quotas, statistics, anomaly detection, abuse rules, roles, tamper-evident audit log, backups.
- **Request inspector** (`bridgex-debug`) to see every request that goes through a tunnel.
- **Auth**: token file or GitHub login with allow-lists; console sign-in with GitHub, Google or a local super admin.

## Contents

| | |
|---|---|
| Use it | [Quick start](#quick-start) |
| Host it | [Run your own server](#run-your-own-server), [TLS certificates](#tls-certificates-lets-encrypt), [Deploys](#deploys), [nginx edge](#behind-an-nginx-edge-proxy) |
| Manage it | [Admin console](#admin-console), [Backup, restore, rollback](#backup-restore-rollback-runbook) |
| Understand it | [How it works](#how-it-works), [Configuration reference](#configuration-reference-servertoml), [Security notes](#security-notes) |
| Contribute | [Development](#development), [`ADMIN_PLAN.md`](ADMIN_PLAN.md), [`CHANGELOG.md`](CHANGELOG.md) |

More: [project site](https://bakhod1r.github.io/bridgex/), [admin console docs](docs/admin.html), [privacy notice](docs/privacy.html), [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

## Admin console

An optional web console served by `bridgex-server` itself (SQLite state, embedded single-page app, no CDN). It is **off by default**: without `[state]` and `[admin] enabled = true` the server behaves exactly as before and creates no files.

### What exists today

- **Sign-in**: GitHub OAuth (web flow, second OAuth app, `admin_users` allow-list), Google OIDC (`admin_emails`) and a local super admin (`local_login`, argon2id hash, forced password change at first sign-in, optional `local_users`). At least one method must be configured. Sessions are `__Host-` HttpOnly cookies with CSRF protection and idle/absolute timeouts; login attempts are rate limited.
- **Roles**: `admin`, `member`, `viewer`. The admin role is fixed; admins edit what `member` and `viewer` may do on the Roles page (`PUT /roles/{role}`).
- **JSON API** under `/admin/api`: tunnels (kick, pause, resume), users (approve, block, quotas), API tokens, local users, activity, audit log, IP blocks, reserved names, abuse rules, roles, statistics, anomalies, system info. Every mutation writes a hash-chained audit row.
- **SPA** under `/admin/`: Overview (KPIs, traffic, status classes, latency percentiles, anomalies), Statistics (range selector, charts and tables), Tunnels, Activity, Users, Roles, Setup (IP blocks, reserved names, abuse rules, system), Audit.
- **Abuse rules engine**: rules over requests per minute, 5xx share, bytes per hour, distinct addresses and failed sign-ins, with the actions flag, suspend user or block address prefix (see the runbook).
- **Live updates**: Server-Sent Events at `/admin/api/stream` (capped by `sse_max_clients`).
- **Statistics**: minute and hour rollups, request log with configurable IP truncation and retention.
- **Quotas**: per-user `max_tunnels`, `requests_per_min`, `bytes_per_day` (charged about every second while a connection runs, which is cut once the budget is crossed), enforced on the hot path; `registration.mode = "approval"` queues new GitHub users as pending.
- **Operations**: online database backup and verification (`bridgex-server backup`, `restore-check`), automatic pre-migration copy, daily backup timer, pre-deploy backup and rollback scripts (see the runbook below).

### What does not exist yet

- **Custom roles** (only the three built-in roles exist; their permission sets are editable).
- The **4-streams-per-session** SSE cap (only the global `sse_max_clients` applies).
- Chart **zoom** on the Statistics page and the user self-service page.
- A `bridgex-server` API for pruning the audit log (it is a CLI command only).
- Live verification of the full test suite for the newest additions (abuse rules, role editing, Statistics page) is recorded in [`ADMIN_PLAN.md`](ADMIN_PLAN.md).
- Fonts and an icon sprite file (system fonts, inline icons).
- The screenshots in `docs/assets` and `console-mock/` come from the design mock with simulated data, not from the live console.

![Admin console design mock: sign-in, first-login password, overview, tunnel pause, users, roles and limits, tokens, statistics, setup checks](docs/assets/console-tour.gif)

### Setup walkthrough

1. **State and secrets.** The systemd unit creates the state directory (`StateDirectory=bridgex`, `/var/lib/bridgex`, mode 0700). Create an audit key:

   ```sh
   head -c 48 /dev/urandom | base64 | sudo install -m 600 -o bridgex -g bridgex /dev/stdin /opt/bridgex/audit.key
   ```

2. **Pick sign-in methods** (any combination; each group is all-or-none):
   - **GitHub**: Settings, Developer settings, OAuth Apps, New. Homepage `https://<console host>/`, callback `https://<console host>/admin/auth/github/callback`. This must be a *second* app, not the device-flow app the CLI uses. Put the client secret in a 0600 file and set `github_client_id`, `github_client_secret_file`, `admin_users = ["your-login"]`.
   - **Google**: Cloud Console, APIs and Services, Credentials, Create OAuth client ID (Web application). Authorized redirect URI `https://<console host>/admin/auth/google/callback`. Set `google_client_id`, `google_client_secret_file`, `admin_emails = ["you@example.com"]`.
   - **Local super admin**: `printf '%s\n' "$TEMP_PW" | bridgex-server hash-password > /opt/bridgex/super_admin.phc && chmod 600 /opt/bridgex/super_admin.phc`, then `local_login = true` and `super_admin_password_hash_file`. Sign in as `super`; the console forces a new password first.
3. **Config.** Uncomment and fill the `[state]`, `[admin]`, `[retention]`, `[request_log]` blocks in [`config/server.example.toml`](config/server.example.toml). Secret files must be mode 0600. Restart with `systemctl restart bridgex` and read `journalctl -u bridgex` for warnings (for example `admin.host` equal to `domain`).
4. **Console host.** Serve the console on a **separate registrable domain** (for example `console.example.net`, not `console.tunnel.example.com`): tunnel owners control `*.tunnel.example.com`, and cookie and same-site protections only hold when the console does not share a registrable domain with tunnel content. Set `admin.host = "console.example.net"`. Hosting on the tunnel apex works but the server warns at startup.
5. **nginx for the console host** (TLS terminated by nginx, proxy to the HTTP listener; list nginx in `trusted_proxies`):

   ```nginx
   server {
       listen 443 ssl;
       server_name console.example.net;
       ssl_certificate     /etc/letsencrypt/live/console.example.net/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/console.example.net/privkey.pem;

       location / {
           proxy_pass http://127.0.0.1:8081;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $remote_addr;
           proxy_set_header X-Forwarded-Proto https;
       }
       # Server-Sent Events: must not be buffered, and the stream is long lived.
       location = /admin/api/stream {
           proxy_pass http://127.0.0.1:8081;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $remote_addr;
           proxy_set_header X-Forwarded-Proto https;
           proxy_set_header Connection "";
           proxy_buffering off;
           proxy_cache off;
           proxy_read_timeout 1h;
           add_header X-Accel-Buffering no;
       }
   }
   ```

   WebSocket upgrade headers are not needed; the stream is plain SSE over HTTP/1.1.
6. **First sign-in**, then approve pending users under Users and check the audit chain on the Audit page.

### Backup, restore, rollback (runbook)

All commands run on the server; none needs the service stopped except the restore.

- **Backup now**: `sudo -u bridgex /opt/bridgex/bin/bridgex-server backup /var/lib/bridgex/backups/manual-$(date -u +%Y%m%dT%H%M%SZ).db --config /opt/bridgex/server.toml`. It takes a consistent snapshot (SQLite `VACUUM INTO`: the audit rows and the chain anchor always match), writes mode 0600, refuses to overwrite and verifies the copy before reporting success.
- **Verify a backup**: `bridgex-server restore-check <file> --config /opt/bridgex/server.toml` opens it read-only, runs `PRAGMA integrity_check`, checks the schema version is not newer than the binary and verifies the audit hash chain (the key comes from `--config` or `--audit-key-file`; a keyed log fails without it).
- **Daily backups**: install `deploy/bridgex-backup` to `/usr/local/sbin/` and `deploy/systemd/bridgex-backup.service` plus `.timer` to `/etc/systemd/system/`, then `systemctl enable --now bridgex-backup.timer`. It writes `/var/lib/bridgex/backups/bridgex-<UTC>.db` as the `bridgex` user, verifies each file and keeps the newest 14 (`BRIDGEX_BACKUP_KEEP`, set with `systemctl edit bridgex-backup`). With a custom `[state]` dir the unit needs a drop-in, because it hardcodes `/var/lib/bridgex`: run `systemctl edit bridgex-backup` and add `[Unit]` / `ConditionPathExists=` (empty, resets the list) / `ConditionPathExists=<dir>/bridgex.db`, then `[Service]` / `ReadWritePaths=<dir>`; do the same `ReadWritePaths=<dir>` for `bridgex.service`. Backups sit on the same disk: copy them off the host (rsync, restic) for real disaster recovery. They hold user data, token hashes and the audit log, so protect them like the database.
- **Prune the audit log**: never automatic. `bridgex-server prune-audit --older-than 365 --dry-run --config /opt/bridgex/server.toml` shows what would go; drop `--dry-run` to do it. `--older-than <days>` is mandatory. It verifies the hash chain first (a broken chain is refused), deletes the leading run of rows older than the cutoff (the newest row always stays), records a checkpoint so `restore-check` and `GET /audit/verify` keep passing, and appends an `audit.pruned` row. Take a backup first; pruned rows are gone.
- **Abuse rules**: the Setup page edits rules (`GET|POST /rules`, `PATCH|PUT|DELETE /rules/{id}`, permission `manage_setup`, every change audited). A rule is a metric (requests per minute, 5xx share, bytes per hour, distinct addresses per minute, failed sign-ins per address prefix) over a window with an action: flag, suspend the user (and end their tunnels), or block the address prefix for the public listener. The engine runs every minute, acts as `system:rule:<name>`, never repeats an action on an already suspended or blocked subject, never suspends admins and never blocks loopback. Shipped rules start disabled.
- **Role permissions**: admins edit the member and viewer rows on the Roles page (`PUT /roles/{role}` with `{"permissions": [...]}`); the admin role and `pause` are fixed. Changes are audited as `role.permission` and apply on the next request.
- **Restore**: `systemctl stop bridgex`; `restore-check` the chosen file; copy it over `/var/lib/bridgex/bridgex.db` (owner `bridgex`, mode 0600) and delete any stale `bridgex.db-wal` and `bridgex.db-shm` beside it; `systemctl start bridgex`. Rows written after the backup are lost.
- **Migrations**: a newer binary applies schema migrations at start. Before migrating an existing database it writes `bridgex.db.pre-v<N>.bak` (consistent copy, mode 0600) in the state directory; a failed migration rolls back.
- **Downgrade policy**: a binary only runs a database whose schema version is less than or equal to the one it knows. An older binary on a newer database refuses to start with `database schema version N is newer than this binary supports`. Rolling back across a schema change therefore means restoring the matching backup (`bridgex.db.pre-v<N>.bak` or a pre-deploy backup) first. Rolling back between releases with the same schema needs no database change.
- **Deploy** (`deploy/bridgex-deploy`): when `/var/lib/bridgex/bridgex.db` exists it writes `backups/pre-deploy-<tag>-<UTC>.db` with the new binary before switching (a failed backup aborts the deploy; the 10 newest by modification time are kept and the one just made is never pruned). If the health check fails it restores the previous release symlink and restarts; the pre-deploy backup is kept and is what to restore if the new release already migrated the database.
- **Roll back a release**: `sudo /usr/local/sbin/bridgex-rollback <tag>` switches to an installed `/opt/bridgex/releases/<tag>`, restarts, waits for `/healthz` and puts the previous release back if it is not healthy. It never touches the database.
- **Upgrade steps**: (1) `systemctl start bridgex-backup.service`; (2) deploy the new tag; (3) check `/healthz`, the console Audit page and `journalctl -u bridgex`; (4) if wrong, `bridgex-rollback <previous tag>`, restoring the pre-deploy backup first if the schema changed.
- **Unit hardening**: `deploy/systemd/bridgex.service` keeps `ProtectSystem=strict`; only the state directory is writable and `/opt/bridgex` is read-only. Expect `systemd-analyze security bridgex.service` to rate the unit "OK" (the reference host scores 1.1, lower is better). If a change worsens it, fix the cause instead of loosening a sandbox option. If you move `state.dir`, add `ReadWritePaths=<dir>` and nothing else.

### Security notes

- Keep the console on its own registrable domain behind TLS, set `audit_key_file` so a database writer cannot forge the audit chain, and ship the `audit_anchor` log lines off the host.
- Client IPs are truncated by default (IPv4 /24, IPv6 /48); `ip_mode = "full"` stores them whole. `request_log.enabled = false` keeps rollups only.
- The bearer-token admin API lives only on the loopback `admin_addr`, never on the proxied listener.
- Secret files (OAuth secrets, hash file, audit key) must be 0600; the server refuses weaker modes.
- The console is served with a strict CSP, a `no-store` shell and SHA-256 ETags on assets; there are no inline scripts and no third-party requests.

## Quick start

You need a bridgex server (yours or a friend's: see [Run your own server](#run-your-own-server)) and its token.

**1. Install the client**

| Platform | Command |
|---|---|
| macOS / Linux | `curl -fsSL https://bakhod1r.github.io/bridgex/install.sh \| sh` |
| Windows (PowerShell) | `irm https://bakhod1r.github.io/bridgex/install.ps1 \| iex` |
| Homebrew | `brew install bakhod1r/bridgex/bridgex` |
| Cargo | `cargo install --locked --git https://github.com/bakhod1r/bridgex bridgex-client` |
| Manual | download the archive from [Releases](https://github.com/bakhod1r/bridgex/releases), verify it against `SHA256SUMS`, put `bridgex` on your `PATH` |

The installers verify the SHA-256 checksum and refuse to install on a mismatch.

**2. Save the token and open a tunnel**

```sh
bridgex --server tunnel.example.com:4321 auth --token-stdin < token.txt   # saved with 0600 permissions
bridgex --server tunnel.example.com:4321 http 3000                # random subdomain
bridgex --server tunnel.example.com:4321 http 3000 -s myapp       # stable subdomain
bridgex --server tunnel.example.com:4321 tcp 22                   # raw TCP on a public port
```

`--token-stdin` reads the token from stdin (trimmed) so it stays out of shell history and `ps`; it works for `auth` and for tunnel commands. The positional `auth <TOKEN>` and `--token` forms still work but are deprecated for the same reason.

The client uses TLS for the control and data connections by default (certificates are
verified against the web PKI, SNI is the server host). Plaintext is only used for loopback
servers or with `--insecure-plaintext` (`BRIDGEX_INSECURE_PLAINTEXT`, or
`insecure_plaintext = true` in the client config): dev and tests only, the token and all
traffic are then unencrypted. `--ca-cert <pem>` (`BRIDGEX_CA_CERT`) adds a trusted root for
a private CA or self-signed server certificate, and turns TLS on for loopback too.

Flags beat env (`BRIDGEX_SERVER`, `BRIDGEX_TOKEN`, `BRIDGEX_CONFIG`), which beat the
config file. The client reconnects with backoff and re-requests the same subdomain;
`--no-reconnect` disables that. Bad tokens exit with code 2 and are not retried.

GitHub login (needs a `[github]` section on the server):
`bridgex auth --github --github-client-id <id>`.

## Run your own server

**You need:** a Linux box, a domain with a wildcard DNS record, and a TLS certificate for it.

1. **DNS:** `*.tunnel.example.com A <server ip>` and `tunnel.example.com A <server ip>` (the control host).
2. **TLS certificate** covering both names (a wildcard certificate needs the DNS-01 challenge).
   It encrypts the control port and the private data ports, so tokens and tunneled traffic never
   cross the network in plaintext.
3. **Firewall:** open `4321` (control), the private data range and the public TCP range
   (defaults `20000-29999` and `30000-39999`; `40000-40999` and `41000-41999` in the Docker and
   systemd examples), plus `80`/`443` or your reverse proxy's ports.
4. **Install the server** with the [one-command installer](#one-command-linux-systemd), then
   **check it from the outside** with [`scripts/check-setup.sh`](#verify-the-setup).
5. **Install the client** on your laptop ([Quick start](#quick-start)) and open a tunnel.

### Verify the setup

```sh
scripts/check-setup.sh tunnel.example.com <server-ip>
```

Checks DNS (apex and wildcard records, same IP), the certificate on the control port (covers the domain and
`*.domain`, not expiring soon), the control port, and the edge (unknown tunnels answer 404, HTTP redirects to
HTTPS). Every failure prints a fix; the exit code is 0 only when everything passes. Needs `dig`, `openssl`,
`curl` and `nc`.

### TLS certificates (Let's Encrypt)

bridgex needs one certificate that covers **both** names:

- the apex, `tunnel.example.com`, which clients connect to on the control port (4321), and
- the wildcard, `*.tunnel.example.com`, which serves your tunnels.

Let's Encrypt issues wildcard certificates only through the **DNS-01** challenge. certbot proves that you
control the domain by creating a TXT record, so it needs API access to your DNS zone.

| Setup | Challenge | You need |
|---|---|---|
| Apex only (control port, no public subdomains) | HTTP-01 | port 80 free while certbot runs |
| Apex and wildcard (the normal setup) | DNS-01 | an API token for your DNS provider |

#### Wildcard certificate with Hetzner DNS

The hook [`deploy/hetzner-dns-hook.sh`](deploy/hetzner-dns-hook.sh) talks to the Hetzner **Cloud** DNS API
(`api.hetzner.cloud`), so the token comes from the Cloud Console (Security, API tokens), not from the older
DNS Console. It must have **read and write** permission; a read-only token fails with `token_readonly`.

```sh
# 1. Store the token (root only).
sudo install -m 600 /dev/null /etc/letsencrypt/hetzner-dns.env
echo 'HETZNER_TOKEN=your-token' | sudo tee -a /etc/letsencrypt/hetzner-dns.env >/dev/null
# Optional: add ZONE=example.com. Default: the last two labels of the domain.

# 2. Install the hook.
sudo install -m 755 deploy/hetzner-dns-hook.sh /usr/local/sbin/hetzner-dns-hook.sh

# 3. Request the certificate (about a minute: the hook waits 45 s for DNS to propagate).
sudo certbot certonly --manual --preferred-challenges dns \
  --manual-auth-hook    "/usr/local/sbin/hetzner-dns-hook.sh auth" \
  --manual-cleanup-hook "/usr/local/sbin/hetzner-dns-hook.sh cleanup" \
  -d tunnel.example.com -d '*.tunnel.example.com'
```

The files appear in `/etc/letsencrypt/live/tunnel.example.com/` as `fullchain.pem` and `privkey.pem`.
certbot stores the hooks in its renewal config, so renewals run unattended.

**Another DNS provider.** Use one of [certbot's DNS plugins](https://eff-certbot.readthedocs.io/en/stable/using.html#dns-plugins),
or write a hook that creates and deletes the TXT record `_acme-challenge.<name>`. certbot passes the
domain in `CERTBOT_DOMAIN` and the value to publish in `CERTBOT_VALIDATION`.

**Apex only:** `sudo certbot certonly --standalone -d tunnel.example.com`.

#### Use the certificate

Pass the paths to the installer, or set them in `server.toml`:

```toml
tls_cert = "/opt/bridgex/tls/fullchain.pem"
tls_key  = "/opt/bridgex/tls/privkey.pem"
```

The installer copies the files from `--cert` and `--key` into `/opt/bridgex/tls/` and gives the `bridgex`
user ownership. It does not request certificates: issue them first, then pass the paths. (A
`--letsencrypt` option for `install-server.sh` is planned.)

#### Renewal

certbot renews on its own timer, about 30 days before expiry. The service runs as the unprivileged
`bridgex` user and cannot read `/etc/letsencrypt`, so copy the renewed files and reload the service from a
deploy hook, `/etc/letsencrypt/renewal-hooks/deploy/bridgex.sh` (`chmod +x`):

```sh
#!/bin/sh
set -e
live=/etc/letsencrypt/live/tunnel.example.com
install -m 644 -o bridgex -g bridgex "$live/fullchain.pem" /opt/bridgex/tls/fullchain.pem
install -m 600 -o bridgex -g bridgex "$live/privkey.pem"   /opt/bridgex/tls/privkey.pem
systemctl reload bridgex   # SIGHUP: loads the new certificate, open tunnels stay up
```

Check the whole chain without waiting 60 days:

```sh
sudo certbot renew --dry-run                         # issuance and hooks work
scripts/check-setup.sh tunnel.example.com            # what clients actually see
```

`check-setup.sh` connects to the control port and verifies that the certificate covers the apex and the
wildcard. It fails if the certificate expires within 14 days.

#### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `token_readonly` from the hook | The Hetzner token is read-only. Create a read and write token. |
| `hetzner dns add failed: 404` | Wrong zone. Set `ZONE=` in `/etc/letsencrypt/hetzner-dns.env`, for example for `co.uk` domains. |
| certbot: `DNS problem: NXDOMAIN looking up TXT` | DNS did not propagate in time. Raise the `sleep 45` in the hook. |
| `check-setup.sh`: certificate does not cover `*.` | The certificate was issued for the apex only. Re-issue with both `-d` names. |
| Clients: `certificate verify failed` right after renewal | The deploy hook did not run or could not reload. Run it by hand and read `journalctl -u bridgex`. |
| Renewed, but `check-setup.sh` still shows the old expiry | The service holds the old certificate. `sudo systemctl reload bridgex`. |

### One command (Linux, systemd)

```sh
curl -fsSL https://bakhod1r.github.io/bridgex/install-server.sh | sudo bash -s -- \
  --domain tunnel.example.com \
  --cert /etc/letsencrypt/live/tunnel.example.com/fullchain.pem \
  --key  /etc/letsencrypt/live/tunnel.example.com/privkey.pem
```

The script downloads the latest release (checksum verified) or uses a `bridgex-server` next to it
(`--binary FILE` to pick one), creates an unprivileged `bridgex` user, writes `server.toml` and a
hashed admin token (printed once on a terminal; when stdout is piped or logged it is written to `/opt/bridgex/admin-token.txt`, root-only, instead), installs the hardened systemd unit and waits for `/healthz`.
Re-running it upgrades the binary and keeps your config and tokens.
Layout: `/opt/bridgex/{server.toml,tokens.toml,tls/}`, `/opt/bridgex/bin/bridgex-server`
(symlink into `releases/<version>/`). By default it listens for HTTP on `127.0.0.1:8081`
for a reverse proxy ([nginx config below](#behind-an-nginx-edge-proxy)); pass `--http-addr 0.0.0.0:80`
and grant the unit `CAP_NET_BIND_SERVICE` to serve directly.

### Manual

```sh
TOKEN=$(openssl rand -hex 24); echo "token: $TOKEN"
printf %s "$TOKEN" | shasum -a 256          # -> token_sha256 in tokens.toml
cp config/server.example.toml server.toml   # set domain, tls_cert, tls_key
cp config/tokens.example.toml tokens.toml   # replace the placeholder hash, chmod 600
bridgex-server --config server.toml
```

From source: `cargo install --locked --git https://github.com/bakhod1r/bridgex bridgex-server`.

### Docker

`docker-compose.example.yml` (host networking, container name `bridgex`) with
`config/server.docker.toml`; image `ghcr.io/bakhod1r/bridgex-server`.

### Deploys

`deploy/bridgex-deploy` installs a new release from a `tar.gz` on stdin, restarts the unit,
waits for `/healthz` and rolls back on failure. The release workflow calls it over a
forced-command SSH key when a `v*` tag is pushed. Reload tokens and the certificate without a restart with
`systemctl reload bridgex` (SIGHUP).

Hardening for the deploy chain:

- `authorized_keys` for the CD user must carry `restrict` (no port forwarding, pty, agent or X11;
  without it the key could `ssh -L` to the loopback-only listeners) and the forced command:

  ```
  restrict,command="/usr/local/sbin/bridgex-deploy-ssh" ssh-ed25519 AAAA... bridgex-cd
  ```

- sudoers (`/etc/sudoers.d/bridgex-deploy`, mode 0440):

  ```
  deploy ALL=(root) NOPASSWD: /usr/local/sbin/bridgex-deploy
  ```

- `bridgex-deploy-ssh` accepts only a version tag (`1.2.3` or `1.2.3-rc.1`) as the SSH command.
- The archive may contain only `bridgex-server` and optionally `bridgex-server.minisig`; symlinks,
  absolute paths and `..` are rejected. It is extracted in a temp dir. An existing release
  dir for the same tag is refused (use a new tag), so rollback always has a distinct previous binary.
  The post-extract `--help` smoke test runs as the `bridgex` user, not root.
- Signatures: if `/opt/bridgex/release-key.pub` (minisign public key) exists, the archive must carry a
  valid `bridgex-server.minisig` for it, else the deploy fails. If the file is absent, a loud warning is
  printed and the deploy proceeds unverified. The release workflow signs `bridgex-server` (when the
  `MINISIGN_SECRET_KEY` secret is set), so install the key (see Verifying releases).
- With the console enabled the deploy takes a pre-deploy database backup and keeps it on rollback;
  `deploy/bridgex-rollback <tag>` switches to an installed release (see the Admin console runbook).
- Tests: `deploy/test-deploy.sh`, `deploy/test-backup.sh`, `deploy/test-unit-sync.sh`.

### Behind an nginx edge proxy

The container config serves HTTP on `127.0.0.1:8081` for nginx, control on `0.0.0.0:4321`
(TLS), private ports `40000-40999` (TLS) and public TCP ports `41000-41999`. nginx
terminates HTTPS and proxies to bridgex; list its address in `trusted_proxies` so the
`X-Forwarded-*` headers it sets are honored:

```nginx
server {
    listen 443 ssl;
    server_name *.tunnel.example.com;
    # ssl_certificate / ssl_certificate_key ...
    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;   # map $http_upgrade -> upgrade/close
    }
}
```

Set `public_https = true` in `server.toml` (the shipped container config does) so clients print
`https://` URLs even though bridgex itself serves no HTTPS port.

> **Never enable upstream keepalive to bridgex** (`upstream { keepalive N; }` together with
> `proxy_set_header Connection "";`). bridgex routes a connection by the `Host` of its first
> request, so a reused connection would send other visitors' requests to the wrong tunnel.
> For peers in `trusted_proxies` bridgex rewrites every request head to `Connection: close`
> (WebSocket upgrades excepted) as a safety net, but do not rely on it.

## How it works

```
 browser --HTTP(S)--> server :80/:443 --(Host lookup)--> tunnel
                           |                               |
                           |  ConnectionReceived{id}       | control conn (:4321)
                           v                               v
                     pending map <-- data conn <-- client --> localhost:PORT
                     (id -> socket)   (Pair{id}, private port)
```

1. The client opens a control connection (`Hello`, `OpenTunnel`) and gets a hostname and a
   private data port.
2. For each public connection the server parks the socket under a random 64-bit id and
   sends `ConnectionReceived` on the control connection.
3. The client dials your local service and the server's private port, sends `Pair{id}`,
   and the server splices the two sockets.

Control frames are a `u32` big-endian length plus JSON (max 64 KiB); everything after
`Pair` is raw bytes, so WebSockets and any TCP protocol work.

## Configuration reference (`server.toml`)

| Key | Default | Meaning |
|---|---|---|
| `domain` | required | Base domain; tunnels live at `<sub>.<domain>` |
| `tokens_file` | required | TOML list of `[[user]] id`, `token_sha256` (reloaded on `SIGHUP`, together with the TLS certificate) |
| `control_addr` | `0.0.0.0:4321` | Client control listener |
| `http_addr` | `0.0.0.0:80` | Public HTTP listener |
| `tls_cert`, `tls_key` | unset | PEM chain and key, set together; enable TLS on control and data ports |
| `control_tls` | `true` if `tls_cert` set | TLS for control and private data listeners. A non-loopback `control_addr` without TLS refuses to start unless `control_tls = false` is set explicitly (dev only) |
| `https_addr` | unset | HTTPS listener (needs `tls_cert`/`tls_key`); omit behind a TLS-terminating proxy |
| `public_https` | `true` if `https_addr` set | Report tunnel URLs as `https://` to clients; set `true` behind a TLS-terminating proxy |
| `[github]` lists | n/a | `allowed_users`, `allowed_orgs`, `allow_any_user` reload on `SIGHUP` (cached verdicts are dropped); other `[github]` keys need a restart. Outbound GitHub API calls are capped at 30/min globally; when exhausted logins fail fast as backend errors |
| `tls_reload_secs` | `0` (off) | Poll `tls_cert`/`tls_key` mtimes this often and hot-reload on change; `SIGHUP` always reloads |
| `trusted_proxies` | `[]` | CIDRs (or bare IPs) whose `X-Forwarded-For/Proto/Host` are honored and extended |
| `http_redirect` | `false` | Answer plain HTTP with 308 to HTTPS |
| `admin_addr` | unset | `/metrics` (Prometheus) and `/healthz` |
| `forwarded_headers` | `true` | Set `X-Forwarded-For/Proto/Host` (values from peers outside `trusted_proxies` are dropped) |
| `private_port_range` | `[20000, 29999]` | Data-connection ports (one per tunnel) |
| `public_tcp_port_range` | `[30000, 39999]` | Public ports for TCP tunnels |
| `private_bind_ip`, `public_bind_ip` | `0.0.0.0` | Interfaces for those listeners |
| `allow_unverified_cname` | `false` | Accept custom `--cname` hosts without DNS check |
| `limits.tunnels_per_user` | 3 | Tunnels per user |
| `limits.conns_per_tunnel` | 64 | Concurrent connections per tunnel (HTTP 429 when exceeded) |
| `limits.pending_timeout_secs` | 10 | Wait for the client to pair (HTTP 504 after) |
| `limits.http_head_max_bytes` / `http_head_timeout_secs` | 16384 / 5 | HTTP head cap (431) and read timeout (408) |
| `limits.heartbeat_secs` / `heartbeat_miss_limit` | 15 / 3 | Ping interval; drop after interval x limit of silence |
| `limits.idle_timeout_secs` | 600 | Close spliced connections silent this long |
| `limits.control_conns_per_min` | 10 | Per-IP control connection rate; `0` disables |
| `limits.unpaired_data_conns_per_tunnel` | `2 x conns_per_tunnel` | Private-port sockets per tunnel that have not paired yet; extra sockets are closed at once |
| `limits.unpaired_data_conns_per_ip` | 8 | Unpaired private-port sockets per source IP (IPv6: /64) other than the control connection's; `0` disables. The control IP has its own reserved cap |
| `limits.pair_from_control_ip_only` | false | Close private-port sockets from any IP but the control connection's before the handshake |
| `limits.name_hold_secs` | 600 | After a tunnel closes, its subdomain is reserved for the same user this long; others get `subdomain_taken`; `0` disables, max 86400 |
| `limits.conns_per_ip_per_tunnel` | 16 | Concurrent public connections per visitor IP (IPv6: /64) per tunnel; HTTP gets 429, TCP is closed; `0` disables |
| `limits.max_public_conns` | 16384 | Global cap on public connections; excess is closed before any handshake; `0` disables (max 16777216) |
| `limits.shutdown_grace_secs` | 30 | In-flight transfers get this long on shutdown |
| `[github]` | disabled | `enabled`, `allowed_users`, `allowed_orgs`, `allow_any_user`, `cache_ttl_secs` |
| `[state]` | unset (console off) | `dir` (SQLite at `<dir>/bridgex.db`), `event_queue` 8192, `writer_batch` 500, `writer_flush_ms` 1000, `audit_key_file` (unset: unkeyed audit hash chain plus a startup warning; set to a 0600 file of 32+ bytes to HMAC-SHA256 the chain; `audit_anchor` log lines ship the chain head) |
| `[retention]` | see right | `request_log_days` 30, `request_log_max_rows` 5000000, `minute_rollup_days` 7, `hour_rollup_days` 400, `tunnel_history_days` 90 (audit log is never pruned automatically) |
| `[request_log]` | `enabled = true` | `enabled` true (false keeps rollups only); `ip_mode` `"truncated"` (default: IPv4 /24, IPv6 /48 stored), `"full"` or `"none"` (no address stored); `log_paths` true (false stores only the first path segment, e.g. `/api/…`); `sample_rate` 1.0 (0.0-1.0, applies to request-log rows only, rollups are never sampled). Query strings, bodies, `Authorization` and `Cookie` are never stored |
| `[admin]` | `enabled = false` | `host` (default `domain`), `admin_users` (GitHub logins), `github_client_id`, `github_client_secret_file` (second GitHub OAuth app, web login only), `github_oauth_base`, `google_client_id`, `google_client_secret_file`, `google_oauth_base` (`https://accounts.google.com`), `admin_emails` (Google accounts, lowercased), `local_login` false, `super_admin_password_hash_file` (argon2id PHC hash of the temporary super-admin password, mode 0600; create it with `printf '%s\n' "$TEMP_PW" | bridgex-server hash-password > super_admin.phc && chmod 600 super_admin.phc`, the subcommand reads one line from stdin, refuses an empty one and uses the same Argon2id parameters as the console; sign in as `super`, the console forces a change first and the new hash lives in the database), `local_users` false (super admin may create users; needs `local_login`), `session_idle_mins` 30, `session_max_hours` 12, `login_per_min` 10 (per client IP, IPv6 by /64), `login_global_per_min` 60 (all IPs), `sse_max_clients` 32 (more streams get 503), `sse_tick_secs` 2, anomaly thresholds `anomaly_window_mins` 5, `anomaly_5xx_ratio` 0.25, `anomaly_min_requests` 50, `anomaly_traffic_factor` 5.0, `anomaly_auth_failures` 20, `anomaly_new_tunnels` 20, `dev_insecure_http` false (needs a loopback `http_addr` and empty `trusted_proxies`). OAuth/API base URLs must be `https://` unless the host is loopback. The GitHub client secret file must be 0600 or stricter (startup refuses otherwise). Startup warns when `host` equals `domain`; token-file ids must not contain `:`. Enabling needs `[state]` and at least one sign-in method: GitHub (`admin_users` + client id + secret file), Google (`admin_emails` + client id + secret file) or `local_login` (+ hash file); each group is all-or-none |
| `[registration]` | `mode = "allow_list"` | `mode` `"allow_list"` (current behavior) or `"approval"` (needs `[state]` and `[github]`); `default_max_tunnels` (0 = `limits.tunnels_per_user`) |

The admin console is described in [Admin console](#admin-console) and designed in
[ADMIN_PLAN.md](ADMIN_PLAN.md). With no `[state]` section the server behaves exactly as before;
old binaries ignore the new sections, but a database written by a newer binary is refused by an older one
(see the downgrade policy). `tokens.toml` entries may carry
`admin = true` (reserved for the loopback admin API; old binaries reject that key, so remove it
before rolling back).

CLI overrides: `--domain --control-addr --http-addr --https-addr --admin-addr --tokens-file`.
Metrics: `bridgex_tunnels_active`, `bridgex_public_conns_total`, `bridgex_pending_conns`,
`bridgex_bytes_total`, `bridgex_pair_latency_seconds`, `bridgex_auth_failures_total`,
`bridgex_data_conns_rejected_total{reason="cap|timeout|bad_pair"}`, ...

Certificate renewal: after certbot writes the new `tls_cert`/`tls_key`, send `SIGHUP` (or set
`tls_reload_secs`). New TLS connections get the new certificate at once; open tunnels are not
dropped. A bad file is logged and the previous certificate stays active.

## Security notes

- Tokens are stored hashed (SHA-256) and compared in constant time. With `tls_cert` set,
  the control port and the private data ports use TLS (rustls), so the token and tunneled
  traffic are encrypted between client and server. A server without a certificate (or with
  `control_tls = false`) speaks plaintext: dev only. On a non-loopback `control_addr` the server refuses to start unless `control_tls = false` is set explicitly, and then logs a warning. Treat tokens as
  secrets and rotate on exposure.
- `trusted_proxies`: a peer inside these CIDRs (your nginx) may set `X-Forwarded-For`
  (the peer address is appended to the chain), `X-Forwarded-Proto` and `X-Forwarded-Host`.
  The visitor address reported to the client (and logged) is the right-most
  `X-Forwarded-For` hop outside `trusted_proxies`. Never list networks that untrusted clients
  can reach, or they can spoof their address.
- Subdomain takeover: a released subdomain is held for its previous user for `name_hold_secs` (in memory, capped at 10000 entries, lost on restart), so a reconnect gap cannot be used to steal it.
- Connection exhaustion: public connections are capped globally (`max_public_conns`) and per visitor IP per tunnel (`conns_per_ip_per_tunnel`); private-port sockets from the control IP have a reserved cap, other IPs are capped per IP and given a 2 s pairing deadline, so strangers cannot block pairing. The control rate limiter keys IPv6 clients by /64. Keep `LimitNOFILE` above `max_public_conns` plus tunnel and control sockets.
- Private data ports are reachable by anyone (TLS protects the traffic, not who may connect). Pairing is guarded by a random, single-use
  64-bit connection id, a tunnel-id check and a short window (`pending_timeout_secs`).
- Limits: per-user tunnel cap, per-tunnel connection cap, HTTP head cap, handshake and
  pairing timeouts, per-IP control-connection rate limit, idle timeout.
- HTTP routing reads the `Host` header of the first request on each public connection;
  later keep-alive requests on that connection reuse the same tunnel.
- Keep `admin_addr` on loopback or an internal network; `/metrics` is unauthenticated (the
  container config binds it to `127.0.0.1:9090`).
- Anything you tunnel is public. Do not expose services without their own auth.
- With `allow_unverified_cname = true`, any client may claim any hostname that points at
  your server; leave it off unless you trust all users.

### Security review

An internal, code-level security review was done on 2026-12-03 and its findings were worked through
the same day. Full report: [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (30+ findings with file, line, attack
trace and fix). It is **not** an independent third-party audit or a penetration test. The fixes were
then checked on a live Linux host (2026-12-04, details below), but that was a functional and
configuration check on one server, not a penetration test of it.

| | |
|---|---|
| Scope | server, protocol, client, debug inspector, config, deploy and install scripts, Dockerfile, CI workflows, admin console design |
| Result | 0 critical, 2 high, 12 medium, 16 low, 4 informational |
| Fixed in code, with tests | both high findings (example token that worked as a login, root-run unsigned deploy), request-smuggling and forwarded-header spoofing, data-port and public connection exhaustion, IPv6 rate-limit bypass, subdomain takeover after a disconnect, debug-UI DNS rebinding, audit-log tampering (keyed hash chain with an anchor), unsafe config combinations, CI supply chain (actions pinned to commit SHAs, provenance attestation, optional minisign signing), hardened deploy, systemd and DNS hook scripts |
| Fixed in the design, built with the console | server-side roles and permissions, local-login hashing and lockout, Google OIDC validation, console origin. GitHub, Google and local sign-in, sessions, CSRF and the permission checks are implemented and tested, and so is the console JSON API under `/admin/api` (tunnels, users, tokens, local users, activity, audit, IP blocks, reserved names, rules, roles, statistics) and the embedded UI, including a browser end-to-end suite with an accessibility check |
| Checked on a live host | the static x86_64 musl build (bundled SQLite) runs on the VPS; a staging instance on loopback ports passed tunnel, public HTTP, SQLite state, audit anchor, metrics and console-redirect/401 probes; `systemd-analyze verify` is clean and `systemd-analyze security` rates the unit 1.1 OK; `scripts/check-setup.sh` passes 10/10 (DNS, wildcard TLS, HTTPS redirect); the build then replaced the production binary with the other services untouched. One real issue found and fixed: a dev server opening ~100 parallel requests behind nginx hit the per-IP connection cap and got 429. An external `nmap` scan (ports 1-1024 plus the bridgex ranges) found only the expected bridgex ports: 4321 (TLS 1.3 only), the private data ports, and nginx 80/443 (TLS 1.2/1.3, grade A ciphers); `/metrics`, `/healthz` and the console path are not reachable from the internet; SSH is key-only |
| Open | low-severity items listed in the report; the Docker image and the OAuth sign-in with real GitHub and Google accounts have not run end to end on a live host. `bridgex-deploy` and `bridgex-rollback` were rehearsed on the production server (deploy, failed health check, rollback) |

Automated checks run on every change: `cargo fmt`, `clippy -D warnings`, the full test suite,
`cargo audit` (RustSec advisories) and `cargo deny` (licenses, bans, sources); shell scripts run
through `shellcheck` and workflows through `actionlint`. All crates forbid `unsafe` code.

Found something? Please report it privately through GitHub security advisories rather than a public issue.

### Verifying releases

Releases carry a SHA-256 list, optional minisign signatures and GitHub build provenance. Actions in
the workflows are pinned to full commit SHAs (Dependabot bumps them).

One-time setup for the repo owner:

```sh
minisign -G -W -p release-key.pub -s release-key.sec   # -W: no password (CI cannot prompt)
```

- Secret key: store the content of `release-key.sec` as the GitHub Actions secret `MINISIGN_SECRET_KEY`,
  then delete the file. If the secret is unset, the release still publishes but is unsigned (a notice is logged).
- Public key: commit `release-key.pub` to the repo, paste its base64 line (starts with `RW`) into
  `BRIDGEX_MINISIGN_PUBKEY` at the top of `scripts/install.sh`, `scripts/install-server.sh` and
  `scripts/install.ps1`, and copy it to the server as `/opt/bridgex/release-key.pub` (then `bridgex-deploy`
  requires a valid `bridgex-server.minisig`).

Verify a download:

```sh
minisign -Vm SHA256SUMS -p release-key.pub          # needs SHA256SUMS.minisig next to it
minisign -Vm bridgex-<target>.tar.gz -p release-key.pub
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify bridgex-<target>.tar.gz --repo bakhod1r/bridgex   # build provenance
```

The installers do the signature check automatically when a key is embedded and `minisign` is installed
(a bad signature aborts; with no key or no minisign they print a note and fall back to the checksum only).

## Debug tools (`bridgex-debug`)

HTTP inspector: a recording proxy with a web UI (history, request/response heads and bodies,
status, size, duration).

```sh
bridgex-debug inspect --upstream 127.0.0.1:3000      # proxy :8090, UI http://127.0.0.1:4040/
bridgex --server tunnel.example.com:4321 http 8090   # tunnel the proxy, not the app
```

Only the first request/response of each connection is parsed and the capture is capped
(`--capture-bytes`). Captures can contain secrets: keep the UI on loopback and never tunnel it.
The UI answers 403 to any `Host` other than `127.0.0.1`, `localhost` or `[::1]` on its port
(add one with `--allow-host host:port`, repeatable), rejects cross-origin `POST`s, and sends CSP,
`nosniff`, `no-referrer` and `DENY` framing headers. `scripts/expose.sh` keeps the UI local only.

Protocol dump: `bridgex-debug frames tunnel.example.com:4321 [--token T --subdomain S]`
prints each decoded control frame. Same transport rules as the client: TLS by default (plain
only for loopback hosts), `--ca-cert FILE` trusts an extra CA, `--insecure-plaintext` talks
plaintext to a non-loopback dev server with `control_tls = false`.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Other checks:

```sh
sh deploy/test-deploy.sh && sh deploy/test-backup.sh && sh deploy/test-unit-sync.sh   # deploy, backup and unit scripts
cd e2e && npm ci && npx playwright install chromium && npx playwright test             # console in a real browser, with axe
scripts/console-demo.sh                                                                # local console with mock OAuth providers
```

Set `CARGO_INCREMENTAL=0` if disk space is tight: `target/` grows to tens of gigabytes otherwise.

CI also runs `cargo deny check` and `cargo audit`. Releases are cut by pushing a `v*` tag
(`workflow_dispatch` does a dry run without publishing). Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

## License

[MIT](LICENSE).
