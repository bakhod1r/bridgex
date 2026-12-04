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
  <a href="#how-it-works">How it works</a> ·
  <a href="#configuration-reference-servertoml">Config</a> ·
  <a href="#security-notes">Security</a> ·
  <a href="#debug-tools-bridgex-debug">Debug tools</a>
</p>

## Features

- **HTTP and raw TCP tunnels**: subdomains, WebSocket upgrades, any TCP protocol (SSH, databases).
- **Encrypted by default**: control and data channels use TLS (rustls); tokens never cross the network in plaintext.
- **One static binary per side**, no database: tokens live in a file, state lives in memory.
- **Safe to run in public**: per-user and per-tunnel limits, timeouts, per-IP rate limits, trusted-proxy aware `X-Forwarded-*`.
- **Operable**: Prometheus `/metrics`, `/healthz`, graceful shutdown with drain, systemd unit, rollback-on-failure deploys.
- **Request inspector** (`bridgex-debug`) to see every request that goes through a tunnel.
- **Auth**: token file or GitHub login with allow-lists.

## Admin console (in development)

The server will serve an approval-gated admin console at `https://<domain>/admin`: live tunnels, per-user
requests, traffic and rate limits, statistics, an audit log and a setup checker. Sign-in is GitHub or Google.
The screenshots below come from the design mock in [`console-mock/`](console-mock) (simulated data);
the real console is built in phases, see [`ADMIN_PLAN.md`](ADMIN_PLAN.md).

![Admin console tour: sign-in, first-login password, overview, tunnel pause, users, roles and limits, tokens, statistics, setup checks](docs/assets/console-tour.gif)

| | |
|---|---|
| ![Sign in with GitHub or Google](docs/assets/screenshots/login.png) | ![Overview with KPIs, traffic and status codes](docs/assets/screenshots/overview.png) |
| **Sign in**: GitHub and Google, new accounts wait for approval | **Overview**: KPIs, traffic, status codes, top users |
| ![Users with requests, traffic and per-user rate limits](docs/assets/screenshots/users.png) | ![Statistics: bandwidth, latency percentiles, distribution](docs/assets/screenshots/statistics.png) |
| **Users**: requests, traffic, editable rate limit, approve/block | **Statistics**: bandwidth, p50/p95/p99, distribution |
| ![Setup and DNS checks](docs/assets/screenshots/setup-dns.png) | ![Collapsed sidebar](docs/assets/screenshots/sidebar-collapsed.png) |
| **Setup & DNS**: records, `server.toml`, one-click checks | **Collapsible sidebar** |

Preview the mock locally: `python3 console-mock/serve.py 8088`, then open the URL it prints.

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
- Tests: `deploy/test-deploy.sh`.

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
| `[admin]` | `enabled = false` | `host` (default `domain`), `admin_users` (GitHub logins), `github_client_id`, `github_client_secret_file` (second GitHub OAuth app, web login only), `github_oauth_base`, `google_client_id`, `google_client_secret_file`, `google_oauth_base` (`https://accounts.google.com`), `admin_emails` (Google accounts, lowercased), `local_login` false, `super_admin_password_hash_file` (argon2id PHC hash of the temporary super-admin password, mode 0600; sign in as `super`, the console forces a change first and the new hash lives in the database), `local_users` false (super admin may create users; needs `local_login`), `session_idle_mins` 30, `session_max_hours` 12, `login_per_min` 10 (per client IP, IPv6 by /64), `login_global_per_min` 60 (all IPs), `sse_max_clients` 32, `sse_tick_secs` 2, `dev_insecure_http` false (needs a loopback `http_addr` and empty `trusted_proxies`). OAuth/API base URLs must be `https://` unless the host is loopback. The GitHub client secret file must be 0600 or stricter (startup refuses otherwise). Startup warns when `host` equals `domain`; token-file ids must not contain `:`. Enabling needs `[state]` and at least one sign-in method: GitHub (`admin_users` + client id + secret file), Google (`admin_emails` + client id + secret file) or `local_login` (+ hash file); each group is all-or-none |
| `[registration]` | `mode = "allow_list"` | `mode` `"allow_list"` (current behavior) or `"approval"` (needs `[state]` and `[github]`); `default_max_tunnels` (0 = `limits.tunnels_per_user`) |

The admin console is planned in [ADMIN_PLAN.md](ADMIN_PLAN.md). These keys are accepted and
validated today but nothing acts on them yet; with no `[state]` section the server behaves exactly
as before, and old binaries ignore the new sections. `tokens.toml` entries may carry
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
| Fixed in the design, built with the console | server-side roles and permissions, local-login hashing and lockout, Google OIDC validation, console origin. GitHub, Google and local sign-in, sessions, CSRF and the permission checks are implemented and tested; local-user HTTP routes arrive with the API |
| Checked on a live host | the static x86_64 musl build (bundled SQLite) runs on the VPS; a staging instance on loopback ports passed tunnel, public HTTP, SQLite state, audit anchor, metrics and console-redirect/401 probes; `systemd-analyze verify` is clean and `systemd-analyze security` rates the unit 1.1 OK; `scripts/check-setup.sh` passes 10/10 (DNS, wildcard TLS, HTTPS redirect); the build then replaced the production binary with the other services untouched. One real issue found and fixed: a dev server opening ~100 parallel requests behind nginx hit the per-IP connection cap and got 429. An external `nmap` scan (ports 1-1024 plus the bridgex ranges) found only the expected bridgex ports: 4321 (TLS 1.3 only), the private data ports, and nginx 80/443 (TLS 1.2/1.3, grade A ciphers); `/metrics`, `/healthz` and the console path are not reachable from the internet; SSH is key-only |
| Open | low-severity items listed in the report, and what still has not run end to end on a live host: the `bridgex-deploy` script, the release workflow and the Docker image |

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

CI also runs `cargo deny check` and `cargo audit`. Releases are cut by pushing a `v*` tag
(`workflow_dispatch` does a dry run without publishing).

## License

[MIT](LICENSE).
