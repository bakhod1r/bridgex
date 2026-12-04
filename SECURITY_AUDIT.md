# bridgex security audit

Date: 2026-12-03. Scope: `crates/bridgex-{proto,server,client,debug}`, `config/`, `deploy/`,
`scripts/`, `Dockerfile`, `docker-compose.example.yml`, `.github/workflows/*`, README nginx
config, `ADMIN_PLAN.md`, `console-mock/`. Read-only review; every finding below was checked
against the code at the cited lines. Supersedes the earlier report in this file (its valid
items are merged here; its "Host open redirect" item is rejected, see "Checked and clean").

Tooling run: `cargo audit` reported 0 vulnerabilities across 243 crates. `cargo deny check`
reported advisories, bans, licenses and sources all ok (3 unused license allowances, warnings only).

Severity counts: **critical 0, high 2, medium 12, low 16, info 4.**

---

## High

### H1. The example token file holds the hash of the token `secret`, and the shipped configs load it as the live token file
- **Where:** `config/tokens.example.toml:4`, `docker-compose.example.yml:15`, `config/server.example.toml:21`, `README.md:236`
- **What:** `token_sha256 = "2bb80d53…a25b"` is `sha256("secret")`, and the comment on line 1 says so
  (`printf %s secret`). The compose file mounts this file as `/etc/bridgex/tokens.toml`.
  `server.example.toml` points `tokens_file` at it. The README's manual install copies it.
- **Attack:** an operator runs `docker compose -f docker-compose.example.yml up`. An attacker then runs
  `bridgex --server tunnel.example.com:4321 --token secret http 80 -s login`. The token-file
  backend accepts it as user `alice` (`token_file.rs:149-169`). The attacker now hosts phishing or
  malware pages on the operator's domain and wildcard certificate, using up to 3 tunnels.
- **Fix:**
  - Ship the example with `token_sha256 = "REPLACE_WITH_SHA256_OF_YOUR_TOKEN"`. `hex::decode_to_slice`
    fails on it, so the server refuses to start (`BadHash`).
  - In `TokenFileAuth::from_toml_str`, reject a denylist of well-known hashes, at least
    `sha256("secret")` and `sha256("")`.
  - Mount `./config/tokens.toml` in the compose file, not the example.
  - Point `server.example.toml` at `tokens.toml`.

### H2. A CD deploy runs an unsigned uploaded binary as root, so whoever holds the deploy key or can push a tag gets root
- **Where:** `deploy/bridgex-deploy:13-16`, `deploy/bridgex-deploy-ssh:3`, `.github/workflows/release.yml:152-177`
- **What:** the archive arrives on stdin and is extracted with no signature check. Line 16 then runs
  `"$REL/bridgex-server" --help` as root, from sudo. Two more problems:
  - The archive member is not checked to be a regular file, and `chmod 755 "$REL/bridgex-server"`
    (line 14) follows symlinks.
  - Any collaborator who can push a `v*` tag triggers the deploy job.
- **Attack:** a leaked `DEPLOY_SSH_KEY` (or a malicious tag push from any writer) lets the attacker run
  `tar czf - bridgex-server | ssh deploy@host 9.9.9` with a payload binary. The payload runs as
  uid 0 outside the systemd sandbox (`User=bridgex`, `NoNewPrivileges`, `ProtectSystem=strict`).
  A variant: the archive member is a symlink to `/etc/shadow`, line 14 makes it mode 755, and line 16
  executes the link target.
- **Fix:**
  - (a) Sign release binaries in CI with minisign or cosign. Pin the public key in `/etc/bridgex/deploy.pub`.
    Have `bridgex-deploy` read a second stdin member (the signature) and verify it before installing.
  - (b) Extract to `mktemp -d` first, then
    `[ "$(tar -tvzf - | awk '{print substr($1,1,1)}')" = "-" ]`, or use `find -type f` on the result.
    Then `install -m 755 -o root`.
  - (c) Run the smoke test unprivileged:
    `setpriv --reuid=bridgex --regid=bridgex --clear-groups --no-new-privs "$REL/bridgex-server" --help`.
  - (d) Refuse an existing `$REL`; this also fixes L14.
  - (e) Protect `v*` tags with a ruleset and require reviewers on the `production` environment.

---

## Medium

### M1. The X-Forwarded-* guarantee covers only the first request on a connection, so later keep-alive requests (or a bare-LF head) can spoof or strip the headers
- **Where:** `crates/bridgex-server/src/public_http.rs:242-319` (`rewrite_head`), `:259`, `data.rs:162`
- **What:** only the first head is rewritten, then the socket is spliced raw. For untrusted peers no
  `Connection: close` is added. httparse accepts LF-only heads. When it does,
  `strip_suffix(b"\r\n")` misses (line 259) and the injected `X-Forwarded-*` lines (and, for trusted
  peers, `Connection: close`) land after the blank line, inside the body. The README promises
  "values from peers outside `trusted_proxies` are dropped".
- **Attack:** this applies to direct exposure (`http_addr = 0.0.0.0:80` or `https_addr`, as in
  `server.example.toml`). The attacker sends
  `GET / HTTP/1.1\r\nHost: app.d\r\n\r\nGET /admin HTTP/1.1\r\nHost: app.d\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n`.
  The second request reaches the app untouched. An app that trusts its loopback proxy (Express
  `trust proxy loopback`, Rails, Django `REMOTE_ADDR` middleware) treats it as a local request.
  With the bare-LF form (`\n` endings), the head reaches the app with every XFF line stripped and
  bridgex's own lines in the body.
- **Fix:**
  - In `parse_head`, reject any head whose line terminators are not all `\r\n` (400).
  - When `forwarded_headers` is on (or always), strip client `Connection` and append `Connection: close`
    on every non-upgrade request, for all peers, not only trusted ones.
  - Tests: pipelined second request is not delivered; LF-only head gets 400; untrusted peer gets
    `Connection: close`.

### M2. An unauthenticated attacker can block a tunnel's data pairing by filling its unpaired-socket cap on the private port
- **Where:** `data.rs:66-74` (`admit`), `data.rs:22` (`PAIR_TIMEOUT` 5 s), `config.rs:613-618` (`private_bind_ip` 0.0.0.0, range 20000-29999), `config.rs:89-93`
- **What:** each tunnel's private port accepts anyone. 128 idle sockets (2×`conns_per_tunnel`)
  exhaust `unpaired_limit`, and further sockets are closed at once, including the real client's.
- **Attack:** scan 20000-29999 (or 40000-40999). For each open port, keep 128 sockets connected and
  silent, reconnecting every 5 s. Every `Pair` from the legitimate client is dropped, so every
  public request hits the 504 path. All tunnels on the server can be taken down by one host with
  about 10k sockets per 1000 tunnels.
- **Fix:**
  - Record the control peer IP in `Tunnel` (`control_ip`).
  - Give data sockets from that IP a reserved share, e.g. a separate semaphore, or exempt them.
  - Add a per-source-IP sub-cap (e.g. 8) for other addresses.
  - Optional `limits.pair_from_control_ip_only = true` to drop foreign IPs before the handshake.
  - Test: 128 idle foreign sockets plus 1 client pair, and the pair still succeeds.

### M3. Public-side connection exhaustion: one visitor can hold a tunnel's whole connection cap, and the listener has no global cap
- **Where:** `public_http.rs:458` (`conn_limit.try_acquire_owned`), `public_http.rs:382-398` (`accept_loop`, no global or per-IP cap), `config.rs:49,56` (64 conns, 600 s idle), `deploy/systemd/bridgex.service:15` (`LimitNOFILE=65536`)
- **What and trace:**
  - (a) Per tunnel: open 64 connections to `victim.d`, send one head each, then trickle a byte every
    9 minutes. Every permit is held until the 600 s idle timeout (nginx's 60 s read timeout is reset
    by each byte), so every other visitor gets 429.
  - (b) Global: open about 13k connections per second, each silent for the 5 s TLS plus 5 s head
    timeout. That exhausts 65k file descriptors, accept fails with `EMFILE`, and all tunnels and the
    control port die.
- **Fix:**
  - Add a global `Semaphore` (`limits.max_public_conns`, default 16384) taken before the TLS handshake.
  - Add a per-visitor-IP per-tunnel cap (`limits.conns_per_ip_per_tunnel`, default 16), keyed on IPv6 /64.
  - Use a shorter idle timeout for HTTP before the first response byte (e.g. 60 s).
  - Tests for each cap.

### M4. Subdomain takeover after a disconnect: names have no owner
- **Where:** `registry.rs:221-236`, `:305-311`, `:361-368`; client `session.rs:84,214` (re-pins the name on reconnect)
- **What:** a hostname is freed the moment the `TunnelGuard` drops, and any authenticated user may
  claim it.
- **Attack:** on a multi-user server (GitHub `allowed_orgs` or `allow_any_user`), victim
  `pay-hooks.d`'s network blips. During the client's reconnect backoff, the attacker registers
  `pay-hooks`. Stripe webhooks, OAuth `redirect_uri` callbacks (authorization codes) and cookies
  scoped to that host go to the attacker.
- **Fix:**
  - Hold a released name for its previous `UserId` for `limits.subdomain_hold_secs` (default 600).
    Store it as a `DashMap<String,(UserId,Instant)>` checked in `register`, and let random names skip
    held ones.
  - The A5 `reserved_subdomains` table gives permanent ownership.
  - Test: user B cannot claim A's name within the hold window; A can.

### M5. The debug inspector UI is open to DNS rebinding and CSRF, and `scripts/expose.sh` publishes it to the internet
- **Where:** `crates/bridgex-debug/src/ui.rs:76-99`, `scripts/expose.sh:27-31`
- **What:** no `Host` or `Origin` check. `/api/requests` returns raw captured requests, including
  `Authorization`, cookies and bodies. `POST /api/clear` is a simple CORS request. `expose.sh`
  tunnels the UI as `inspect.<domain>`, protected only by nginx basic auth that lives outside this
  repo. `inspect` is not a reserved name.
- **Attack:**
  - (a) The developer visits `evil.com`, which rebinds to 127.0.0.1. Its script reads
    `http://evil.com:4040/api/requests` and exfiltrates captured bearer tokens.
  - (b) While `expose.sh` is down, any tunnel user claims `inspect`. The browser sends the cached
    basic-auth credentials to the attacker's tunnel, because nginx forwards `Authorization` upstream
    by default.
- **Fix:**
  - In `route`, answer 403 unless `Host` is `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`
    (configurable `--allow-host`).
  - Require `Origin` to match on POST.
  - Add `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'self'` and
    `frame-ancestors 'none'`.
  - Remove the public `inspect` exposure from `expose.sh`, or have nginx `proxy_set_header Authorization ""`.
  - Reserve `inspect`.

### M6. Supply chain: Actions are pinned to mutable refs, release builds restore shared caches, and releases carry no provenance or signature
- **Where:** `.github/workflows/ci.yml:18-22,36,41,63-64`; `release.yml:14-18,37-41,94,107,122-139,146-147`; `scripts/install.sh:39-43`, `install-server.sh:55-56`, `install.ps1:16-21`
- **What:**
  - Every action uses a tag. `dtolnay/rust-toolchain@stable` and `taiki-e/install-action@cargo-llvm-cov`
    are moving branch or tag refs, and the third-party ones (softprops, Swatinem, docker/*) can be
    retagged.
  - Release jobs restore `Swatinem/rust-cache` and `type=gha` Docker caches that `main` workflows write.
  - `SHA256SUMS` is served from the same release as the binaries, so it detects corruption, not compromise.
- **Attack:** a compromised `softprops/action-gh-release@v2` tag runs with `GITHUB_TOKEN`, swaps the
  assets and `SHA256SUMS` together, and `curl | sh` installs the attacker's binary with a valid
  checksum. Or a poisoned cache entry from a `main` job injects build artifacts into release binaries.
- **Fix:**
  - Pin every action to a full commit SHA, with the tag in a comment (Dependabot keeps them updated).
  - Disable caches in `release.yml` (`save-if: false` or remove them; `no-cache: true` for buildx).
  - Add `actions/attest-build-provenance` and a minisign signature (also needed for H2).
  - Have the installers verify the signature with a key embedded in the script.

### M7. Admin console on the apex of the tunnel domain: same-site with attacker-controlled content
- **Where:** `ADMIN_PLAN.md:26`, `:385`; `crates/bridgex-server/src/config.rs:405-411` (`effective_host` defaults to `domain`)
- **What:** every tunnel at `*.domain` is same-site with the console, so `SameSite=Strict` gives no
  protection against tunnel origins. Pages there can set `Domain=.domain` cookies.
- **Attack:** a tunnel page sets about 50 `Set-Cookie: x<N>=<4 KB>; Domain=.bridgex.com`. Every later
  request from that browser to `https://bridgex.com/admin` exceeds nginx's header buffers and gets
  400 (a "cookie bomb"), locking the admin out until cookies are cleared. Tunnels can also host a
  pixel-perfect `admin-login.bridgex.com` phishing page on the same registrable domain and certificate.
- **Fix:**
  - Default `admin.host` to a separate registrable domain, or warn at startup when it equals `domain`.
  - Document submitting `domain` to the Public Suffix List (as ngrok does).
  - Keep the `__Host-` cookies.
  - Have the console treat oversized `Cookie` headers by ignoring non-`__Host-` cookies before parsing.

### M8. The `dev_insecure_http` loopback exception is satisfied by every request that comes through nginx
- **Where:** `ADMIN_PLAN.md:391-395`; `config.rs:334-335` (accepted with no cross-check)
- **What:** in production nginx connects from 127.0.0.1, so "peer is loopback" is true for every
  internet visitor.
- **Attack:** an operator leaves `dev_insecure_http = true`. Plain-HTTP requests via nginx `:80` pass
  the HTTPS gate. Session and CSRF material then travels over plaintext, and a network attacker
  captures console sessions.
- **Fix:**
  - Validation: reject `dev_insecure_http = true` unless `http_addr` is loopback and `trusted_proxies`
    is empty.
  - At runtime, evaluate the exception on `visitor_ip()` and require no `X-Forwarded-*` headers.
  - Test: trusted-proxy peer plus `dev_insecure_http` gives 403.

### M9. No server-side authorization model; roles exist only in the client-side mock
- **Where:** `console-mock/index.html:388` (`can(k)` reads `ROLEPERMS[curRole]`), `:392`, `:437`; `ADMIN_PLAN.md:381-490`, `:925` (`local_users`)
- **What:** the mock shows roles (Administrator, "Only admins can pause") enforced by hiding buttons.
  The plan defines one undifferentiated admin level and never says what `local_users` may do.
- **Attack:** if the SPA copies the mock, a lower-role local user calls `DELETE /admin/api/tunnels/{id}`
  or `POST /users/{id}/tokens` directly with their valid session and CSRF token. Nothing on the
  server checks the role, so they kick tunnels or mint tokens for other users.
- **Fix:**
  - Add a `role` column (`viewer|operator|admin|super_admin`) to the admin identity and session.
  - Put a per-route permission table in `admin_web/api.rs`, enforced in middleware.
  - Make the SPA hide buttons only as a convenience.
  - Table-driven test: every mutating route returns 403 for each insufficient role.

### M10. The local-login design has a first-login race and gives no hashing, lockout or reset rules
- **Where:** `ADMIN_PLAN.md:618-620`, `:925`; `config.rs:324-328`
- **What:**
  - The temporary super-admin password is valid until whoever signs in first sets a new one.
  - The PHC algorithm and parameters are not fixed.
  - The only limit is per IP, 10/min (`login_per_min`), so IPv6 rotation or a botnet bypasses it.
    There is no per-account backoff.
  - The rotated hash has to live in the DB (the hash file is read-only under `ReadOnlyPaths`), so a
    DB reset re-enables the temporary password.
- **Attack:** the temporary password leaks in a provisioning log or shell history. An attacker signs in
  before the operator and becomes super admin. Separately, a distributed guess rate of
  `IPs × 10/min` has no ceiling.
- **Fix:**
  - Accept only `$argon2id$` with m≥19456 KiB, t≥2.
  - Bind the temporary password to a one-time setup token printed on stdout and expiring in 24 h.
  - Record "rotated" in the DB plus a `meta` flag, and refuse the file hash once the flag is set.
  - Per-account exponential backoff (1 s doubling to 15 min) and an IPv6 /64 limiter.
  - Constant-time user lookup with a dummy hash.
  - Minimum 12 characters, checked against the current password.
  - Audit `login_failed`.

### M11. The audit hash chain is unkeyed and cannot detect deleted trailing rows
- **Where:** `crates/bridgex-server/src/store/audit.rs:34-80` (`row_hash`, `append`), `:97-140` (`verify_chain`)
- **What:** plain SHA-256 over public fields. Anyone who can write `bridgex.db` (the service user, a
  backup-restore path, or a future SQL-capable bug) can run `DROP TRIGGER audit_no_delete`, delete or
  edit rows from N onward, and recompute the hashes. `verify_chain` reports `ok`. Deleting only the
  last rows needs no recomputation at all.
- **Attack:** a compromised admin account kicks a tunnel and mints a token. A stolen session plus a
  DB-write primitive then removes the two trailing audit rows. The console's `chain_ok` stays green.
- **Fix:**
  - Compute `HMAC-SHA256(key, …)` with a key from `state.audit_key_file` (0600, outside the DB).
  - Each time the writer flushes, log `(id, hash)` of the chain head to journald with
    `tracing::info!(target="audit_anchor")`.
  - Store `(count, head)` signed in `meta`, and have `verify_chain` compare against it.
  - Test: delete the last row and the check fails; edit and recompute without the key and the check fails.

### M12. Google sign-in is specified by email only, with no OIDC validation
- **Where:** `ADMIN_PLAN.md:925`, `:350`; `config.rs:316-322`, `:434-439` (match on lowercased email)
- **What:** the plan does not require checking `iss`, `aud == client_id`, `exp`, `nonce`, the PKCE
  `state`, `email_verified`, or keying identity on `sub`.
- **Attack:** an implementation that accepts any Google ID token with a matching `email` claim lets
  an attacker who owns an unverified-email Google account, or a token minted for another client id,
  sign in as `admin@corp`.
- **Fix:**
  - Spec and test: authorization-code flow with PKCE, `state` and `nonce` bound in the `__Host-` cookie.
  - Verify the ID token via JWKS (or the token endpoint over TLS).
  - Require `email_verified == true`.
  - Store `google:<sub>`, and use `admin_emails` only for the first bind.

---

## Low

| ID | Where | Problem and trace | Fix |
|---|---|---|---|
| L1 | `deploy/hetzner-dns-hook.sh:12,16,20-22` | Runs as root. `HETZNER_TOKEN` is passed in `curl -H` arguments, readable via `/proc/*/cmdline` by any local user. The fixed `/tmp/hz.out` invites a symlink clobber where `protected_symlinks=0`. A DNS-write token lets the attacker issue certificates for the domain. | `out=$(mktemp)`; `trap 'rm -f "$out"' EXIT` (the hook itself may use rm); pass the header through `curl -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_TOKEN")` or `--config -`. |
| L2 | `auth/token_file.rs:112` | Only group/other write is refused, so mode 0644 (world-readable) passes. Hashes are unsalted SHA-256, and the README example uses a human word (`secret`), which is crackable offline by any local user. | Refuse `mode & 0o077 != 0`, or warn on `0o044`. Document `openssl rand -hex 24` only. |
| L3 | `bridgex-proto/src/subdomain.rs:6-20` | The reserved list lacks security-sensitive labels. Claiming `mta-sts` serves an MTA-STS policy for the domain (mail DoS or interception when `_mta-sts` TXT exists). `autodiscover`/`autoconfig` harvest mail-client credentials. Also `inspect` (M5), and `smoke`: the CI smoke test (`release.yml:180`) fails if someone holds it. | Add `mta-sts autodiscover autoconfig wpad isatap smtp imap pop webmail login auth sso oauth console inspect smoke cdn static assets` plus a test. |
| L4 | `auth/github.rs:107-127,161-170` | Each distinct invalid `github:<x>` token makes one outbound GitHub call, gated only by the control limiter (10/min per full IP). Many IPs or an IPv6 /64 can trigger GitHub abuse limits on the server's IP. `/user` returning 403 becomes `Backend`, so every legitimate GitHub login gets "authentication unavailable". | Global outbound token bucket for GitHub lookups (e.g. 30/min). Negative cache by IPv6 /64. Do not send tokens shorter than 20 characters. |
| L5 | `ratelimit.rs:41` | Buckets are keyed per exact IP, so an IPv6 /64 gives 2^64 fresh buckets. The control limit is bypassed and the map grows until the 60 s sweep. | Key IPv6 on its /64 (canonical IPv4 unchanged). Cap the map size (fail closed when full). |
| L6 | `bridgex-client/src/cli.rs:25-27,58-64` | `bridgex auth <TOKEN>` and `--token` put the token in shell history and `ps`. | Add `--token-stdin` and a no-echo prompt when the value is omitted. Mark positional use as deprecated in help. |
| L7 | `config.rs:153,507-516` | `github.api_base` and `admin.*_oauth_base` accept `http://`. A misconfiguration sends client secrets and bearer tokens in plaintext. | Require `https://` unless the host is loopback. |
| L8 | `auth/token_file.rs:70-78`; `store/writer.rs:410-412`; `migrations/0001_init.sql:154` | A token-file id may contain `:`. `split_user_key("github:alice")` maps a file user onto GitHub user `alice` (shared quota and status row). `admin_sessions.login` has no provider, so local `alice` and GitHub `alice` collide in the session and revocation check. | Reject `:` in token-file ids. Store `provider:subject` in `admin_sessions`. Test both cases. |
| L9 | `deploy/systemd/bridgex.service:7-41` (and the copy in `install-server.sh:107-149`) | Missing `UMask=0077`, `ProtectProc=invisible`, `ProcSubset=pid`, `PrivateUsers=yes`, `RemoveIPC=yes`, and `StateDirectory=bridgex`. Without the last, enabling `[state]` pushes operators to loosen `ProtectSystem`. There are two unit copies that will drift. | Add these directives. Have the installer copy `deploy/systemd/bridgex.service` instead of a heredoc. |
| L10 | `Dockerfile:2,5,8`; `.dockerignore` | `COPY . .` with a `.dockerignore` that omits `deploy/.*.local` and `dist/`. A local `docker build` puts the CD private key into the build context and the cached build stage. Base images are not digest-pinned. | Add `deploy/`, `dist/` and `**/*.local*` to `.dockerignore`. Pin `rust:…@sha256` and `distroless…@sha256`. |
| L11 | `public_http.rs:202-218,260` | For trusted peers, `force_close` is skipped when the request asks for an upgrade, regardless of the backend's reply. With nginx upstream keepalive misconfigured, `Upgrade: x` plus `Connection: upgrade` and a 200 reply keeps the spliced connection reusable, so other visitors' requests reach the wrong tunnel. | Covered by the M1 fix (close unless the response is 101), or document it as unsupported and add a startup warning. |
| L12 | `console-mock/index.html:291` (inline `<script>`), `:343` (`o.body` raw into `innerHTML`), `:488` (`e.m`, `e.ip`, `e.st` unescaped) | The mock is the template for the real UI. An inline script contradicts the planned CSP. A future caller passing request-derived text to `askConfirm` or the activity row is DOM XSS in the admin origin. | The real SPA uses htm/Preact text nodes only. Add a test that greps `admin-ui/` for `innerHTML` and inline handlers (A8). Fix the mock to escape all fields. |
| L13 | `ADMIN_PLAN.md:603` | The sample config says `ip_mode = "full"` and offers `"truncate"`. The code accepts `"truncated"` and defaults to it (`config.rs:256-264`). Copy-paste opts operators into full IPs, or fails to parse. Truncation of `tunnel_sessions.client_ip` and `audit_log.ip` is unspecified. | Fix the sample. State that every persisted IP goes through one `truncate_ip()` helper, with a test. |
| L14 | `deploy/bridgex-deploy:12-20,35-37` | Redeploying the same tag overwrites the running release dir, and `prev` equals the new path, so a failed health check "rolls back" to the broken binary. | Refuse an existing `$REL` (H2-d), or use a unique dir per deploy. |
| L15 | `lib.rs:127-132` | Without a certificate the server only warns, then accepts tokens in plaintext on `0.0.0.0:4321`. `install-server.sh:161` produces this setup when `--cert` is omitted. | Refuse to start when control TLS is off on a non-loopback address unless `control_tls = false` is set explicitly. |
| L16 | `deploy/bridgex-deploy-ssh:3`; README "Deploys" | The `authorized_keys` options and sudoers line are undocumented. Without `restrict`, the CD key can `ssh -L 8081:127.0.0.1:8081`. Traffic then arrives from loopback, which is in `trusted_proxies`, so `X-Forwarded-For` and `X-Forwarded-Proto: https` can be spoofed (this also passes the console's HTTPS gate). The key can also reach `127.0.0.1:9090`. | Document `restrict,command="/usr/local/sbin/bridgex-deploy-ssh" ssh-ed25519 …` and `deploy ALL=(root) NOPASSWD: /usr/local/sbin/bridgex-deploy`. `check-setup.sh` should verify both. |

## Info

| ID | Where | Note |
|---|---|---|
| I1 | `release.yml:8-9,105-112` | The `checksums` job inherits `contents: read`, so `softprops/action-gh-release` gets 403 and no release is published. Add `permissions: contents: write` to that job only. |
| I2 | `auth/github.rs:107-127`; `lib.rs:349-366` | Positive GitHub verdicts are cached for up to 600 s, and `[github]` allow-lists are not reloaded on SIGHUP. A removed user keeps access until restart, or up to 10 minutes after token revocation. |
| I3 | `admin.rs:95-111` | `/metrics` and `/healthz` are unauthenticated. This is documented and loopback by default. Do not add the planned fallback bearer API without a per-connection limit. |
| I4 | `scripts/install-server.sh:47,159` | The temp dir is left in `/tmp`. The admin token is printed to stdout, which may be logged when run via `curl … \| sudo bash`. |

---

## Checked and clean

- Frame length is checked before any allocation (`frame.rs:52-54,106-108`). serde_json's default
  recursion limit (128) bounds JSON depth. Each handshake message is under a 5 s whole-frame timeout
  (`control.rs:103-108`), and TLS handshakes under 5 s (`tls.rs:64`).
- Tokens: SHA-256 plus a constant-time compare over every entry (`token_file.rs:149-169`), length
  caps of 4096 and 255. There is no replay or downgrade path: the client alone decides TLS, the server
  cannot downgrade it, and `--insecure-plaintext` is never persisted by the CLI.
- Client TLS uses webpki roots plus hostname verification, and data connections reuse the control
  connection's server name (`transport.rs`). Public TLS offers only `http/1.1` through ALPN, so there
  is no h2 connection coalescing across tunnels (`tls.rs:266-267`).
- Host handling: ASCII only, lowercased, port and trailing dot stripped, duplicate `Host` rejected
  (`public_http.rs:69-126`). Punycode `xn--` labels cannot be registered. A CNAME at or inside
  `domain` is rejected, and the apex is never registrable (`registry.rs:221-236`).
- `X-Forwarded-For`: the visitor is the right-most untrusted hop; IPv4-mapped addresses are
  canonicalised (`cidr.rs:35-45`). The nginx config sends one request per upstream connection.
- Pairing ids: two random 64-bit values from OsRng, single use, removed on claim (`tunnel.rs:40-51`,
  `data.rs:96-107`). There is a pending reaper. SIGHUP certificate and token reloads keep the old set
  on failure.
- Metric labels come only from closed enums. The GitHub client follows no redirects, caps bodies at
  256 KiB and validates token characters. The device flow follows no redirects.
- SQLite: every value is bound. `format!` only builds statements from internal constant table and
  column names. Directory 0700 and file 0600, and the backup is chmod-ed. Migrations run in a
  transaction, and a newer schema is refused. The UPDATE/DELETE triggers on `audit_log` exist, but see
  M11. Retention never touches `audit_log`.
- Client config is written 0600 (`client/config.rs:66-79`). The deploy tag regex prevents path
  traversal. `ci.yml` uses `pull_request` (not `_target`) with read-only permissions. The installers
  verify checksums and use `mktemp -d` or a GUID temp dir. The debug UI renders captured data only
  through `textContent`.
- **Rejected:** the earlier report's "open redirect via Host with `http_redirect`". The `Host` header
  comes from the browser's own URL, so the 308 only ever points at a name that already resolves to the
  attacker. No victim is redirected.
- **Rejected as standalone:** "bare-LF desync" with `trusted_proxies`. nginx re-serialises heads with
  CRLF, so this is reachable only on direct exposure, where it is part of M1.

---

## Remediation plan

Each phase fits one Sonnet run. Every phase must end green on:
`cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo audit && cargo deny check`.
Shell phases also run `shellcheck` and `bash -n`; workflow phases run `actionlint`.

### S0: must fix before the next release

| Phase | Findings | Files | Tests to add / verify |
|---|---|---|---|
| S0-1 Example secrets | H1, L2 (warn) | `config/tokens.example.toml`, `config/server.example.toml`, `docker-compose.example.yml`, `README.md`, `auth/token_file.rs` | Unit tests: placeholder hash gives `BadHash`; a file containing `sha256("secret")` is refused with a clear error; mode 0644 warns or is refused. Verify `docker compose config` mounts `tokens.toml`. |
| S0-2 Deploy chain | H2, L14, L16 | `deploy/bridgex-deploy`, `deploy/bridgex-deploy-ssh`, `README.md` (Deploys: authorized_keys + sudoers), `scripts/check-setup.sh` | bats or shell test harness: a symlink member is rejected; an existing `$REL` is rejected; a bad signature is rejected; the smoke test runs as `bridgex` (`id -u` inside a stub). `shellcheck` clean. |
| S0-3 CI supply chain | M6, I1 | `.github/workflows/{ci,release,pages}.yml`, `.github/dependabot.yml`, `scripts/install.sh`, `scripts/install-server.sh`, `scripts/install.ps1` | `actionlint` passes; `grep -E 'uses: [^@]+@[0-9a-f]{40}'` matches every `uses:`; no cache in `release.yml`; checksums job has `contents: write`; provenance and minisign steps exist; installers fail on a bad signature (local `file://` fixture). |
| S0-4 Forwarded headers | M1, L11 | `public_http.rs` | Tests: LF-only head gets 400; a pipelined second request never reaches the data socket (or the head carries `Connection: close` and the splice closes after the response); untrusted peer gets `Connection: close`; WebSocket upgrade still works (existing tests). |
| S0-5 Connection exhaustion | M2, M3, L5 | `data.rs`, `public_http.rs`, `public_tcp.rs`, `tunnel.rs`, `registry.rs`, `config.rs`, `ratelimit.rs`, `README.md` | Tests: 2×cap idle foreign data sockets do not block a pair from the control IP; per-IP-per-tunnel cap gives 429 while another IP still gets through; global cap closes the excess before the handshake; IPv6 addresses in one /64 share a bucket; config validation for the new keys. |
| S0-6 Debug UI | M5, L3 (`inspect`, `smoke`) | `bridgex-debug/src/ui.rs`, `scripts/expose.sh`, `bridgex-proto/src/subdomain.rs` | Tests: `Host: evil.com` gets 403; `POST /api/clear` with a foreign `Origin` gets 403; security headers present; reserved table includes the new names. |

### S1: before the admin console ships (fold into A1-A6)

| Phase | Findings | Files | Tests / verify |
|---|---|---|---|
| S1-1 Config validation | M8, L7, L8 (id `:`), M7 (warn) | `config.rs`, `auth/token_file.rs` | `dev_insecure_http` with non-loopback `http_addr` or non-empty `trusted_proxies` is rejected; `http://` OAuth or API base rejected unless loopback; token id containing `:` rejected; startup warning when `admin.host == domain`. |
| S1-2 ADMIN_PLAN amendments (doc only) | M7, M9, M10, M12, L12, L13 | `ADMIN_PLAN.md` | Add: role model and per-route permission table; local-login spec (argon2id parameters, setup token, per-account backoff, rotation flag); Google OIDC checks; separate console domain or PSL; `provider:subject` in sessions; privacy sample fix; acceptance rows in §13 for each. |
| S1-3 Audit chain | M11 | `store/audit.rs`, `store/writer.rs`, `config.rs` (`state.audit_key_file`), `migrations/0002_*.sql` (`meta` anchor) | Truncating the last row fails verify; editing and recomputing without the key fails; the anchor log line is emitted per flush; key file permissions are checked. |
| S1-4 Name ownership | M4, L3 (rest) | `registry.rs`, `bridgex-proto/src/subdomain.rs`, `config.rs` | A held name is refused for another user within the hold window and allowed for its owner; random names skip held names; hold expires (paused clock). |
| S1-5 Session identity and roles (with A4/A6) | M9, L8 (sessions), M10, M12 | `admin_web/*`, migrations | Table-driven 403 per role per mutating route; local and GitHub `alice` never share a session; brute force triggers backoff; Google token with `email_verified=false` or wrong `aud` gets 403. |

### S2: hardening

| Phase | Findings | Files | Tests / verify |
|---|---|---|---|
| S2-1 Ops scripts | L1, L9, L10, I4 | `deploy/hetzner-dns-hook.sh`, `deploy/systemd/bridgex.service`, `scripts/install-server.sh`, `Dockerfile`, `.dockerignore` | `shellcheck`; `systemd-analyze verify` and `systemd-analyze security bridgex` score improves; the installer installs the repo unit file; `docker build` context excludes `deploy/`. |
| S2-2 Auth edges | L4, L6, L15, I2 | `auth/github.rs`, `lib.rs`, `bridgex-client/src/{cli,main}.rs` | Outbound GitHub bucket returns `Backend` fast when empty; `--token-stdin` works; non-loopback plaintext control refuses to start without explicit `control_tls=false`; `[github]` lists reload on SIGHUP. |
| S2-3 Mock cleanup | L12 | `console-mock/index.html` | All interpolations escaped; no inline handlers; manual check that the mock still renders. |
