# bridgex

Self-hosted tunnels: expose a service on your laptop at `https://name.your-domain.com`
(HTTP/HTTPS) or on a public TCP port, through a server you control. Written in Rust on
tokio, no `unsafe`.

> **Inspired by [jprq](https://github.com/azimjohn/jprq); clean-room implementation.**
> Only the general idea (an ngrok-style tunnel) was taken. jprq's source was not copied,
> and the wire protocol is not compatible with it.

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

## Install

Prebuilt binaries and `SHA256SUMS` are attached to each
[GitHub release](https://github.com/bakhod1r/bridgex/releases)
(linux x86_64/aarch64 musl, macOS x86_64/aarch64, windows x86_64 client only):

```sh
tar xzf bridgex-x86_64-unknown-linux-musl.tar.gz
sha256sum -c --ignore-missing SHA256SUMS
sudo install bridgex-*/bridgex bridgex-*/bridgex-server /usr/local/bin/
```

From source (Rust 1.80+):

```sh
cargo install --locked --git https://github.com/bakhod1r/bridgex bridgex-client bridgex-server
```

Homebrew: `brew install bakhod1r/bridgex/bridgex`.

Server image: `docker pull ghcr.io/bakhod1r/bridgex-server`.

## Quickstart

### Server

1. DNS: `*.tunnel.example.com A <server ip>` (and the apex if you want it).
2. TLS: a certificate covering the control hostname (e.g. a wildcard for
   `*.tunnel.example.com`; also used for HTTPS if you enable `https_addr`). Set `tls_cert` and
   `tls_key`: this encrypts the control port and the private data ports, so tokens and
   tunneled traffic never cross the network in plaintext.
3. Create a token and store only its hash:

   ```sh
   TOKEN=$(openssl rand -hex 24); echo "token: $TOKEN"
   printf %s "$TOKEN" | shasum -a 256     # -> token_sha256 in tokens.toml
   ```

4. Copy `config/server.example.toml` and `config/tokens.example.toml`, edit, run:

   ```sh
   bridgex-server --config server.toml
   ```

Open the firewall for `80`/`443`, `4321`, and the private (`20000-29999`) and public TCP
(`30000-39999`) port ranges. Docker: see `docker-compose.example.yml` (host networking,
container name `bridgex`) and `config/server.docker.toml`.

#### Behind an nginx edge proxy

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

### Client

```sh
bridgex --server tunnel.example.com:4321 auth <TOKEN>   # saved with 0600 permissions
bridgex --server tunnel.example.com:4321 http 3000                # random subdomain
bridgex --server tunnel.example.com:4321 http 3000 -s myapp       # stable subdomain
bridgex --server tunnel.example.com:4321 tcp 22                   # raw TCP on a public port
```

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

## Configuration reference (`server.toml`)

| Key | Default | Meaning |
|---|---|---|
| `domain` | required | Base domain; tunnels live at `<sub>.<domain>` |
| `tokens_file` | required | TOML list of `[[user]] id`, `token_sha256` (reloaded on `SIGHUP`) |
| `control_addr` | `0.0.0.0:4321` | Client control listener |
| `http_addr` | `0.0.0.0:80` | Public HTTP listener |
| `tls_cert`, `tls_key` | unset | PEM chain and key, set together; enable TLS on control and data ports |
| `control_tls` | `true` if `tls_cert` set | TLS for control and private data listeners; `false` is dev only |
| `https_addr` | unset | HTTPS listener (needs `tls_cert`/`tls_key`); omit behind a TLS-terminating proxy |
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
| `limits.shutdown_grace_secs` | 30 | In-flight transfers get this long on shutdown |
| `[github]` | disabled | `enabled`, `allowed_users`, `allowed_orgs`, `allow_any_user`, `cache_ttl_secs` |

CLI overrides: `--domain --control-addr --http-addr --https-addr --admin-addr --tokens-file`.
Metrics: `bridgex_tunnels_active`, `bridgex_public_conns_total`, `bridgex_pending_conns`,
`bridgex_bytes_total`, `bridgex_pair_latency_seconds`, `bridgex_auth_failures_total`, ...

## Security notes

- Tokens are stored hashed (SHA-256) and compared in constant time. With `tls_cert` set,
  the control port and the private data ports use TLS (rustls), so the token and tunneled
  traffic are encrypted between client and server. A server without a certificate (or with
  `control_tls = false`) logs a warning and speaks plaintext: dev only. Treat tokens as
  secrets and rotate on exposure.
- `trusted_proxies`: a peer inside these CIDRs (your nginx) may set `X-Forwarded-For`
  (the peer address is appended to the chain), `X-Forwarded-Proto` and `X-Forwarded-Host`.
  Never list networks that untrusted clients can reach, or they can spoof their address.
- Private data ports are reachable by anyone (TLS protects the traffic, not who may connect). Pairing is guarded by a random, single-use
  64-bit connection id, a tunnel-id check and a short window (`pending_timeout_secs`).
- Limits: per-user tunnel cap, per-tunnel connection cap, HTTP head cap, handshake and
  pairing timeouts, per-IP control-connection rate limit, idle timeout.
- HTTP routing reads the `Host` header of the first request on each public connection;
  later keep-alive requests on that connection reuse the same tunnel.
- Keep `admin_addr` on loopback or an internal network; `/metrics` is unauthenticated.
- Anything you tunnel is public. Do not expose services without their own auth.
- With `allow_unverified_cname = true`, any client may claim any hostname that points at
  your server; leave it off unless you trust all users.

## Debug tools (`bridgex-debug`)

HTTP inspector: a recording proxy with a web UI (history, request/response heads and bodies,
status, size, duration).

```sh
bridgex-debug inspect --upstream 127.0.0.1:3000      # proxy :8081, UI http://127.0.0.1:4040/
bridgex --server tunnel.example.com:4321 http 8081   # tunnel the proxy, not the app
```

Only the first request/response of each connection is parsed and the capture is capped
(`--capture-bytes`). Captures can contain secrets: keep the UI on loopback.

Protocol dump: `bridgex-debug frames tunnel.example.com:4321 [--token T --subdomain S]`
prints each decoded control frame. It speaks plaintext only, so it works against dev servers
with `control_tls = false`, not TLS-enabled production servers.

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
