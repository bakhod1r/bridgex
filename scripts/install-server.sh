#!/usr/bin/env bash
# One-shot bridgex server installer for Linux (systemd).
#
#   sudo ./install-server.sh --domain tunnel.example.com \
#        --cert /etc/letsencrypt/live/tunnel.example.com/fullchain.pem \
#        --key  /etc/letsencrypt/live/tunnel.example.com/privkey.pem
#
# Binary source (first match): --binary FILE, a bridgex-server next to this script, else the latest
# GitHub release (checksum verified). Re-running upgrades the binary and keeps your config and tokens.
set -euo pipefail

REPO="bakhod1r/bridgex"
# TODO(owner): paste the minisign PUBLIC key here (the base64 line from release-key.pub, starts with "RW")
# after running `minisign -G` (see README, "Verifying releases"). Empty = signature check skipped.
BRIDGEX_MINISIGN_PUBKEY="${BRIDGEX_MINISIGN_PUBKEY:-}"
PREFIX="${PREFIX:-/opt/bridgex}"
DOMAIN="" CERT="" KEY="" BINARY="" VERSION="latest" HTTP_ADDR="127.0.0.1:8081" NO_SYSTEMD=0 NO_USER=0

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; echo "
Options: --domain D  --cert FILE  --key FILE  --binary FILE  --version vX.Y.Z
         --http-addr ADDR (default $HTTP_ADDR)  --prefix DIR (default $PREFIX)  --no-systemd  --no-user"; }
die() { echo "error: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --cert) CERT="${2:?}"; shift 2 ;;
    --key) KEY="${2:?}"; shift 2 ;;
    --binary) BINARY="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --http-addr) HTTP_ADDR="${2:?}"; shift 2 ;;
    --prefix) PREFIX="${2:?}"; shift 2 ;;
    --no-systemd) NO_SYSTEMD=1; shift ;;
    --no-user) NO_USER=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown option: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ "$(uname -s)" = Linux ] || die "Linux only"
command -v openssl >/dev/null || die "openssl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$PREFIX/server.toml"; TOKENS="$PREFIX/tokens.toml"
[ -f "$CONF" ] || [ -n "$DOMAIN" ] || die "--domain is required on first install"
{ [ -z "$CERT" ] && [ -z "$KEY" ]; } || { [ -f "$CERT" ] && [ -f "$KEY" ]; } || die "--cert and --key must both exist"

# 1. binary
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [ -z "$BINARY" ] && [ -x "$HERE/bridgex-server" ]; then BINARY="$HERE/bridgex-server"; fi
if [ -z "$BINARY" ]; then
  command -v curl >/dev/null || die "curl is required to download a release"
  case "$(uname -m)" in x86_64) arch=x86_64 ;; aarch64|arm64) arch=aarch64 ;; *) die "unsupported CPU: $(uname -m)" ;; esac
  name="bridgex-${arch}-unknown-linux-musl.tar.gz"
  if [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"; else base="https://github.com/$REPO/releases/download/$VERSION"; fi
  echo "downloading $name ($VERSION)"
  # shellcheck disable=SC2015  # both curls failing or the first failing both mean "download failed"
  curl -fsSL "$base/$name" -o "$tmp/$name" && curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "download failed (no release yet? use --binary)"
  # Verify the SHA256SUMS signature (key embedded above). Bad signature is fatal.
  if [ -n "$BRIDGEX_MINISIGN_PUBKEY" ]; then
    if command -v minisign >/dev/null 2>&1; then
      curl -fsSL "$base/SHA256SUMS.minisig" -o "$tmp/SHA256SUMS.minisig" || die "could not download SHA256SUMS.minisig"
      minisign -Vqm "$tmp/SHA256SUMS" -x "$tmp/SHA256SUMS.minisig" -P "$BRIDGEX_MINISIGN_PUBKEY" || die "SHA256SUMS signature INVALID, refusing to install"
      echo "SHA256SUMS signature OK"
    else
      echo "note: minisign not installed, skipping signature check (checksum only)" >&2
    fi
  else
    echo "note: no signing key configured (BRIDGEX_MINISIGN_PUBKEY empty), skipping signature check" >&2
  fi
  (cd "$tmp" && grep " $name\$" SHA256SUMS | sha256sum -c -) || die "checksum mismatch"
  tar -xzf "$tmp/$name" -C "$tmp" --strip-components=1
  BINARY="$tmp/bridgex-server"
fi
[ -x "$BINARY" ] || die "binary not found or not executable: $BINARY"
"$BINARY" --help >/dev/null || die "binary does not run on this machine"
ver="$(date +%Y%m%d%H%M%S)"
install -d -m 755 "$PREFIX/bin" "$PREFIX/releases/$ver" "$PREFIX/tls"
install -m 755 "$BINARY" "$PREFIX/releases/$ver/bridgex-server"
ln -sfn "$PREFIX/releases/$ver/bridgex-server" "$PREFIX/bin/bridgex-server"

# 2. user
if [ "$NO_USER" -eq 0 ]; then
  id bridgex >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin bridgex
fi
OWNER=bridgex; [ "$NO_USER" -eq 1 ] && OWNER=root

# 3. config + token (only when missing)
newtoken=""
if [ ! -f "$TOKENS" ]; then
  newtoken="$(openssl rand -hex 24)"
  hash="$(printf %s "$newtoken" | sha256sum | cut -d' ' -f1)"
  printf '[[user]]\nid = "admin"\ntoken_sha256 = "%s"\n' "$hash" > "$TOKENS"
fi
if [ ! -f "$CONF" ]; then
  {
    echo "domain = \"$DOMAIN\""
    echo "control_addr = \"0.0.0.0:4321\""
    echo "http_addr = \"$HTTP_ADDR\""
    echo "admin_addr = \"127.0.0.1:9090\""
    echo "private_port_range = [40000, 40999]"
    echo "public_tcp_port_range = [41000, 41999]"
    echo "tokens_file = \"$TOKENS\""
    if [ -n "$CERT" ]; then
      echo "tls_cert = \"$PREFIX/tls/fullchain.pem\""
      echo "tls_key = \"$PREFIX/tls/privkey.pem\""
      echo "public_https = true"
    fi
    echo 'trusted_proxies = ["127.0.0.1/32", "::1/128"]'
    printf '\n[limits]\ntunnels_per_user = 3\nconns_per_tunnel = 64\n'
  } > "$CONF"
fi
if [ -n "$CERT" ]; then
  install -m 644 "$CERT" "$PREFIX/tls/fullchain.pem"; install -m 600 "$KEY" "$PREFIX/tls/privkey.pem"
  chown "$OWNER:$OWNER" "$PREFIX/tls/fullchain.pem" "$PREFIX/tls/privkey.pem"
fi
chown "root:$OWNER" "$CONF" "$TOKENS"; chmod 640 "$CONF" "$TOKENS"; chown -R "$OWNER:$OWNER" "$PREFIX/tls"

# 4. systemd
if [ "$NO_SYSTEMD" -eq 0 ]; then
  command -v systemctl >/dev/null || die "systemd not found (use --no-systemd)"
  # Single source of truth: deploy/systemd/bridgex.service. When run from a checkout, install that file;
  # otherwise (curl | bash) use the embedded copy, kept identical by deploy/test-unit-sync.sh.
  if [ -f "$HERE/../deploy/systemd/bridgex.service" ]; then
    sed "s#/opt/bridgex#$PREFIX#g" "$HERE/../deploy/systemd/bridgex.service" > /etc/systemd/system/bridgex.service
  else
    sed "s#/opt/bridgex#$PREFIX#g" > /etc/systemd/system/bridgex.service <<'UNIT'
# BEGIN-UNIT
[Unit]
Description=bridgex tunnel server
Documentation=https://github.com/bakhod1r/bridgex
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bridgex
Group=bridgex
ExecStart=/opt/bridgex/bin/bridgex-server --config /opt/bridgex/server.toml
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
LimitNOFILE=65536
TimeoutStopSec=40
UMask=0077
# The console database (SQLite, WAL: bridgex.db, -wal, -shm, pre-migration .bak copies and backups/)
# lives in /var/lib/bridgex. StateDirectory= makes exactly that directory writable (0700, owned by
# the service user) while ProtectSystem=strict keeps the rest of the filesystem read-only. If you
# point state.dir elsewhere, add ReadWritePaths=<dir> via `systemctl edit bridgex` (and, for
# bridgex-backup.service, reset ConditionPathExists= and set it to <dir>/bridgex.db plus
# ReadWritePaths=<dir>); do not loosen anything else.
StateDirectory=bridgex
StateDirectoryMode=0700

# Hardening: the server only needs to bind sockets and read its config and TLS files.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
PrivateUsers=yes
RemoveIPC=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadOnlyPaths=/opt/bridgex

[Install]
WantedBy=multi-user.target
# END-UNIT
UNIT
  fi
  # Scheduled database backups (checkout installs only; the files are not in the release archive).
  # The script and units are installed always; the timer is enabled only when the config has [state].
  BACKUP_TIMER=0
  if [ -f "$HERE/../deploy/bridgex-backup" ] && [ -f "$HERE/../deploy/systemd/bridgex-backup.service" ] && [ -f "$HERE/../deploy/systemd/bridgex-backup.timer" ]; then
    install -m 755 -o root -g root "$HERE/../deploy/bridgex-backup" /usr/local/sbin/bridgex-backup
    sed "s#/opt/bridgex#$PREFIX#g" "$HERE/../deploy/systemd/bridgex-backup.service" > /etc/systemd/system/bridgex-backup.service
    install -m 644 "$HERE/../deploy/systemd/bridgex-backup.timer" /etc/systemd/system/bridgex-backup.timer
    BACKUP_TIMER=1
  else
    echo "note: backup script/units not found next to this installer (not a checkout); skipping scheduled backups" >&2
  fi
  systemctl daemon-reload
  systemctl enable bridgex >/dev/null 2>&1
  if [ "$BACKUP_TIMER" -eq 1 ]; then
    if grep -Eq '^[[:space:]]*\[state\][[:space:]]*$' "$CONF"; then
      systemctl enable --now bridgex-backup.timer >/dev/null 2>&1
      echo "daily database backups enabled (bridgex-backup.timer)"
    else
      echo "note: no [state] section in $CONF, so no database exists yet; backup timer installed but not enabled."
      echo "      After adding [state] and restarting: systemctl enable --now bridgex-backup.timer"
    fi
  fi
  systemctl restart bridgex
  ok=0; for _ in $(seq 1 20); do [ "$(curl -s -m2 http://127.0.0.1:9090/healthz 2>/dev/null || true)" = ok ] && ok=1 && break; sleep 1; done
  [ "$ok" -eq 1 ] || { journalctl -u bridgex -n 20 --no-pager >&2; die "server did not become healthy"; }
fi

echo
echo "bridgex server installed in $PREFIX"
if [ -n "$newtoken" ]; then
  if [ -t 1 ]; then
    echo "admin token (shown once, only its hash is stored):"; echo "  $newtoken"
  else
    # stdout is not a terminal (piped/logged): never print the secret, write it root-only instead
    ( umask 077; printf '%s\n' "$newtoken" > "$PREFIX/admin-token.txt" )
    echo "admin token written to $PREFIX/admin-token.txt (root-only); read it, then delete the file"
  fi
fi
echo "client: bridgex auth <token> --server ${DOMAIN:-your.domain}:4321"
[ -z "$CERT" ] && echo "note: no TLS certificate given; clients need --insecure-plaintext (dev only). Re-run with --cert/--key."
echo "put nginx in front: proxy_pass http://$HTTP_ADDR; (see README)"
