#!/usr/bin/env bash
# Expose a local port on <name>.<server domain> with the request tracker UI.
# Usage: scripts/expose.sh <local-port> <subdomain> [--no-track]
# The tracker UI stays on loopback (http://127.0.0.1:4040): it shows captured traffic, so it is
# never published. Use --no-track to skip the inspector.
#   scripts/expose.sh 5174 panel      # tracker UI: http://127.0.0.1:4040
set -euo pipefail
port="${1:?usage: expose.sh <local-port> <subdomain> [--no-track]}"
name="${2:?usage: expose.sh <local-port> <subdomain> [--no-track]}"
track="${3:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  bin="$root/dist/stage/bridgex-aarch64-apple-darwin" ;;
  Darwin-x86_64) bin="$root/dist/stage/bridgex-x86_64-apple-darwin" ;;
  Linux-aarch64) bin="$root/dist/stage/bridgex-aarch64-unknown-linux-musl" ;;
  *)             bin="$root/dist/stage/bridgex-x86_64-unknown-linux-musl" ;;
esac
# server address: env, or the git-ignored deploy/.server.local (one line: host:4321)
if [ -z "${BRIDGEX_SERVER:-}" ] && [ -f "$root/deploy/.server.local" ]; then BRIDGEX_SERVER="$(cat "$root/deploy/.server.local")"; fi
: "${BRIDGEX_SERVER:?set BRIDGEX_SERVER=host:4321 or put it in deploy/.server.local}"
export BRIDGEX_SERVER
export BRIDGEX_TOKEN="${BRIDGEX_TOKEN:-$(cat "$root/deploy/.admin-token.local")}"
# inspector listen port: BRIDGEX_INSPECT_PORT, else the first free port from 8091
proxy="${BRIDGEX_INSPECT_PORT:-}"
if [ -z "$proxy" ]; then
  proxy=8091
  while lsof -nP -iTCP:"$proxy" -sTCP:LISTEN >/dev/null 2>&1; do proxy=$((proxy + 1)); done
fi
domain="${BRIDGEX_SERVER%:*}"

if [ "$track" = "--no-track" ]; then
  exec "$bin/bridgex" http "$port" -s "$name"
fi

"$bin/bridgex-debug" inspect --upstream "127.0.0.1:$port" --listen "127.0.0.1:$proxy" --ui 127.0.0.1:4040 &
insp=$!
trap 'kill "$insp" 2>/dev/null || true' EXIT INT TERM
sleep 1
echo "tracker UI (local only): http://127.0.0.1:4040   public: https://$name.$domain"
"$bin/bridgex" http "$proxy" -s "$name"
