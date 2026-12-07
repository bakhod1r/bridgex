#!/usr/bin/env bash
# Run the admin console against a throwaway loopback server with seeded data.
#
#   scripts/console-demo.sh                    # build (debug), start, print URL and logins, wait for Ctrl-C
#   CONSOLE_DEMO_ENV=/path/env scripts/console-demo.sh   # also write KEY=VALUE lines (used by e2e/)
#
# Everything lives in one mktemp directory that is removed on exit. Nothing here is for
# production: plain HTTP on loopback, generated passwords, mock identity providers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${BRIDGEX_BIN_DIR:-$ROOT/target/debug}"
if [[ -z "${BRIDGEX_SKIP_BUILD:-}" ]]; then
  (cd "$ROOT" && cargo build -q -p bridgex-server -p bridgex-client)
fi
SERVER_BIN="$BIN_DIR/bridgex-server"
CLIENT_BIN="$BIN_DIR/bridgex"
for b in "$SERVER_BIN" "$CLIENT_BIN"; do
  [[ -x "$b" ]] || { echo "missing binary: $b" >&2; exit 1; }
done
for tool in curl python3 openssl; do
  command -v "$tool" >/dev/null || { echo "need $tool" >&2; exit 1; }
done

TMP="$(mktemp -d "${TMPDIR:-/tmp}/bridgex-console-demo.XXXXXX")"
PIDS=()
cleanup() {
  trap - EXIT INT TERM
  local p
  for p in "${PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  # Only our own mktemp directory, and only if it still looks like one.
  case "$TMP" in
    */bridgex-console-demo.*) find "$TMP" -mindepth 0 -delete 2>/dev/null || true ;;
  esac
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
rand() { openssl rand -hex 12; }

HTTP_PORT="$(free_port)"
CONTROL_PORT="$(free_port)"
APP_PORT="$(free_port)"
IDP_PORT="$(free_port)"
BASE="http://localhost:$HTTP_PORT"

SUPER_TEMP="tmp-$(rand)"
SUPER_PW="super-$(rand)"
VIEWER_PW="viewer-$(rand)"
MEMBER_PW="member-$(rand)"
ADMIN_PW="admin-$(rand)"

mkdir -p "$TMP/state"
printf '%s\n' "$SUPER_TEMP" | "$SERVER_BIN" hash-password >"$TMP/super.phc"
chmod 600 "$TMP/super.phc"
printf 'mock-secret\n' >"$TMP/oauth-secret"
chmod 600 "$TMP/oauth-secret"
: >"$TMP/tokens.toml"

cat >"$TMP/server.toml" <<TOML
domain = "localhost"
control_addr = "127.0.0.1:$CONTROL_PORT"
control_tls = false
http_addr = "127.0.0.1:$HTTP_PORT"
private_bind_ip = "127.0.0.1"
private_port_range = [0, 0]
public_bind_ip = "127.0.0.1"
public_tcp_port_range = [0, 0]
tokens_file = "$TMP/tokens.toml"

[github]
enabled = true
allowed_users = ["demo-ok"]
api_base = "http://127.0.0.1:$IDP_PORT"

[state]
dir = "$TMP/state"

[request_log]
ip_mode = "truncated"

[registration]
mode = "approval"

[admin]
enabled = true
dev_insecure_http = true
local_login = true
local_users = true
super_admin_password_hash_file = "$TMP/super.phc"
admin_users = ["demo-admin"]
github_client_id = "mock-github-client"
github_client_secret_file = "$TMP/oauth-secret"
github_oauth_base = "http://127.0.0.1:$IDP_PORT"
google_client_id = "mock-google-client"
google_client_secret_file = "$TMP/oauth-secret"
google_oauth_base = "http://127.0.0.1:$IDP_PORT"
admin_emails = ["demo@example.com"]
sse_tick_secs = 1
login_per_min = 1000
login_global_per_min = 10000
TOML

python3 "$ROOT/scripts/console-demo-mocks.py" "$APP_PORT" "$IDP_PORT" &
PIDS+=("$!")

"$SERVER_BIN" --config "$TMP/server.toml" >"$TMP/server.log" 2>&1 &
SERVER_PID="$!"
PIDS+=("$SERVER_PID")

for _ in $(seq 1 100); do
  curl -fsS "$BASE/admin/auth/methods" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { echo "server exited:" >&2; cat "$TMP/server.log" >&2; exit 1; }
  sleep 0.1
done
curl -fsS "$BASE/admin/auth/methods" >/dev/null || { echo "server did not come up" >&2; exit 1; }

# ---- admin API helpers (curl + cookie jar + CSRF) -------------------------------------------
json_get() { python3 -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }

# login JAR USER PASSWORD -> prints must_change (True/False)
login() {
  curl -fsS -c "$1" -b "$1" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": sys.argv[2]}))' "$2" "$3")" \
    "$BASE/admin/auth/local" | json_get must_change
}
csrf() { curl -fsS -b "$1" "$BASE/admin/api/session" | json_get csrf_token; }
# api JAR METHOD PATH [JSON]
api() {
  local jar="$1" method="$2" path="$3" body="${4:-}" tok
  tok="$(csrf "$jar")"
  if [[ -n "$body" ]]; then
    curl -fsS -b "$jar" -X "$method" -H "Origin: $BASE" -H "X-CSRF-Token: $tok" \
      -H 'Content-Type: application/json' -d "$body" "$BASE/admin/api$path"
  else
    curl -fsS -b "$jar" -X "$method" -H "Origin: $BASE" -H "X-CSRF-Token: $tok" \
      -H 'Content-Type: application/json' "$BASE/admin/api$path"
  fi
}
change_password() { # JAR CURRENT NEW
  curl -fsS -b "$1" -c "$1" -H "Origin: $BASE" -H "X-CSRF-Token: $(csrf "$1")" -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"current": sys.argv[1], "new": sys.argv[2]}))' "$2" "$3")" \
    "$BASE/admin/auth/password" >/dev/null
}

SUPER_JAR="$TMP/super.jar"
[[ "$(login "$SUPER_JAR" super "$SUPER_TEMP")" == "True" ]] || { echo "expected a forced password change" >&2; exit 1; }
change_password "$SUPER_JAR" "$SUPER_TEMP" "$SUPER_PW"
login "$SUPER_JAR" super "$SUPER_PW" >/dev/null

make_user() { # NAME ROLE PASSWORD -> prints the new user's id
  local temp jar="$TMP/$1.jar" out
  temp="tmp-$(rand)"
  out="$(api "$SUPER_JAR" POST /users "$(python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "role": sys.argv[2], "password": sys.argv[3]}))' "$1" "$2" "$temp")")"
  login "$jar" "$1" "$temp" >/dev/null
  change_password "$jar" "$temp" "$3"
  printf '%s' "$out" | json_get user.id
}
make_user ada admin "$ADMIN_PW" >/dev/null
MARA_ID="$(make_user mara member "$MEMBER_PW")"
make_user vera viewer "$VIEWER_PW" >/dev/null

# A token for mara opens the tunnel; a GitHub-style token for an unknown login becomes a pending user.
MARA_TOKEN="$(api "$SUPER_JAR" POST "/users/$MARA_ID/tokens" '{"label":"demo tunnel"}' | json_get token)"

CLIENT_CFG="$TMP/client.toml"
"$CLIENT_BIN" --config "$CLIENT_CFG" --server "127.0.0.1:$CONTROL_PORT" --insecure-plaintext \
  http "$APP_PORT" --subdomain demo --token "$MARA_TOKEN" >"$TMP/client.log" 2>&1 &
PIDS+=("$!")
# A second tunnel gives the Tunnels page more than one row.
"$CLIENT_BIN" --config "$CLIENT_CFG" --server "127.0.0.1:$CONTROL_PORT" --insecure-plaintext \
  http "$APP_PORT" --subdomain second --token "$MARA_TOKEN" >"$TMP/client2.log" 2>&1 &
PIDS+=("$!")
for _ in $(seq 1 100); do
  [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://demo.localhost:$HTTP_PORT/ok" 2>/dev/null || true)" == 200 ]] && break
  sleep 0.1
done

for who in newbie pending-two pending-three pending-four; do
  "$CLIENT_BIN" --config "$CLIENT_CFG" --server "127.0.0.1:$CONTROL_PORT" --insecure-plaintext --no-reconnect \
    http "$APP_PORT" --subdomain "$who" --token "github:gho_$who" >"$TMP/pending-$who.log" 2>&1 || true
done

traffic() { # one round of mixed traffic through the tunnel
  local p
  for p in /ok /ok /ok /ok /ok /slow /missing /boom /ok?x=1 /ok /missing; do
    curl -s -o /dev/null -H 'User-Agent: demo-traffic/1.0' "http://demo.localhost:$HTTP_PORT$p" || true
  done
}
for _ in 1 2 3; do traffic; done

# ---- publish -----------------------------------------------------------------------------------
if [[ -n "${CONSOLE_DEMO_ENV:-}" ]]; then
  {
    echo "DEMO_BASE=$BASE"
    echo "DEMO_TUNNEL_BASE=http://demo.localhost:$HTTP_PORT"
    echo "DEMO_IDP_BASE=http://127.0.0.1:$IDP_PORT"
    echo "DEMO_SUPER_PASSWORD=$SUPER_PW"
    echo "DEMO_ADMIN_PASSWORD=$ADMIN_PW"
    echo "DEMO_MEMBER_PASSWORD=$MEMBER_PW"
    echo "DEMO_VIEWER_PASSWORD=$VIEWER_PW"
    echo "DEMO_TRAFFIC_URL=http://demo.localhost:$HTTP_PORT"
    echo "DEMO_READY=1"
  } >"$CONSOLE_DEMO_ENV.tmp"
  mv "$CONSOLE_DEMO_ENV.tmp" "$CONSOLE_DEMO_ENV"
fi

cat <<INFO

bridgex console demo is up
  console   $BASE/admin/
  super     super / $SUPER_PW
  admin     ada   / $ADMIN_PW
  member    mara  / $MEMBER_PW
  viewer    vera  / $VIEWER_PW
  tunnels   http://demo.localhost:$HTTP_PORT/ok  (also /missing /boom /slow)
  logs      $TMP/server.log
Ctrl-C to stop; the temporary directory is deleted on exit.
INFO

# Keep traffic flowing so the live views have something to show.
while kill -0 "$SERVER_PID" 2>/dev/null; do
  traffic
  sleep 3 &
  wait $! || true
done
