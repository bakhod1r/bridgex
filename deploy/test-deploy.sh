#!/bin/bash
# Test harness for deploy/bridgex-deploy. Plain bash; stubs systemctl/runuser/curl via PATH.
# shellcheck disable=SC2016
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'find "$work" -mindepth 1 -delete 2>/dev/null; rmdir "$work" 2>/dev/null || true' EXIT
shim="$work/shim"; mkdir "$shim"
export RUNUSER_LOG="$work/runuser.log" SYSTEMCTL_LOG="$work/systemctl.log"
printf '#!/bin/sh\necho "$@" >> "$SYSTEMCTL_LOG"\n' > "$shim/systemctl"
printf '#!/bin/sh\necho ok\n' > "$shim/curl"
printf '#!/bin/sh\necho "$@" >> "$RUNUSER_LOG"\nshift 2; [ "$1" = -- ] && shift\nexec "$@"\n' > "$shim/runuser"
printf '#!/bin/sh\nexit 0\n' > "$shim/journalctl"
chmod +x "$shim"/*
export PATH="$shim:$PATH"
export BRIDGEX_DEPLOY_TEST=1

pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1 (got $2, want $3)"; fi; }

newbase() { base="$work/base$RANDOM"; mkdir -p "$base"; export BRIDGEX_DEPLOY_BASE="$base"; }
mkbin() { printf '#!/bin/sh\nexit 0\n' > "$1"; chmod 755 "$1"; }
run() { "$here/bridgex-deploy" "$1" < "$2" >"$work/out" 2>&1; echo $?; }

src="$work/src"; mkdir "$src"; mkbin "$src/bridgex-server"
good="$work/good.tgz"; tar -czf "$good" -C "$src" bridgex-server

# symlink member
mkdir "$work/s1"; ln -s /etc/passwd "$work/s1/bridgex-server"
tar -czf "$work/sym.tgz" -C "$work/s1" bridgex-server
newbase; check "symlink member rejected" "$(run 1.0.0 "$work/sym.tgz")" 5

# traversal
tar -czf "$work/trav.tgz" -C "$src" --transform 's,^bridgex-server$,../bridgex-server,' bridgex-server 2>/dev/null \
  || tar -czf "$work/trav.tgz" -s ',^bridgex-server$,../bridgex-server,' -C "$src" bridgex-server
newbase; check "path traversal rejected" "$(run 1.0.0 "$work/trav.tgz")" 5

# extra member
echo x > "$src/extra"; tar -czf "$work/extra.tgz" -C "$src" bridgex-server extra
newbase; check "extra member rejected" "$(run 1.0.0 "$work/extra.tgz")" 5

# existing release dir
newbase; mkdir -p "$base/releases/1.0.0"
check "existing release dir rejected" "$(run 1.0.0 "$good")" 4

# bad tag
newbase; check "bad tag rejected" "$(run '1.0.0;x' "$good")" 2

# env override ignored without BRIDGEX_DEPLOY_TEST=1 (must not touch our temp base)
newbase; ( unset BRIDGEX_DEPLOY_TEST; "$here/bridgex-deploy" 1.0.0 < "$good" >/dev/null 2>&1 )
leaked=0; [ -e "$base/releases" ] && leaked=1
check "override ignored without TEST=1" "$leaked" 0

# happy path + smoke test as bridgex
newbase; : > "$RUNUSER_LOG"
check "happy path exits 0" "$(run 1.2.3 "$good")" 0
check "symlink swapped" "$(readlink "$base/bin/bridgex-server")" "$base/releases/1.2.3/bridgex-server"
grep -q -- '-u bridgex' "$RUNUSER_LOG"; check "smoke test ran as bridgex" "$?" 0
grep -q 'WARNING' "$work/out"; check "unsigned warning printed" "$?" 0

# --- pre-deploy backup + health-check rollback ---
# fake server binary: `backup <dest>` copies the "db"; --help works.
mkbin2() { printf '#!/bin/sh\n[ "$1" = backup ] && { [ -n "$FAKE_BACKUP_FAIL" ] && exit 1; cp "$FAKE_DB" "$2"; }\nexit 0\n' > "$1"; chmod 755 "$1"; }
mkbin2 "$src/bridgex-server"; tar -czf "$work/bk.tgz" -C "$src" bridgex-server
export FAKE_DB="$work/fake.db"; echo db > "$FAKE_DB"
export BRIDGEX_DEPLOY_HEALTH_TRIES=1
printf '#!/bin/sh\n[ -e "$CURL_BAD" ] && exit 0\necho ok\n' > "$shim/curl"; export CURL_BAD="$work/curl_bad"

newbase; mkdir -p "$base/state" "$base/bin" "$base/releases/0.9.0"; cp "$src/bridgex-server" "$base/releases/0.9.0/bridgex-server"
ln -s "$base/releases/0.9.0/bridgex-server" "$base/bin/bridgex-server"; cp "$FAKE_DB" "$base/state/bridgex.db"
check "deploy with db exits 0" "$(run 1.0.0 "$work/bk.tgz")" 0
ls "$base"/state/backups/pre-deploy-1.0.0-*.db >/dev/null 2>&1; check "pre-deploy backup written" "$?" 0

# pruning keeps the 10 newest by mtime, not by name (1.9.x sorts after 1.10.0 lexically)
newbase; mkdir -p "$base/state/backups" "$base/bin" "$base/releases/0.9.0"; cp "$src/bridgex-server" "$base/releases/0.9.0/bridgex-server"
ln -s "$base/releases/0.9.0/bridgex-server" "$base/bin/bridgex-server"; cp "$FAKE_DB" "$base/state/bridgex.db"
for k in 1 2 3 4 5 6 7 8 9 10 11 12; do
  f="$base/state/backups/pre-deploy-1.9.$k-20200101T000000Z.db"; echo old > "$f"; touch -t "20200101$(printf '%02d' "$k")00" "$f"
done
check "deploy 1.10.0 with old backups" "$(run 1.10.0 "$work/bk.tgz")" 0
ls "$base"/state/backups/pre-deploy-1.10.0-*.db >/dev/null 2>&1; check "new backup survives pruning" "$?" 0
check "old backups pruned to 10" "$(find "$base/state/backups" -name 'pre-deploy-*.db' | wc -l | tr -d ' ')" 10
check "oldest by mtime removed" "$([ -e "$base/state/backups/pre-deploy-1.9.1-20200101T000000Z.db" ] && echo kept || echo gone)" gone
check "newest old kept" "$([ -e "$base/state/backups/pre-deploy-1.9.12-20200101T000000Z.db" ] && echo kept || echo gone)" kept

newbase; mkdir -p "$base/state"; cp "$FAKE_DB" "$base/state/bridgex.db"
check "backup failure aborts deploy" "$(FAKE_BACKUP_FAIL=1 run 1.0.0 "$work/bk.tgz")" 7
check "link untouched after backup failure" "$([ -e "$base/bin/bridgex-server" ] && echo moved || echo none)" none

newbase; mkdir -p "$base/state" "$base/bin" "$base/releases/0.9.0"; cp "$src/bridgex-server" "$base/releases/0.9.0/bridgex-server"
ln -s "$base/releases/0.9.0/bridgex-server" "$base/bin/bridgex-server"; cp "$FAKE_DB" "$base/state/bridgex.db"
: > "$CURL_BAD"
check "unhealthy deploy exits 1" "$(run 1.0.1 "$work/bk.tgz")" 1
check "previous symlink restored" "$(readlink "$base/bin/bridgex-server")" "$base/releases/0.9.0/bridgex-server"
ls "$base"/state/backups/pre-deploy-1.0.1-*.db >/dev/null 2>&1; check "pre-deploy backup kept after rollback" "$?" 0
grep -q 'backup kept' "$work/out"; check "operator told about backup" "$?" 0
rm_curl() { find "$CURL_BAD" -delete; }; rm_curl

# --- [state] dir from server.toml ---
newbase; custom="$work/customstate$RANDOM"; mkdir -p "$custom"; cp "$FAKE_DB" "$custom/bridgex.db"
printf '[state]\ndir = "%s"\n' "$custom" > "$base/server.toml"
check "deploy with custom state dir" "$(run 1.4.0 "$work/bk.tgz")" 0
ls "$custom"/backups/pre-deploy-1.4.0-*.db >/dev/null 2>&1; check "pre-deploy backup in configured dir" "$?" 0
for bad in '../etc' '/var/lib/../etc' 'rel'; do
  newbase; printf '[state]\ndir = "%s"\n' "$bad" > "$base/server.toml"
  check "unsafe [state] dir rejected: $bad" "$(run 1.4.1 "$work/bk.tgz")" 2
  check "nothing installed after rejection" "$([ -e "$base/releases/1.4.1" ] && echo yes || echo no)" no
done

# --- bridgex-rollback ---
rb() { "$here/bridgex-rollback" "$1" >"$work/out" 2>&1; echo $?; }
newbase; mkdir -p "$base/bin" "$base/releases/1.0.0" "$base/releases/1.1.0"
cp "$src/bridgex-server" "$base/releases/1.0.0/"; cp "$src/bridgex-server" "$base/releases/1.1.0/"
ln -s "$base/releases/1.1.0/bridgex-server" "$base/bin/bridgex-server"
check "rollback bad tag" "$(rb '1.0.0;x')" 2
check "rollback unknown tag" "$(rb 9.9.9)" 3
check "rollback path-ish tag" "$(rb ../1.0.0)" 2
: > "$SYSTEMCTL_LOG"
check "rollback ok" "$(rb 1.0.0)" 0
check "rollback symlink" "$(readlink "$base/bin/bridgex-server")" "$base/releases/1.0.0/bridgex-server"
grep -q restart "$SYSTEMCTL_LOG"; check "rollback restarted unit" "$?" 0
check "rollback to active is a no-op" "$(rb 1.0.0)" 0
: > "$CURL_BAD"
check "unhealthy rollback exits 1" "$(rb 1.1.0)" 1
check "unhealthy rollback restores link" "$(readlink "$base/bin/bridgex-server")" "$base/releases/1.0.0/bridgex-server"
rm_curl

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
