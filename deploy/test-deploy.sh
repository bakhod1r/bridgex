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

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
