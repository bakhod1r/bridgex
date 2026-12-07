#!/bin/bash
# Test harness for deploy/bridgex-backup. Plain bash; a stub bridgex-server stands in for the real
# one (no live systemd, no real database). Also lints the backup unit files.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'find "$work" -mindepth 1 -delete 2>/dev/null; rmdir "$work" 2>/dev/null || true' EXIT

pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1 (got $2, want $3)"; fi; }

stub="$work/bridgex-server"
cat > "$stub" <<'S'
#!/bin/sh
# usage: backup <dest> --config C | restore-check <file> --config C
[ -n "$STUB_LOG" ] && echo "$*" >> "$STUB_LOG"
case "$1" in
  backup) [ -n "$STUB_BACKUP_FAIL" ] && exit 1
          [ -e "$2" ] && exit 1
          cp "$STUB_DB" "$2" && chmod 600 "$2" ;;
  restore-check) [ -n "$STUB_CHECK_FAIL" ] && exit 1; exit 0 ;;
  *) exit 2 ;;
esac
S
chmod +x "$stub"
export STUB_LOG="$work/stub.log" STUB_DB="$work/src.db"
echo data > "$STUB_DB"
export BRIDGEX_BACKUP_TEST=1 BRIDGEX_BIN="$stub" BRIDGEX_CONFIG="$work/server.toml"

newstate() { state="$work/state$RANDOM"; mkdir -p "$state"; cp "$STUB_DB" "$state/bridgex.db"; export BRIDGEX_STATE_DIR="$state"; }
run() { "$here/bridgex-backup" >"$work/out" 2>&1; echo $?; }
count() { find "$state/backups" -maxdepth 1 -name 'bridgex-*.db' | wc -l | tr -d ' '; }
has() { if [ -e "$1" ]; then echo y; else echo n; fi; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

newstate; check "first backup exits 0" "$(run)" 0
check "one backup file" "$(count)" 1
check "backups dir is 0700" "$(mode "$state/backups")" 700
f="$(find "$state/backups" -name 'bridgex-*.db')"
check "backup file is 0600" "$(mode "$f")" 600
case "$f" in *bridgex-????????T??????Z.db) r=0 ;; *) r=1 ;; esac; check "timestamped name" "$r" 0
grep -q 'restore-check' "$STUB_LOG"; check "backup verified with restore-check" "$?" 0

# retention: seed 20 old backups plus a pre-deploy backup, keep 5
newstate; mkdir -p "$state/backups"
for i in $(seq 10 29); do echo old > "$state/backups/bridgex-202001${i}T000000Z.db"; done
echo keep > "$state/backups/pre-deploy-1.0.0-20200101T000000Z.db"
check "retention run exits 0" "$(BRIDGEX_BACKUP_KEEP=5 run)" 0
check "keeps newest 5 (+ the new one counted)" "$(count)" 5
check "newest old kept" "$(has "$state/backups/bridgex-20200129T000000Z.db")" y
check "oldest pruned" "$(has "$state/backups/bridgex-20200110T000000Z.db")" n
check "pre-deploy backup never pruned" "$(has "$state/backups/pre-deploy-1.0.0-20200101T000000Z.db")" y

# failure paths
newstate; check "backup failure exits 4" "$(STUB_BACKUP_FAIL=1 run)" 4
check "no file after failure" "$(count)" 0
newstate; check "verify failure exits 5" "$(STUB_CHECK_FAIL=1 run)" 5
check "unverified backup removed" "$(count)" 0
newstate; find "$state/bridgex.db" -delete; check "missing db exits 3" "$(run)" 3
newstate; check "bad KEEP rejected" "$(BRIDGEX_BACKUP_KEEP=0 run)" 2
check "non-numeric KEEP rejected" "$(BRIDGEX_BACKUP_KEEP=x run)" 2

# overrides ignored without the test flag: must not touch our temp state
newstate; ( unset BRIDGEX_BACKUP_TEST; "$here/bridgex-backup" >/dev/null 2>&1 )
check "overrides ignored without TEST=1" "$(has "$state/backups")" n

# state dir from [state] dir in the config (no BRIDGEX_STATE_DIR override)
runcfg() { ( unset BRIDGEX_STATE_DIR; "$here/bridgex-backup" >"$work/out" 2>&1; echo $? ); }
newstate; custom="$state"
printf 'domain = "x"\n[limits]\ndir = "/nope"\n[state]\n# c\ndir = "%s"  # trailing\nevent_queue = 1\n[other]\ndir = "/nope2"\n' "$custom" > "$work/server.toml"
check "config [state] dir used" "$(runcfg)" 0
check "backup lands in configured dir" "$(count)" 1
for bad in '../etc' '/var/lib/../etc' '/a/..' 'rel/dir' '/tmp/a\b'; do
  printf '[state]\ndir = "%s"\n' "$bad" > "$work/server.toml"
  check "unsafe [state] dir rejected: $bad" "$(runcfg)" 2
done
printf '[state]\ndir = "/tmp/a\001b"\n' > "$work/server.toml"
check "control char in [state] dir rejected" "$(runcfg)" 2
printf 'domain = "x"\n' > "$work/server.toml"
check "no [state]: falls back to default dir (absent here, exit 3 or 2)" "$([ "$(runcfg)" != 0 ] && echo nonzero)" nonzero

# unit files
grep -q '^ExecStart=/usr/local/sbin/bridgex-backup$' "$here/systemd/bridgex-backup.service"; check "service runs the script" "$?" 0
grep -q '^User=bridgex$' "$here/systemd/bridgex-backup.service"; check "service runs as bridgex" "$?" 0
grep -q '^StateDirectory=bridgex$' "$here/systemd/bridgex-backup.service"; check "service owns state dir" "$?" 0
grep -q '^OnCalendar=' "$here/systemd/bridgex-backup.timer"; check "timer has a schedule" "$?" 0
grep -q '^Persistent=true$' "$here/systemd/bridgex-backup.timer"; check "timer persistent" "$?" 0
if command -v systemd-analyze >/dev/null 2>&1; then
  # Verify copies whose ExecStart is a real binary and without User=/Group=: a CI runner has
  # neither /usr/local/sbin/bridgex-backup nor a bridgex user, which newer systemd treats as errors.
  vdir="$work/verify"; mkdir -p "$vdir"
  sed -e 's#^ExecStart=.*#ExecStart=/bin/true#' -e '/^User=/d' -e '/^Group=/d' \
    "$here/systemd/bridgex-backup.service" > "$vdir/bridgex-backup.service"
  cp "$here/systemd/bridgex-backup.timer" "$vdir/bridgex-backup.timer"
  systemd-analyze verify "$vdir/bridgex-backup.service" "$vdir/bridgex-backup.timer" >/dev/null 2>&1
  check "systemd-analyze verify" "$?" 0
fi

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
