#!/usr/bin/env bash
# Fails if the unit embedded in scripts/install-server.sh drifts from deploy/systemd/bridgex.service.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
embedded="$(sed -n '/^# BEGIN-UNIT$/,/^# END-UNIT$/p' "$root/scripts/install-server.sh" | sed '1d;$d')"
if diff <(printf '%s\n' "$embedded") "$root/deploy/systemd/bridgex.service"; then
  echo "unit copies in sync"
else
  echo "DRIFT: update the embedded unit in scripts/install-server.sh" >&2; exit 1
fi
