#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/health_json.sh"

body='{"status":"degraded",
  "features": {
    "tor": {"enabled": true, "running": false, "state": "starting",
      "status": "starting", "hostname": ""},
    "i2p": {"enabled": false, "status": "disabled"}
  },
  "checks": {"tor": "degraded", "database": "ok"}}'
status="$(casreg_tor_status_from_health "$body")"
[ "$status" = starting ] || {
  printf 'Expected features.tor.status=starting, got %s\n' "$status" >&2
  exit 1
}
printf '%s\n' 'PASS: health probe reads the nested Tor feature status.'
