#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
bash "$SCRIPT_DIR/health_json_test.sh"
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'ERROR: Docker is required for the basic test tier.' >&2
  exit 69
fi
exec "$SCRIPT_DIR/docker.sh" "$@"
