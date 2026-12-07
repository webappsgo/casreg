#!/usr/bin/env bash
set -euo pipefail

export TZ="${TZ:-America/New_York}"
export DATA_DIR="${DATA_DIR:-/data/casreg}"
export DATABASE_DIR="${DATABASE_DIR:-/data/db/sqlite}"

exec /usr/local/bin/casreg "$@"
