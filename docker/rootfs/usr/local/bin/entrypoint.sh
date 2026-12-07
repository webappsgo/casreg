#!/usr/bin/env bash
set -euo pipefail

export TZ="${TZ:-America/New_York}"
export DATA_DIR="${DATA_DIR:-/data/casreg}"
export CACHE_DIR="${CACHE_DIR:-/data/casreg/cache}"
export LOG_DIR="${LOG_DIR:-/data/log/casreg}"
export DATABASE_DIR="${DATABASE_DIR:-/data/db/sqlite}"
export BACKUP_DIR="${BACKUP_DIR:-/data/backups/casreg}"

exec /usr/local/bin/casreg "$@"
