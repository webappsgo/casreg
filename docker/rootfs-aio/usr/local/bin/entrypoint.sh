#!/usr/bin/env bash
set -euo pipefail

export TZ="${TZ:-America/New_York}"
if [ -f "/usr/share/zoneinfo/${TZ}" ]; then
  ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
  printf '%s\n' "$TZ" > /etc/timezone
fi

DB_NAME="${DB_NAME:-casreg}"
DB_USER="${DB_USER:-casreg}"
case "$DB_NAME" in
  ''|*[!a-zA-Z0-9_]*)
    printf '%s\n' "Database name and user may contain only letters, digits, and underscores." >&2
    exit 1
    ;;
esac
case "$DB_USER" in
  ''|*[!a-zA-Z0-9_]*)
    printf '%s\n' "Database name and user may contain only letters, digits, and underscores." >&2
    exit 1
    ;;
esac

export CONFIG_DIR="${CONFIG_DIR:-/config/casreg}"
export DATA_DIR="${DATA_DIR:-/data/casreg}"
export CACHE_DIR="${CACHE_DIR:-/data/casreg/cache}"
export LOG_DIR="${LOG_DIR:-/data/log/casreg}"
export BACKUP_DIR="${BACKUP_DIR:-/data/backups/casreg}"

mkdir -p /data/db/postgres /data/db/valkey /data/log/postgres /run/postgresql /run/valkey "$CONFIG_DIR" "$DATA_DIR"
chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
chmod 700 /data/db/postgres
chmod 755 /run/valkey

PG_BIN=/usr/local/lib/postgresql-bin
new_database=false
if [ ! -f /data/db/postgres/PG_VERSION ]; then
  new_database=true
  su -s /bin/sh postgres -c "$PG_BIN/initdb --auth-local=trust --auth-host=scram-sha-256 -D /data/db/postgres"
  cp /usr/share/casreg/postgres/postgresql.conf /data/db/postgres/postgresql.conf
  chown postgres:postgres /data/db/postgres/postgresql.conf
fi

if [ ! -f /data/db/postgres/app-password ]; then
  if [ "$new_database" != true ]; then
    printf '%s\n' "Database credential file is missing; refusing to start with an unknown password." >&2
    exit 1
  fi
  umask 077
  if [ -n "${DB_PASSWORD:-}" ]; then
    printf '%s' "$DB_PASSWORD" > /data/db/postgres/app-password
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > /data/db/postgres/app-password
  fi
  chmod 600 /data/db/postgres/app-password
fi
DB_PASSWORD="$(< /data/db/postgres/app-password)"
if [ -z "$DB_PASSWORD" ]; then
  printf '%s\n' "Database credential file is empty; refusing to start." >&2
  exit 1
fi

su -s /bin/sh postgres -c "$PG_BIN/pg_ctl -D /data/db/postgres -o '-c config_file=/data/db/postgres/postgresql.conf' -w start"
password_sql="${DB_PASSWORD//\'/\'\'}"
psql --set=ON_ERROR_STOP=1 --username=postgres --dbname=postgres <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$DB_USER') THEN
    CREATE ROLE $DB_USER LOGIN;
  END IF;
END
\$\$;
ALTER ROLE $DB_USER WITH LOGIN PASSWORD '$password_sql';
SELECT format('CREATE DATABASE %I OWNER %I', '$DB_NAME', '$DB_USER')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$DB_NAME')
\gexec
SQL
su -s /bin/sh postgres -c "$PG_BIN/pg_ctl -D /data/db/postgres -m fast -w stop"

export DATABASE_URL="postgresql://${DB_USER}:${DB_PASSWORD}@/${DB_NAME}?host=/run/postgresql"
unset DB_PASSWORD password_sql

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
