# Configuration

Configuration loads from `server.yml`, then lexically sorted YAML files in
`yaml.d/`, then `secrets.yml`, then `CASREG_*` environment overrides. Explicit
null values reset recognized settings to defaults. Restart the process after
changing configuration. Values below describe the current loader, including
settings whose integrations remain incomplete.

## Server

| Variable | Default | Purpose |
|---|---:|---|
| `CASREG_CONFIG_DIR` | OS-dependent | Configuration directory path. |
| `CASREG_API_VERSION` | `v1` | Version segment used for versioned API routes. |
| `CASREG_ADMIN_PATH` | `administration` | Path segment for server administration pages and API. |
| `CASREG_HOST` | `0.0.0.0` | Listen host. |
| `CASREG_PORT` | Random available port in 64000–64999 outside application containers; `80` in application containers | Listen port. |
| `CASREG_BASE_URL` | empty | Public base URL used by generated links. |
| `CASREG_DEBUG` | `false` | Debug mode. |
| `CASREG_MAX_REQUEST_SIZE` | `104857600` | Maximum request size in bytes (100 MiB). |
| `CASREG_REQUEST_TIMEOUT` | `30s` | Request timeout. |
| `CASREG_LOG_LEVEL` | `info` | Log level. |

When running as root, the default config directory is `/etc/webappsgo/casreg`
on Linux and `/Library/Application Support/webappsgo/casreg` on macOS. A
non-root process uses `$HOME/.config/webappsgo/casreg`. Windows uses
`%PROGRAMDATA%/webappsgo/casreg`.

## Database

| Variable | Default |
|---|---:|
| `CASREG_DATABASE_TYPE` | `sqlite` |
| `CASREG_DATABASE_URL` | empty |
| `CASREG_DATABASE_HOST` | empty |
| `CASREG_DATABASE_PORT` | `5432` |
| `CASREG_DATABASE_NAME` | `casreg` |
| `CASREG_DATABASE_USER` | empty |
| `CASREG_DATABASE_PASSWORD` | empty |
| `CASREG_DATABASE_SSL_MODE` | `disable` |
| `CASREG_DATABASE_POOL_SIZE` | `25` |
| `CASREG_DATABASE_MIGRATIONS` | `true` |

The current SQLite initializer defaults to `./casreg.db`; setting
`CASREG_DATABASE_URL` selects an explicit SQLite DSN. Although configuration
validation accepts PostgreSQL, MySQL, and SQL Server, those backends are not
verified as supported application configurations yet.

## Storage

| Variable | Default |
|---|---:|
| `CASREG_STORAGE_BACKEND` | `local` |
| `CASREG_STORAGE_PATH` | `/var/lib/casreg/storage` |
| `CASREG_STORAGE_S3_ENDPOINT` | empty |
| `CASREG_STORAGE_S3_BUCKET` | empty |
| `CASREG_STORAGE_S3_REGION` | `us-east-1` |
| `CASREG_STORAGE_S3_ACCESS_KEY` | empty |
| `CASREG_STORAGE_S3_SECRET_KEY` | empty |
| `CASREG_STORAGE_S3_USE_SSL` | `true` |
| `CASREG_STORAGE_NFS_SERVER` | empty |
| `CASREG_STORAGE_NFS_PATH` | empty |

Only local storage is implemented. S3 and NFS settings are present but their
backends are incomplete.

## Security and CORS

| Variable | Default |
|---|---:|
| `CASREG_JWT_EXPIRATION` | `24h` |
| `CASREG_TRUSTED_IPS` | empty list |
| `CASREG_CORS_ALLOWED_ORIGINS` | empty list |
| `CASREG_PASSKEYS_ENABLED` | `true` |

Session signing and CSRF secrets are generated and persisted in the database
during startup. Do not configure or expose raw signing secrets in logs.

## SMTP and Redis

| Variable | Default |
|---|---:|
| `CASREG_SMTP_ENABLED` | `false` |
| `CASREG_SMTP_HOST` | empty |
| `CASREG_SMTP_PORT` | `587` |
| `CASREG_SMTP_USERNAME` | empty |
| `CASREG_SMTP_PASSWORD` | empty |
| `CASREG_SMTP_FROM` | empty |
| `CASREG_SMTP_USE_TLS` | `true` |
| `CASREG_SMTP_USE_STARTTLS` | `false` |
| `CASREG_SMTP_SUBJECT_PREFIX` | `[casreg]` |
| `CASREG_REDIS_ENABLED` | `false` |
| `CASREG_REDIS_HOST` | `localhost` |
| `CASREG_REDIS_PORT` | `6379` |
| `CASREG_REDIS_PASSWORD` | empty |
| `CASREG_REDIS_DATABASE` | `0` |
| `CASREG_REDIS_SSL` | `false` |
| `CASREG_REDIS_POOL_SIZE` | `10` |

Enabling a setting does not guarantee its associated integration is complete.

## Feature flags, rate limits, quotas

| Variable | Default |
|---|---:|
| `CASREG_SEARCH_ENABLED` | `true` |
| `CASREG_QUOTAS_ENABLED` | `true` |
| `CASREG_NOTIFICATIONS_ENABLED` | `true` |
| `CASREG_SCANNING_ENABLED` | `true` |
| `CASREG_SIGNATURE_VERIFICATION` | `true` |
| `CASREG_ALLOW_PUBLIC_REGISTRIES` | `true` |
| `CASREG_ALLOW_GUEST_ACCESS` | `true` |
| `CASREG_ALLOW_USER_REGISTRATION` | `true` |
| `CASREG_RATE_LIMIT_ENABLED` | `true` |
| `CASREG_RATE_LIMIT_REQUESTS` | `1000` |
| `CASREG_RATE_LIMIT_WINDOW` | `1h` |
| `CASREG_RATE_LIMIT_ANONYMOUS` | `100` |
| `CASREG_DEFAULT_USER_QUOTA` | `0` (unlimited) |
| `CASREG_DEFAULT_ORG_QUOTA` | `0` (unlimited) |
| `CASREG_DEFAULT_REPO_QUOTA` | `0` (unlimited) |
| `CASREG_QUOTA_GRACE_PERIOD` | `24h` |
| `CASREG_QUOTA_CLEANUP_INTERVAL` | `1h` |

Some flags describe planned or partial functions; see [current limits](index.md#current-implementation-limits).
