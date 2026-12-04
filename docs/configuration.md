# Configuration

Configuration starts with built-in defaults, applies `server.yml`, then each
eligible `.yml` or `.yaml` file in `yaml.d/` in lexicographic filename order,
then applies `secrets.yml`, and finally applies supported runtime environment
overrides. Later layers win for the same setting; `server.yml` is not always
the effective value. Direct `DATABASE_URL` and `CACHE_URL` variables are
first-run inputs for their saved connection settings and are not recurring
overrides. `secrets.yml` is private and intended for credentials.
Explicit nulls in YAML reset recognized settings to defaults at that point in
the merge. Environment overrides are per-setting, not a general YAML overlay;
see the variable names listed below. Explicit `${NAME}` and
`${NAME:-default}` references inside configuration values are interpolated
from the environment on every load. Full file-watch hot reload is not yet
implemented, so ordinary file edits currently require a restart. During
startup database maintenance retries, the saved database configuration is
reloaded so a corrected connection can recover without a restart. Values below
describe the current loader, including settings whose integrations remain
incomplete.

The process migrates legacy configuration on startup. It rewrites recognized
legacy keys, moves settings into their designated area files, and moves
credentials into `secrets.yml`. DNS-01 credentials are stored there as
AES-256-GCM `enc:v1:` values; plaintext credentials found in configuration
files are encrypted before the source values are removed. Existing encrypted
legacy DNS credentials are decrypted in memory and imported into the canonical
flat `dns_credentials` map. Conflicting provider aliases and failed legacy DNS
credential conversions preserve the source values and mark configuration
health degraded. An unreadable credential already in `secrets.yml` causes
configuration loading to fail. Keep the generated `server.yml.bak` when
reviewing or recovering a migration.

After the database has opened and its schema migrations have run, the server
imports legacy `server.security.installation_secret`,
`installation_secret_previous`, `installation_secret_previous_expires`,
`encryption_key_previous`, and `encryption_key_previous_expires` values into
missing `app_secrets` rows in one transaction. The `*_previous_expires` names
become the corresponding `*_previous_until` row names. Existing database rows
win. Source values are removed only after that transaction commits, with an
atomic file rewrite and backup. If a crash happens between the commit and the
rewrite, the next startup sees the existing rows and removes the source values;
file values never replace existing database rows. If import fails, startup
returns an error and leaves the values in configuration. This migration covers
these legacy secret rows only; it does not mean the broader configuration,
database, or secrets migration requirements are complete.

## Server

| Variable | Default | Purpose |
|---|---:|---|
| `CASREG_CONFIG_DIR` | OS-dependent | Configuration directory path. |
| `CASREG_API_VERSION` | `v1` | Version segment used for versioned API routes. |
| `CASREG_ADMIN_PATH` | `administration` | Path segment for server administration pages and API. |
| `CASREG_HOST` | `0.0.0.0` | Listen host. |
| `CASREG_PORT` | Random available port in 64000–64999 outside application containers; `80` in application containers | One listen port or an `HTTP,HTTPS` pair such as `80,443`. |
| `CASREG_BASE_URL` | `/` | URL path prefix used in generated links and accepted request routes. Trusted `X-Forwarded-Prefix`, `X-Forwarded-Path`, or `X-Script-Name` values take precedence for generated links per request. The configured prefix is stripped before route matching; unprefixed routes remain available. |
| `MODE` | `production` | Application mode: `production`, `development`, or `debug`; shown by public health status. |
| `CASREG_HEALTHZ_ROOT_ENABLED` | `false` | Mount `/healthz` directly to the same public health handler. |
| `PUBLIC_ORIGIN` | unset | HTTPS origin used for account activation links (`server.public_origin`). Without it, a valid `DOMAIN` entry is required before an admin can create an account. |
| `CASREG_FQDN` | unset | Configured hostname used to select a TLS certificate when `server.public_origin` is unset. |
| `CASREG_SSL_ENABLED` | `false` | Enable HTTPS on a single configured port. |
| `CASREG_LETSENCRYPT_ENABLED` | `false` | Enable automatic Let's Encrypt issuance and renewal. |
| `CASREG_LETSENCRYPT_EMAIL` | unset | Contact email for the ACME account; required when Let's Encrypt is enabled. |
| `CASREG_LETSENCRYPT_CHALLENGE` | `http-01` | ACME challenge: `http-01`, `tls-alpn-01`, or `dns-01`. |
| `CASREG_LETSENCRYPT_STAGING` | `false` | Use the Let's Encrypt staging endpoint. |
| `CASREG_LETSENCRYPT_DNS_PROVIDER` | unset | Lego DNS provider name for `dns-01`. |
| `CASREG_LETSENCRYPT_DOMAINS` | `DOMAIN` | Comma-separated certificate domains. |
| `CASREG_DEBUG` | `false` | Debug mode. |
| `CASREG_MAX_REQUEST_SIZE` | `104857600` | Maximum request size in bytes (100 MiB). |
| `CASREG_REQUEST_TIMEOUT` | `30s` | Request timeout. |
| `CASREG_LOG_LEVEL` | `info` | Log level. |
| `CASREG_USERS_ENABLED` | `true` | Enable multi-user features. |
| `CASREG_ORGS_ENABLED` | `true` | Enable organization features; they are inactive when multi-user mode is disabled. |
| `CASREG_ORGS_CREATION_MODE` | `open` | Organization creation policy: `open`, `invite`, `admin_only`, or `disabled`. |

`DOMAIN` is a comma-separated list of public hostnames; the first valid entry
is the fallback host. For each request, host and scheme headers are honored
only when the immediate peer is a configured trusted proxy. The resolver checks
`X-Forwarded-Host`, `X-Real-Host`, and `X-Original-Host`, then the request host
(restricted to `DOMAIN` when the list is set), then the machine hostname and
global interface addresses. Scheme uses `X-Forwarded-Proto`,
`X-Forwarded-Ssl`, and `X-Url-Scheme` before the connection scheme. A configured
forwarded port overrides the host port, and default ports are omitted. When no
safe host resolves, generated absolute URLs are empty. Onion/I2P request-origin
selection and the exposed address entries on discovery are implemented. Host
learning and startup URL reporting are not implemented yet.

## HTTP and HTTPS listeners

`server.port` accepts one port or a quoted pair. In a pair, the first value is
HTTP and the second is HTTPS. `PORT`, `CASREG_PORT`, and `--port` accept the
same format. A single port of `443`, or `server.ssl.enabled: true`, runs HTTPS
on the configured port. A pair opens both listeners: the HTTP listener returns
`308 Permanent Redirect` to the same path and query on HTTPS, preserving the
request method and body. The redirect uses a configured domain or the resolved
server hostname, so an untrusted `Host` value cannot set the redirect target.
ACME HTTP-01 requests, requests from loopback peers, and Tor/I2P requests stay
on HTTP. Port changes require a restart.

HTTPS loads a matching, unexpired certificate and key. Explicit
`server.ssl.cert` and `server.ssl.key` paths override automatic lookup. Without
those paths, lookup order is:

1. `/etc/letsencrypt/live/domain/{fullchain.pem,privkey.pem}`
2. `/etc/letsencrypt/live/{fqdn}/{fullchain.pem,privkey.pem}`
3. `{config_dir}/ssl/letsencrypt/{fqdn}/{fullchain.pem,privkey.pem}`
4. `{config_dir}/ssl/local/{fqdn}/{cert.pem,key.pem}`

The FQDN comes from `server.public_origin`, `server.fqdn`, `CASREG_FQDN`, or
`DOMAIN`. The certificate hostname must match it. TLS defaults to version 1.2;
`server.ssl.min_version` can select TLS 1.3.

Let's Encrypt is disabled by default. Set `server.ssl.letsencrypt.enabled: true`
and a valid email to enable issuance. HTTP-01 challenges use the existing HTTP
listener at `/.well-known/acme-challenge/{token}`; TLS-ALPN-01 uses the existing
HTTPS listener and `acme-tls/1`; neither challenge opens an extra socket. DNS-01
uses the selected lego provider. The provider's flat environment-variable map
is migrated to `secrets.yml` and encrypted there with AES-256-GCM. Certificates
are stored under `{config_dir}/ssl/letsencrypt/{fqdn}/` with mode `0600` and
renewed by the daily scheduler when 30 days or fewer remain. Configure public
DNS through `DOMAIN` for issuance; overlay names and private addresses are
rejected.

Administrators can review and change these values at
`/server/{admin_path}/ssl`. The page lists all lego DNS providers and accepts
common provider credentials in named fields and other providers as
`VARIABLE=value` rows. It validates provider configuration without changing DNS
records, encrypts credentials into `secrets.yml`, and never displays saved
credential values. The authenticated
SSL API exposes only redacted settings and certificate status; its renewal
endpoint renews only app-managed certificates. HTTPS listener, certificate
path, and minimum TLS version changes require a restart.

```yaml
server:
  ssl:
    enabled: true
    min_version: TLS1.2
    letsencrypt:
      enabled: true
      email: admin@example.com
      challenge: http-01
      staging: false
      domains: [registry.example.com, images.example.com]
```

## Application identity

| Setting | Default | Purpose |
|---|---:|---|
| `server.branding.title` | `casreg` | Display name used by page titles, headers, email, footer, and API documentation. Store in `yaml.d/branding.yml`. |
| `server.branding.tagline` | empty | Short slogan used in the homepage and metadata. Store in `yaml.d/branding.yml`. |
| `server.branding.description` | empty | Longer SEO and About page description. Store in `yaml.d/branding.yml`. |

```yaml
server:
  branding:
    title: casreg
    tagline: ""
    description: ""
```

The first-run setup wizard lets the operator choose the server timezone. Its
default follows `TZ`, or `America/New_York` when `TZ` is unset or invalid. A
valid signed-in user's timezone preference takes precedence; Tor requests
always display timestamps in UTC. Administrators and visitors without a valid
user timezone preference use the configured server timezone.

## Metrics

Metrics are enabled by default. Each service token is generated independently
and stored with owner-only permissions in `secrets.yml` on first startup.
Tokens are sent only as `Authorization: Bearer ...` headers and are never
accepted from query parameters.

| Setting | Default | Purpose |
|---|---:|---|
| `server.metrics.enabled` / `CASREG_METRICS_ENABLED` | `true` | Mount internal monitoring endpoints. |
| `server.metrics.root.enabled` / `CASREG_METRICS_ROOT_ENABLED` | `true` | Mount `/metrics[/{service}]` aliases. |
| `server.metrics.include_system` / `CASREG_METRICS_INCLUDE_SYSTEM` | `true` | Export system CPU, memory, and configured data-directory disk metrics. |
| `server.metrics.include_runtime` / `CASREG_METRICS_INCLUDE_RUNTIME` | `true` | Export Go runtime and garbage-collection metrics. |
| `server.metrics.auth.allow_unauthenticated` / `CASREG_METRICS_ALLOW_UNAUTHENTICATED` | `false` | Skip bearer-token checks on a firewalled internal network only. |
| `server.metrics.auth.tokens.prometheus` | Generated | Prometheus exposition token in `secrets.yml`. |
| `server.metrics.auth.tokens.grafana` | Generated | Grafana dashboard token in `secrets.yml`. |
| `server.metrics.auth.tokens.loki` | Generated | Loki delivery-status token in `secrets.yml`. |

Prometheus is available at `/server/metrics` and the service-specific aliases;
Grafana JSON is at `/server/metrics/grafana`, and Loki delivery status is at
`/server/metrics/loki`. Metrics endpoints are operational and must remain
firewalled from public networks.

When running as root, the default config directory uses the project identity
from `IDEA.md`: `/etc/{internal_org}/{internal_name}` on Linux and
`/Library/Application Support/{internal_org}/{internal_name}` on macOS. A
non-root process uses `$HOME/.config/{internal_org}/{internal_name}`. Windows
uses `%PROGRAMDATA%/{internal_org}/{internal_name}`.

## Filesystem directories

These path variables are read on every startup and do not belong in `server.yml`.
Command-line flags override environment values, which override platform defaults.

| Variable | Flag | Default |
|---|---|---|
| `CONFIG_DIR` | `--config` | Platform configuration directory |
| `DATA_DIR` | `--data` | Platform data directory |
| `CACHE_DIR` | `--cache` | Platform cache directory |
| `DATABASE_DIR` | — | `{DATA_DIR}/db` |
| `LOG_DIR` | `--log` | Platform log directory |
| `BACKUP_DIR` | `--backup` | Platform backup directory or `{DATA_DIR}/backup` |
| `PID_FILE` | `--pid` | Platform PID file |

The current SQLite initializer stores its single database at
`{DATABASE_DIR}/server.db`. The required separate `users.db` and server/user
table ownership split remain unfinished.

## Database

| Variable | Default |
|---|---:|
| `DATABASE_DRIVER` | First-run input; `sqlite` by default |
| `DATABASE_URL` | Empty; first-run input, stored in `server.yml` or `secrets.yml` when it contains credentials |
| `CASREG_DATABASE_HOST` | empty |
| `CASREG_DATABASE_PORT` | `5432` |
| `CASREG_DATABASE_NAME` | `casreg` |
| `CASREG_DATABASE_USER` | empty |
| `CASREG_DATABASE_PASSWORD` | empty |
| `CASREG_DATABASE_SSL_MODE` | `disable` |
| `CASREG_DATABASE_POOL_SIZE` | `25` |
| `CASREG_DATABASE_MIGRATIONS` | `true` |

`DATABASE_URL` and `DATABASE_DRIVER` are first-run inputs and are persisted;
later environment changes do not replace saved values. Credential-bearing URLs
are stored in `secrets.yml`. PostgreSQL, MySQL/MariaDB, SQL Server, SQLite,
and libSQL URL schemes select the driver. libSQL is supported for a single
instance only; its token is stored separately as `server.database.token` in
`secrets.yml`, and token query parameters are removed from the saved URL. Plain
HTTP libSQL is accepted only for loopback or private-network hosts. libSQL is
not a cluster database. Clustered operation and full application verification
of PostgreSQL, MySQL, and SQL Server remain unfinished.

## Storage

| Variable | Default |
|---|---:|
| `CASREG_STORAGE_BACKEND` | `local` |
| `CASREG_STORAGE_PATH` | `{data_dir}/storage` (Docker: `/data/casreg/storage`) |
| `CASREG_STORAGE_S3_ENDPOINT` | empty |
| `CASREG_STORAGE_S3_BUCKET` | empty |
| `CASREG_STORAGE_S3_REGION` | `us-east-1` |
| `CASREG_STORAGE_S3_ACCESS_KEY` | empty |
| `CASREG_STORAGE_S3_SECRET_KEY` | empty |
| `CASREG_STORAGE_S3_USE_SSL` | `true` |
| `CASREG_STORAGE_NFS_SERVER` | empty |
| `CASREG_STORAGE_NFS_PATH` | empty |

Local and S3-compatible storage are available. Local paths are resolved through
a filesystem root that prevents symlink escapes. S3 requires an existing bucket
and static access credentials. The endpoint may be a bare hostname or an
`http://` or `https://` origin; endpoint paths are not accepted. Credentials
belong in `secrets.yml` or the corresponding environment variables, never in
tracked files.

On Linux, NFS uses an export already mounted at `CASREG_STORAGE_NFS_PATH`; the
server verifies that the mount source matches `CASREG_STORAGE_NFS_SERVER` and
does not mount or modify host filesystems itself. NFS mount verification is
currently unsupported on other operating systems.

```yaml
server:
  storage:
    backend: s3
    s3_endpoint: https://s3.example.net
    s3_bucket: casreg-images
    s3_region: us-east-1
```

Set `CASREG_STORAGE_S3_ACCESS_KEY` and `CASREG_STORAGE_S3_SECRET_KEY` in the
process environment or place their values in the private `secrets.yml` file.

## Security and CORS

| Variable | Default |
|---|---:|
| `CASREG_JWT_EXPIRATION` | `24h` |
| `CASREG_TRUSTED_IPS` | empty list |
| `CASREG_CORS_ALLOWED_ORIGINS` | empty list |
| `CASREG_PASSKEYS_ENABLED` | `true` |

Session signing and CSRF secrets are generated and persisted in the database
during startup. Do not configure or expose raw signing secrets in logs.

Password settings are read from `server.security.password` and can be
overridden with these environment variables:

| Setting | Environment variable | Default |
|---|---|---:|
| `min_length` | `CASREG_PASSWORD_MIN_LENGTH` | `8` |
| `require_uppercase` | `CASREG_PASSWORD_REQUIRE_UPPERCASE` | `false` |
| `require_lowercase` | `CASREG_PASSWORD_REQUIRE_LOWERCASE` | `false` |
| `require_number` | `CASREG_PASSWORD_REQUIRE_NUMBER` | `false` |
| `require_special` | `CASREG_PASSWORD_REQUIRE_SPECIAL` | `false` |
| `max_age_days` | `CASREG_PASSWORD_MAX_AGE_DAYS` | `0` (never expires) |
| `history_count` | `CASREG_PASSWORD_HISTORY_COUNT` | `0` (no history check) |

Enabling HIPAA, SOC 2, or PCI DSS raises the minimum length to at least 12,
requires all four character classes, sets a 90-day maximum age, and retains 12
prior password hashes. Expired or temporary passwords require a change at the
next login. Registration, password reset, activation, and password changes
enforce the configured policy.

## Languages

The server embeds the same six complete locale catalogs as the other
application binaries: English (`en`), Spanish (`es`), French (`fr`), Arabic
(`ar`), German (`de`), and Italian (`it`). The optional server settings are:

```yaml
server:
  i18n:
    default_language: en
    available_languages: [en, es, fr, ar, de, it]
```

`default_language` is used when no request preference matches. The language
resolution order is `?lang=`, the `lang` cookie, the best supported
`Accept-Language` match, `default_language`, then English. A query selection is
saved in the `lang` cookie only when the visitor has accepted preference
cookies. The guest language selector is on `/server/preferences`; its
Automatic option clears the language cookie. Browser clients can load the
embedded catalog from `/locales/{lang}.json`.

## Cookie consent

The public server-rendered HTML pages show a no-JavaScript consent banner until
the browser has a valid `cookie_consent` cookie. A choice is written to the
compliance audit log with the configured policy version. The banner is omitted
from the administration area and the preferences page itself.

```yaml
server:
  privacy:
    data:
      sold: false
    consent:
      show_until_acknowledged: true
      message: "We use essential cookies and optional preferences and analytics cookies."
      message_if_sold: "We may share or sell data as described in our Privacy Policy."
      policy:
        text: "Privacy Policy"
        url: "/server/privacy"
        version: "1"
      buttons:
        decline: "Decline"
        accept: "I Agree"
      show_preferences: true
      preferences_text: "Manage Preferences"
    cookies:
      preferences:
        enabled: true
      analytics:
        enabled: true
```

The `cookies.*.enabled` settings decide whether the category is offered. An
accepted choice only enables categories that are offered. Essential cookies
are always enabled. `data.sold` selects the banner message and controls whether
the preferences page renders its CCPA opt-out. `POST /server/consent` is
CSRF-protected and records the consent choice; the preferences form can save
granular choices alongside local theme and language settings.

## In-App Notifications

Toast placement and dismissal times are configured under
`server.notifications.webui` in `server.yml`:

```yaml
server:
  notifications:
    webui:
      position: top-right
      duration: 3
      warning_duration: 5
```

Positions are `top-right`, `top-left`, `bottom-right`, or `bottom-left`.
Success and info toasts use `duration`; warnings use `warning_duration`. Set a
duration to `0` for manual dismissal. Errors are always dismissed manually.

## SMTP and Redis

SMTP settings use `server.notifications.email.smtp.*` and sender settings use
`server.notifications.email.from.*`. `SMTP_TLS` accepts `auto`, `starttls`,
`tls`, or `none`; `auto` uses implicit TLS on port 465 and STARTTLS on other
ports. The SMTP password belongs in `secrets.yml`.

| Variable | Default |
|---|---:|
| `SMTP_HOST` | empty (autodetect) |
| `SMTP_PORT` | `587` |
| `SMTP_USERNAME` | empty |
| `SMTP_PASSWORD` | empty |
| `SMTP_TLS` | `auto` |
| `SMTP_FROM_NAME` | application title |
| `SMTP_FROM_EMAIL` | `no-reply@{fqdn}` |
| `CASREG_REDIS_ENABLED` | `false` |
| `CASREG_REDIS_HOST` | `localhost` |
| `CASREG_REDIS_PORT` | `6379` |
| `CASREG_REDIS_PASSWORD` | empty |
| `CASREG_REDIS_DATABASE` | `0` |
| `CASREG_REDIS_SSL` | `false` |
| `CASREG_REDIS_POOL_SIZE` | `10` |

`CACHE_URL` seeds `server.cache.url` only on first run. Credential-bearing URLs
are stored in `secrets.yml`; saved cache URLs take precedence over later
environment changes and the separate cache fields.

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
| `CASREG_USERS_ENABLED` | `true` (PART 34 is enabled by IDEA/SPEC) |
| `CASREG_USERS_REGISTRATION_MODE` | `open` (`open` or `private`) |
| `CASREG_USERS_REGISTRATION_REQUIRE_EMAIL_VERIFICATION` | `true`; effective only when SMTP is enabled and delivery succeeds |
| `CASREG_USERS_REGISTRATION_ALLOWED_DOMAINS` | empty list; all domains are allowed |
| `CASREG_USERS_REGISTRATION_BLOCKED_DOMAINS` | empty list |
| `CASREG_EMAIL_VERIFY_TTL` | `48h` |
| `CASREG_PASSWORD_RESET_TTL` | `1h` |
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

When public registration requires email verification, SMTP delivery success is
required before an account remains pending. If SMTP is disabled, misconfigured,
or cannot deliver the message, registration activates the account without email
verification, as required by the current registration policy.

Allowed and blocked registration domains are comma-separated exact domain
matches and are case-insensitive. A blocked domain takes precedence over the
allowlist. These restrictions apply to public self-registration.

## Server update channel

The server reads update settings from `yaml.d/maintenance.yml`:

```yaml
server:
  update:
    branch: stable
    auto_install: false
    defer_days: 0
```

The channel is `stable`, `beta`, or `devel` (`daily`, `rolling`, `dev`, and
`development` are accepted by `--update branch` and stored as `devel`). Use
`casreg --update branch beta` to change it. `defer_days` is limited to 0–365
and filters scheduled stable and beta checks; manual checks and installs bypass
the delay, and the rolling `devel` channel ignores it. The daily `update_check`
task persists successful results. With `auto_install: false` (the default), it
notifies server administrators when a release is available. With
`auto_install: true`, a root-started server on a supported non-Windows platform
stages an eligible release and requests a supervised restart; a non-root server
or Windows service only notifies administrators. Startup verifies and applies
the staged binary and uses a 60-second readiness check with rollback on a later
elevated start if the candidate fails readiness. On Windows, failed service
readiness requires recovery from an elevated administrator prompt outside the
service. Scheduled installation is therefore platform and privilege
dependent; the setting does not elevate a process.

## Startup maintenance retries

The server exposes `server.maintenance.self_healing.retry_interval` and
`server.maintenance.self_healing.max_attempts` in `yaml.d/maintenance.yml`.
The retry interval defaults to `30s`; zero or a negative value is normalized
back to that default. `max_attempts` defaults to `0`, which retries without a
limit; a positive value stops automatic retries after that many failed
attempts. Database initialization and migration failures enter startup
maintenance mode, keep health endpoints available, and retry the saved
connection configuration. The maintenance page reports status and operator
guidance; it does not provide a mode toggle.

## GeoIP policy

GeoIP country and content rules use `server.geoip` and are editable from the
administrator's GeoIP page. Defaults are permissive and no regulatory country
list is bundled.

```yaml
server:
  geoip:
    deny_countries: []
    allow_countries: []
    unknown_behavior: allow
    tor_behavior: allow
    content_restrictions: {}
    presets: {}
```

Country codes are uppercase ISO 3166-1 alpha-2 values. If both country lists
are populated, `allow_countries` takes precedence. `unknown_behavior` and
`tor_behavior` accept `allow` or `block`; lookup and database failures fail
open. IP allowlist entries bypass GeoIP policy. Content restrictions use stable
public resource IDs, with `UNKNOWN` and `TOR` available as explicit keys.
Named presets are operator-defined and are never pre-populated. The GeoIP
update schedule is managed by the scheduler; update attempts can also be
requested from the administrator page or API.

## IP and domain blocklists

Blocklist settings use `server.security.blocklists` in the owning server
configuration area and hot-reload after a valid change.

```yaml
server:
  security:
    blocklists:
      enabled: true
      auto_update: true
      action: reject
      reject_message: ""
      log_blocked: true
      extra_sources: []
```

Each extra source has an immutable lowercase `id`, `type` (`ip` or `domain`),
HTTPS `url`, optional `format` (`auto`, `plain`, `cidr`, or `hosts`), and
`enabled` flag. The built-in FireHOL level 1 IP source is active when the master
feature is enabled and cannot be individually removed. Setting the master
`enabled` value to false disables all sources and removes their status from
health and source listings. The first usable copy is downloaded at startup
and scheduled updates are controlled by `auto_update`; manual updates remain
available. IP sources cannot block loopback, private, link-local, CGNAT, or
trusted proxy ranges. Failed or invalid downloads keep the last known-good
file. GeoIP and blocklist data status is visible on the network administration
pages and in health checks.
