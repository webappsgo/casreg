## Files

`{config_dir}` depends on the operating system and installation account:

| Installation | Directory |
|---|---|
| Linux system | `/etc/webappsgo/casreg/` |
| Linux user | `~/.config/webappsgo/casreg/` |
| FreeBSD/OpenBSD/NetBSD system | `/usr/local/etc/webappsgo/casreg/` |
| BSD user | `~/.config/webappsgo/casreg/` |
| macOS system | `/Library/Application Support/webappsgo/casreg/` |
| macOS user | `~/Library/Application Support/webappsgo/casreg/` |
| Windows system | `%ProgramData%\webappsgo\casreg\` |
| Windows user | `%AppData%\webappsgo\casreg\` |
| Container | `/config/casreg/` |

| File | Purpose |
|---|---|
| `server.yml` | Base configuration, created on first run. |
| `server.d/*.yml` and `server.d/*.yaml` | Optional operator-created overrides. |
| `secrets.yml` | Credentials only. |

Only regular YAML files in `server.d/` count. Names are sorted byte-wise;
hidden files, backups, other extensions, and subdirectories are ignored.
Symlinks are accepted only when their target stays inside `server.d/`.
`server.d/` has mode `0700`; configuration files have mode `0600`. The server
creates no drop-in except generated `server.d/cluster.yml` in Cluster Mode.

## Precedence (lowest to highest)

Built-in defaults → `server.yml` → sorted `server.d/` drop-ins → generated
`server.d/cluster.yml` in Cluster Mode → `secrets.yml` → every-start
environment variables → command-line flags. Maps merge recursively. Lists
replace the lower list except LDAP, OIDC, and SAML providers, which merge by
provider name.

For example, if `server.yml` sets `server.port: 8080`,
`server.d/20-site.yml` sets it to `8443`, and `server.d/90-ops.yml` sets it to
`9443`, the effective value is `9443`.

## Missing, empty and invalid values

Missing and `null` values fall through to the next lower layer. Empty strings,
lists, and maps do too, unless the setting defines an empty value. Here,
`web.cors: ""` disables CORS, an empty `web.security.keyservers` list
publishes nowhere, an empty `server.ssl.letsencrypt.domains` list uses the
resolved FQDN and `DOMAIN` entries, and empty
`server.update.cli_min_version` or `server.update.agent_min_version` enforces
no minimum version.

Wrong types, out-of-range values, failed validation, and duplicate scalar keys
are ignored with one warning naming the file, line, and key; the next lower
value applies. A malformed file contributes no values at startup. On reload,
the last good values remain active. Invalid values do not stop startup, except
for a malformed `server.token` and unusable `server.yml` or `secrets.yml`.

## Where changes are saved

The admin panel, CLI, setup flow, and API write a change to the file that
currently supplies that key. A built-in default is written to `server.yml`;
credentials are written to `secrets.yml`. In Cluster Mode, shared keys are
written to the database. A write changes only that key and preserves the
file's other values, key order, and comments. Files are replaced atomically
with mode `0600`. If the supplying file is read-only, the change is refused
with an error naming that file. Environment- and flag-supplied values are
read-only and show their source.

The server never moves ordinary settings between files. A credential found
outside `secrets.yml` is moved there at startup; this is the only exception.

## Environment variables

Only documented variables are read; there is no generic `CASREG_*` setting
override. Init-only variables are read on the first run only. Later environment
changes do not replace saved values.

### Every start

| Variable | Purpose |
|---|---|
| `NO_COLOR` | Disable ANSI color when non-empty. |
| `TERM` | Terminal type; `dumb` disables ANSI color and emojis. |
| `DOMAIN` | Comma-separated hostnames; first valid name is primary. |
| `PORT` | Listen port or HTTP,HTTPS pair; `--port` takes precedence. |
| `LISTEN` | Listen address; `--address` takes precedence. |
| `MODE` | `production`, `development`, or `debug`. |
| `DEBUG` | A truthy value enables debug mode; `--debug` takes precedence. |
| `PID_FILE` | PID file path; `--pid` takes precedence. |
| `TZ` | Server timezone; default `America/New_York`. |

Directory variables read at every start are `CONFIG_DIR`, `DATA_DIR`,
`LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, and `CACHE_DIR`; flags override them
where a corresponding flag exists.

### Command-scoped variables

| Variable | Read by | Purpose |
|---|---|---|
| `CASREG_BACKUP_PASSWORD` | `--maintenance restore` and `--maintenance backup test` | Archive password. |
| `CASREG_BACKUP_PASSWORD_NEW` | `--maintenance restore` | New password for an encrypted restore. |
| `CASREG_OUTPUT_COLOR` | Server, CLI client, and agent | Color preference for that binary's terminal output. |
| `CASREG_OUTPUT_EMOJI` | Server, CLI client, and agent | Emoji preference for that binary's terminal output. |
| `CASREG_UPDATE_ATTEMPT` | Re-executed update candidate | Internal updater marker; not an operator setting. |

These are the complete command-scoped variables. Output preferences are read
independently by each binary. The update marker is set only by the elevated
updater for its candidate binary. None is written to configuration files.

### Init-only variables (first run only)

| Variable | Setting |
|---|---|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title`, `server.branding.tagline` |
| `DATABASE_DRIVER`, `DATABASE_URL` | `server.database.driver`, `server.database.url` |
| `CACHE_URL` | `server.cache.url` |
| `I2P_ENABLED` | `server.i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | `server.notifications.email.smtp.*` |
| `SMTP_PASSWORD` | `server.notifications.email.smtp.password` in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | `server.notifications.email.from.*` |
| `CLUSTER_API_KEY` | Cluster bootstrap key; read on each start until the node joins, then ignored. |
| `CLUSTER_API_SERVER` | Primary URL for automated join; read on each start until the node joins, then ignored. |

Credential-bearing connection URLs are stored in `secrets.yml`; other seeded
settings go in `server.yml`.

`${NAME}` and `${NAME:-default}` references in string values are expanded from
the environment after file layers are merged and are never written back. An
unset name without a default becomes empty. These references are resolved on
every load, separately from the listed configuration variables.

## Cluster Mode

`server.yml`, hand-written `server.d/` drop-ins, and `secrets.yml` remain
node-local. Shared settings live in the database and are copied to each node's
generated `server.d/cluster.yml`, which overrides local values. A local edit of
a shared key has no effect. When the database is unavailable, the last
generated file supplies shared settings in read-only/degraded mode.

## Upgrading

When `server.d/` is absent and legacy `yaml.d/` exists, startup renames it once.
If both exist, `server.d/` is used and `yaml.d/` is ignored with one warning.
If a read-only configuration mount prevents the rename, `yaml.d/` is read as
`server.d/` with one warning. Legacy keys are renamed in place in their file
after a byte-for-byte `.bak` copy is made beside it.

## Reference

The sections below document settings by area. Restart-required settings are
marked in their section. OIDC, LDAP, and SAML provider settings are described
in [Security](security.md). This project defines no `/.well-known/` settings;
public health toggles are covered in [Metrics](#metrics).

## Server

The server settings below are stored under their canonical `server.*` or `web.*`
paths. Use the layer precedence above; every setting has a built-in default.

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
HTTP and the second is HTTPS. `PORT` and `--port` accept the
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

The FQDN comes from `server.public_origin`, `server.fqdn`, or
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
| `server.branding.title` | `casreg` | Display name used by page titles, headers, email, footer, and API documentation. Store it in the file that supplies the key. |
| `server.branding.tagline` | empty | Short slogan used in the homepage and metadata. Store it in the file that supplies the key. |
| `server.branding.description` | empty | Longer SEO and About page description. Store it in the file that supplies the key. |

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
| `server.metrics.enabled` / `server.metrics.enabled` | `true` | Mount internal monitoring endpoints. |
| `server.metrics.root.enabled` / `server.metrics.root.enabled` | `true` | Mount `/metrics[/{service}]` aliases. |
| `server.metrics.include_system` / `server.metrics.include.system` | `true` | Export system CPU, memory, and configured data-directory disk metrics. |
| `server.metrics.include_runtime` / `server.metrics.include.runtime` | `true` | Export Go runtime and garbage-collection metrics. |
| `server.metrics.auth.allow_unauthenticated` / `server.metrics.allow.unauthenticated` | `false` | Skip bearer-token checks on a firewalled internal network only. |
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
| `server.database.host` | empty |
| `server.database.port` | `5432` |
| `server.database.name` | `casreg` |
| `server.database.user` | empty |
| `server.database.password` | empty |
| `server.database.sslmode` | `disable` |
| `server.database.pool_size` | `25` |
| `server.database.migrations` | `true` |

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
| `server.storage.backend` | `local` |
| `server.storage.path` | `{data_dir}/storage` (Docker: `/data/casreg/storage`) |
| `server.storage.s3.endpoint` | empty |
| `server.storage.s3.bucket` | empty |
| `server.storage.s3.region` | `us-east-1` |
| `server.storage.s3_access_key` | empty |
| `server.storage.s3_secret_key` | empty |
| `server.storage.s3_use_ssl` | `true` |
| `server.storage.nfs.server` | empty |
| `server.storage.nfs.path` | empty |

Local and S3-compatible storage are available. Local paths are resolved through
a filesystem root that prevents symlink escapes. S3 requires an existing bucket
and static access credentials. The endpoint may be a bare hostname or an
`http://` or `https://` origin; endpoint paths are not accepted. Credentials
belong in `secrets.yml`, never in tracked files.

On Linux, NFS uses an export already mounted at `server.storage.nfs.path`; the
server verifies that the mount source matches `server.storage.nfs.server` and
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

Store S3 access credentials in the private `secrets.yml` file.

## Security and CORS

| Variable | Default |
|---|---:|
| `server.security.jwt_expiration` | `24h` |
| `server.security.trusted_ips` | empty list |
| `web.cors` | `*` (DOMAIN and trusted proxy hosts narrow the default) |
| `server.security.passkeys.enabled` | `true` |

Session signing and CSRF secrets are generated and persisted in the database
during startup. Do not configure or expose raw signing secrets in logs.

Password settings are read from `server.security.password` and can be changed in the file that supplies each key:

| Setting | Default |
|---|---:|
| `server.security.password.min_length` | `8` |
| `server.security.password.require_uppercase` | `false` |
| `server.security.password.require_lowercase` | `false` |
| `server.security.password.require_number` | `false` |
| `server.security.password.require_special` | `false` |
| `server.security.password.max_age_days` | `0` (never expires) |
| `server.security.password.history_count` | `0` (no history check) |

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
| `server.cache.enabled` | `false` |
| `server.cache.host` | `localhost` |
| `server.cache.port` | `6379` |
| `server.cache.password` | empty |
| `server.cache.database` | `0` |
| `server.cache.ssl` | `false` |
| `server.cache.pool.size` | `10` |

`CACHE_URL` seeds `server.cache.url` only on first run. Credential-bearing URLs
are stored in `secrets.yml`; saved cache URLs take precedence over later
environment changes do not replace the saved URL or override its fields.

Enabling a setting does not guarantee its associated integration is complete.

## Feature flags, rate limits, quotas

| Variable | Default |
|---|---:|
| `features.search_enabled` | `true` |
| `features.quotas_enabled` | `true` |
| `features.notifications_enabled` | `true` |
| `features.scanning_enabled` | `true` |
| `features.signature_verification` | `true` |
| `features.allow_public_registries` | `true` |
| `features.allow_guest_access` | `true` |
| `server.users.enabled` | `true` (PART 34 is enabled by IDEA/SPEC) |
| `server.users.registration.mode` | `open` (`open` or `private`) |
| `server.users.registration.require_email_verification` | `true`; effective only when SMTP is enabled and delivery succeeds |
| `server.users.registration.allowed_domains` | empty list; all domains are allowed |
| `server.users.registration.blocked_domains` | empty list |
| `server.auth.email_verify_ttl` | `48h` |
| `server.auth.password_reset_ttl` | `1h` |
| `server.rate_limit.enabled` | `true` |
| `server.rate_limit.requests` | `1000` |
| `server.rate_limit.window` | `1h` |
| `server.rate_limit.anonymous` | `100` |
| `server.quota.default_user_quota` | `0` (unlimited) |
| `server.quota.default_org_quota` | `0` (unlimited) |
| `server.quota.default_repo_quota` | `0` (unlimited) |
| `server.quota.grace_period` | `24h` |
| `server.quota.cleanup_interval` | `1h` |

Some flags describe planned or partial functions; see [current limits](index.md#current-implementation-limits).

When public registration requires email verification, SMTP delivery success is
required before an account remains pending. If SMTP is disabled, misconfigured,
or cannot deliver the message, registration activates the account without email
verification, as required by the current registration policy.

Allowed and blocked registration domains are comma-separated exact domain
matches and are case-insensitive. A blocked domain takes precedence over the
allowlist. These restrictions apply to public self-registration.

## Server update channel

The server reads update settings from the effective `server.update.*` values:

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
`server.maintenance.self_healing.max_attempts` in the file that supplies the setting.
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
