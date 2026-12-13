# Configuration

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

Only files named `*.yml` or `*.yaml` in `server.d/` count. Names are sorted
byte-wise; hidden files, backups (`*.bak`, `*~`, `*.orig`), other extensions,
and subdirectories are ignored. `server.d/` and individual drop-ins may be
symlinks to paths outside the configuration directory; a linked drop-in is
read through the link but treated as read-only. The server never replaces a
symlink with a regular file or directory. It enforces mode `0700` on the
directory and `0600` on configuration files. A safe file that cannot be
changed is used with one warning; a group- or world-writable file that cannot
be secured is refused. The server creates no drop-in except generated
`server.d/cluster.yml` in Cluster Mode.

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
lists, and maps do too, unless the setting defines an empty value. The
project-specific empty-value behavior is:

| Setting | Meaning when empty |
|---|---|
| `web.cors` | An empty string disables CORS. |
| `web.security.keyservers` | An empty list publishes to no keyservers. |
| `server.ssl.letsencrypt.domains` | An empty list uses the resolved FQDN and `DOMAIN` entries. |
| `server.update.cli_min_version`, `server.update.agent_min_version` | No minimum version is enforced; `agent_min_version` must also be empty on the `devel` channel. |
| `server.contact.admin.email` | Startup warns; on first install it is populated from the first server administrator's profile email when available. |
| `server.contact.security.email` | Internal delivery falls back to the admin contact; public security pages omit the `mailto:` address rather than publish the admin address. |
| `server.contact.abuse.email` | Delivery falls back to general, then admin; the public form shows the general address when set, otherwise only the form. |
| `server.contact.general.email` | Delivery falls back to the admin contact. |
| `server.contact.dpo.email` | The public DPO page falls back to the general contact and never shows the admin address; privacy delivery falls back through general to admin. |
| `server.branding.logo`, `server.branding.favicon`, `server.seo.og_image` | The embedded default image is used. |
| `server.seo.canonical` | Canonical URLs use the request origin. |
| `server.seo.opengraph.site_name` | The branding title is used. |
| `server.users.registration.allowed_domains` | All email domains are allowed. |
| `server.notifications.email.smtp.host` | SMTP autodetection is enabled. |
| `server.tor.binary` | The Tor executable is discovered automatically. |
| `server.tor.contact_email` | No clearnet contact email is shown on Tor responses. |

Wrong types, out-of-range values, failed validation, and duplicate scalar keys
are ignored with one warning naming the file, line, and key; the next lower
value applies. A file value shadowed by an every-start environment variable or
a command-line flag is not validated until that override is removed. A malformed
file contributes no values at startup; on reload, its last good values remain
active. Invalid settings do not stop startup. A malformed `server.token` is
preserved; operator-token authentication fails closed, health is degraded with
`server_token_invalid`, and a redacted configuration error is logged. Removing
only that key from `secrets.yml` lets startup generate a replacement. Unusable
permissions on `server.yml` or
`secrets.yml` also stop startup; a drop-in that cannot be secured is ignored.
A rejected database URL starts in maintenance mode.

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
| `NO_COLOR` | Disable ANSI color and emojis when non-empty; no setting or flag overrides it. |
| `TERM` | Terminal type; `dumb` disables ANSI color and emojis. |
| `DOMAIN` | Comma-separated hostnames; entries are normalized to bare, lowercase hosts, duplicates collapse, and the first valid name is primary. A supplied HTTP(S) scheme, path, query, fragment, port, or trailing dot is removed; only HTTP(S) schemes are accepted and do not set the URL scheme. Production requires a public ICANN hostname; development also permits dotted internal names, `localhost`, and the exact project name. IP and overlay addresses are not `DOMAIN` entries. |
| `HOSTNAME` | Operating-system or container hostname fallback after `os.Hostname()`; not stored as a setting. |
| `PORT` | Listen port or HTTP,HTTPS pair; `--port` takes precedence. |
| `LISTEN` | Listen address; `--address` takes precedence. |
| `MODE` | `production`, `development`, or `debug`. |
| `DEBUG` | A truthy value enables debug mode; `--debug` takes precedence. |
| `PID_FILE` | PID file path; `--pid` takes precedence. |
| `TZ` | Server timezone; default `America/New_York`. |

Directory variables read at every start are `CONFIG_DIR`, `DATA_DIR`,
`LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, and `CACHE_DIR`; flags override them
where a corresponding flag exists.

The standard Docker entrypoint defaults `DATA_DIR` to `/data/casreg`,
`CACHE_DIR` to `/data/casreg/cache`, `LOG_DIR` to `/data/log/casreg`,
`DATABASE_DIR` to `/data/db/sqlite`, and `BACKUP_DIR` to
`/data/backups/casreg`. The all-in-one entrypoint uses the same data, cache,
log, and backup paths, defaults `CONFIG_DIR` to `/config/casreg`, and stores
its PostgreSQL data in `/data/db/postgres`; it sets `DATABASE_URL` to use that
database rather than SQLite. Each value can be overridden in the container
environment.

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
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Separate database fields when `DATABASE_URL` is unset. `DATABASE_DRIVER` is a deprecated alias for `DB_TYPE`; `DB_TYPE` wins if both differ. |
| `DATABASE_URL` | `server.database.url` |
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

`server.yml` and hand-written `server.d/` drop-ins remain node-local. Shared
settings live in the database and are copied to each node's generated
`server.d/cluster.yml`, which overrides local values. A local edit of a shared
configuration key has no effect. Secrets are also shared: `srv_secrets` stores
encrypted values, and each node writes its local `secrets.yml` from those
values. A hand edit to one node's `secrets.yml` is synchronized to the cluster.
When the database is unavailable, the last generated configuration file
supplies shared settings in read-only/degraded mode.

## Upgrading

If legacy `server.yaml` exists, startup migrates it to `server.yml`. When
`server.d/` is absent and legacy `yaml.d/` exists, startup renames it once.
If both exist, `server.d/` is used and `yaml.d/` is ignored with one warning.
If a read-only configuration mount prevents the directory rename, `yaml.d/` is
read as `server.d/` with one warning. Legacy keys are renamed in place in the
file where they are found, after a byte-for-byte `.bak` copy is made beside it;
keys the migration table does not list are not silently deleted.

## Reference

The sections below document settings by area. Restart-required settings are
marked in their section. OIDC, LDAP, and SAML provider settings are described
in the provider reference in this document. This project defines no
`/.well-known/` settings; public health toggles are covered by
`server.healthz.root.enabled` above and the metrics settings below.

## Server

The server settings below are stored under their canonical `server.*` or `web.*`
paths. Use the layer precedence above; every setting has a built-in default.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.port` | Integer or string port pair | Random available port in `64000–64999` | Yes | HTTP port, or quoted `HTTP,HTTPS` pair. |
| `server.address` | String | `[::]` (IPv4 fallback when unavailable) | Yes | Local address bound by the listeners. |
| `server.fqdn` | String | Detected host name | No | Host name recorded at first run for operator reference; it is not a URL source. |
| `server.public_origin` | URL string | Empty | No | Sets the scheme for URLs resolved without a request and provides a fixed account-activation origin. Startup URL hosts come from `DOMAIN` or the machine hostname/address fallback; learned proxy hosts are request-time only, while their trusted scheme may be reused at startup. It must be an absolute origin without a path, query, fragment, or user information, and its host must pass the same production/development hostname rules as `DOMAIN`; loopback, private, and node-interface IP literals are allowed. Clearnet origins require HTTPS; HTTP is allowed for loopback, private, and overlay hosts. Set it in this file or the URL Detection page; there is no environment variable. |
| `server.url_detection.learning` | Boolean | `true` | No | Learn domain patterns from trusted-proxy requests. |
| `server.url_detection.min_samples` | Integer | `3` | No | Trusted-proxy requests per host required within `sample_window` before the learned host is persisted and used by CORS and wildcard inference. Explicit `DOMAIN` entries are not sampled. |
| `server.url_detection.sample_window` | Duration | `5m` | No | Rolling process-local window for host qualification; pending samples reset at restart, while qualified hosts persist. |
| `server.url_detection.log_changes` | Boolean | `true` | No | Log detected domain changes. |
| `server.url_detection.live_reload` | Boolean | `true` | No | Apply detected settings without restarting. |
| `server.mode` | String | `production` | No | Runtime mode: `production`, `development`, or `debug`. |
| `server.api_version` | String | `v1` | No | Version segment for API routes. |
| `server.admin_path` | String | `administration` | Graceful reload | Final path component for server-admin routes. |
| `server.baseurl` | String | `/` | No | URL path prefix for reverse-proxy subpath deployments. |
| `server.pidfile` | Boolean | `true` | Yes | Enables PID file creation and checking outside containers and Windows. |
| `server.daemonize` | Boolean | `false` | Yes | Starts as a background daemon when requested. |
| `server.output.color` | `auto` or any truthy/falsey value | `auto` | No | ANSI preference for server command output; only applies to a TTY. Non-empty `NO_COLOR` always disables it; otherwise `TERM=dumb` blocks configured color except for CLI `--color=on`. |
| `server.output.emoji` | Boolean | Automatic | No | Emoji preference for server command output; only applies to a non-dumb TTY when `NO_COLOR` is unset or empty. |
| `server.healthz.root.enabled` | Boolean | `false` | No | Mounts `/healthz` as an alias of `/server/healthz`. |
| `server.trusted_proxies.additional` | String list | Empty | No | Trusted proxy IPs/CIDRs whose forwarded headers may be used. |
| `server.trusted_proxies.client_ip_header` | String | `auto` | No | Trusted-proxy client IP header selection. |
| `server.limits.max_body_size` | Size | `10MB` | No | Maximum accepted HTTP request body size. |
| `server.limits.max_active_requests` | Integer requests | `max(32, min(4096, logical CPUs × 64))` | No | Maximum concurrent HTTP requests; omit to use the CPU-based default. |
| `server.limits.read_timeout` | Duration | `30s` | Graceful reload | HTTP request read timeout. |
| `server.limits.write_timeout` | Duration | `30s` | Graceful reload | HTTP response write timeout. |
| `server.limits.idle_timeout` | Duration | `120s` | Graceful reload | Maximum idle keep-alive interval. |
| `server.ssl.enabled` | Boolean | `false` | Yes | Enables HTTPS on the configured listener. |
| `server.ssl.cert` | File path | Empty | Yes | Explicit TLS certificate path; otherwise automatic lookup is used. |
| `server.ssl.key` | File path | Empty | Yes | Explicit TLS private-key path; otherwise automatic lookup is used. |
| `server.ssl.min_version` | String | `TLS1.2` | Yes | Minimum TLS protocol version. |
| `server.ssl.letsencrypt.enabled` | Boolean | `false` | No | Enables application-managed certificate issuance and renewal. |
| `server.ssl.letsencrypt.email` | String | Empty | No | ACME account contact email. |
| `server.ssl.letsencrypt.challenge` | String | `http-01` | No | ACME challenge type. |
| `server.ssl.letsencrypt.staging` | Boolean | `false` | No | Uses the ACME staging service. |
| `server.ssl.letsencrypt.domains` | String list | Empty | No | Certificate names; empty uses resolved FQDN and `DOMAIN` names. |
| `server.ssl.letsencrypt.dns_provider` | String | Empty | No | lego provider ID for DNS-01 validation. |
| `server.ssl.letsencrypt.dns_credentials` | String map | Empty | No | Provider environment values, encrypted at rest in `secrets.yml`. |

`DOMAIN` is a comma-separated list of hostnames; entries are normalized before
validation, and the first valid entry is the fallback host. In production,
entries must have a public ICANN suffix; private-use names, single-label hosts,
and IP addresses are rejected with a warning. Development mode permits dotted
internal names, `localhost`, and the exact project name. Tor and I2P addresses
are managed by their respective services and must not be put in `DOMAIN`.
For each request, host and scheme headers are honored
only when the immediate peer is a configured trusted proxy. The resolver checks
`X-Forwarded-Host`, `X-Real-Host`, and `X-Original-Host`, then the request host
(restricted to `DOMAIN` when the list is set), then `DOMAIN`, `os.Hostname()`,
`HOSTNAME`, and cached public IP addresses. `server.fqdn` is recorded for
operator reference and does not participate in URL resolution. Scheme uses
`X-Forwarded-Proto`,
`X-Forwarded-Ssl`, and `X-Url-Scheme` before the connection scheme. A configured
forwarded port overrides the host port, and default ports are omitted. When no
safe host resolves, generated absolute URLs are empty. Without a request, the
scheme comes from `server.public_origin`, an HTTPS listener, the last trusted
proxy scheme, then HTTP. Onion/I2P request-origin selection and the exposed
address entries on discovery are implemented.
An unset `web.cors` or `*` permits all origins without credentials; `DOMAIN`
and learned hosts do not narrow that default. An empty value disables CORS.
Any other value creates an additive allow-list: configured origins, every
`DOMAIN` hostname as an HTTPS origin, and qualified trusted-proxy origins.
The `fqdn` keyword adds the resolved request origin, and `remote` names the
learned trusted-proxy origins. Matching origins in list mode receive
credentials. The startup banner reports the resolved documentation and setup
URLs.

Public IP discovery runs at startup and every 12 hours. It queries, in order,
`ifcfg.us`, `ifconfig.co`, `ifconfig.me`, `api.ipify.org`, `icanhazip.com`,
and `checkip.amazonaws.com` over plain HTTP, separately over IPv4 and IPv6.
Only HTTP 200 responses containing a bare IP address are accepted. If no
service answers over IPv6, the first global unicast IPv6 interface address is
used; IPv4 interface addresses are not used as a fallback.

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

The certificate hostname must match the resolved FQDN. `server.public_origin`
is reserved for account activation links, and `server.fqdn` is not a URL source.
TLS defaults to version 1.2;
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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.branding.title` | String | `casreg` | No | Display name used by page titles, headers, email, footer, and API documentation. |
| `server.branding.tagline` | String | Empty | No | Short slogan used on the homepage and in metadata. |
| `server.branding.description` | String | Empty | No | Longer SEO and About page description. |
| `server.branding.logo` | String/file reference | Empty | No | Logo asset used by branded server pages. |
| `server.branding.favicon` | String/file reference | Empty | No | Favicon asset used by the server and browser. |
| `server.branding.content.footer` | Localized HTML map | Empty | No | Sanitized custom block above the built-in footer, rendered only for nonblank content; supports the footer variables defined in AI.md. |
| `server.branding.content.about` | Localized content map | Built-in About text | No | Custom About page content. |
| `server.branding.content.privacy` | Localized content map | Built-in privacy text | No | Custom privacy page content. |
| `server.branding.content.terms` | Localized content map | Built-in terms text | No | Custom terms page content. |
| `web.ui.theme` | Enum string | `dark` | No | Default theme: `dark`, `light`, or `auto`. |
| `web.ui.accent` | Hex color | Empty | No | Accent color; empty uses the built-in palette. |

The footer body is HTML with a 256 KiB limit. A localized body map selects the
resolved request language, then `default`; a plain string is used for every
language. The body is sanitized before rendering and appears above the
always-present built-in footer. Empty bodies render no custom block. Footer
placeholders include `{current_year}`, `{project_name}`, `{project_org}`,
`{project_version}`, `{build_datetime}`, `{onion_address}`, and
`{i2p_address}`.

```yaml
server:
  branding:
    title: casreg
    tagline: ""
    description: ""
```

The first-run setup wizard displays the server timezone read-only. Set `TZ` in
the service or container environment to change it; the default is
`America/New_York` when `TZ` is unset or invalid. Setup never stores a server
timezone setting. A valid signed-in user's timezone preference takes
precedence; Tor requests always display timestamps in UTC. Administrators and
visitors without a valid user timezone preference use the process timezone.

## Metrics

Metrics are enabled by default. Each service token is generated independently
and stored with owner-only permissions in `secrets.yml` on first startup.
Tokens are sent only as `Authorization: Bearer ...` headers and are never
accepted from query parameters.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.metrics.enabled` | Boolean | `true` | No | Mount internal monitoring endpoints. |
| `server.metrics.root.enabled` | Boolean | `true` | No | Mount `/metrics[/{service}]` aliases. |
| `server.metrics.include_system` | Boolean | `true` | No | Export system CPU, memory, and data-directory disk metrics. |
| `server.metrics.include_runtime` | Boolean | `true` | No | Export Go runtime and garbage-collection metrics. |
| `server.metrics.auth.allow_unauthenticated` | Boolean | `false` | No | Skip bearer-token checks; use only on a firewalled internal network. |
| `server.metrics.auth.tokens.prometheus` | String | Generated | No | Prometheus exposition token in `secrets.yml`. |
| `server.metrics.auth.tokens.grafana` | String | Generated | No | Grafana dashboard token in `secrets.yml`. |
| `server.metrics.auth.tokens.loki` | String | Generated | No | Loki delivery-status token in `secrets.yml`. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.database.driver` | String | `sqlite` | Yes | Database driver selected for the server. |
| `server.database.url` | URL string | Empty | Yes | Full connection URL; saved in `secrets.yml` when credential-bearing. |
| `server.database.host` | String | Empty | Yes | Database host when no URL is configured. |
| `server.database.port` | Integer | `5432` | Yes | Database port when no URL is configured. |
| `server.database.name` | String | `casreg` | Yes | Database name. |
| `server.database.user` | String | Empty | Yes | Database username. |
| `server.database.password` | Secret string | Empty | Yes | Database password, stored in `secrets.yml`. |
| `server.database.token` | Secret string | Empty | Yes | libSQL authentication token, stored in `secrets.yml`. |
| `server.database.sslmode` | String | `disable` | Yes | PostgreSQL-compatible TLS mode. |
| `server.database.ssl_ca` | File path | Empty | Yes | Database TLS CA certificate. |
| `server.database.ssl_cert` | File path | Empty | Yes | Database client certificate. |
| `server.database.ssl_key` | File path | Empty | Yes | Database client private key. |
| `server.database.pool_size` | Integer | `25` | Yes | Maximum database connection pool size. |
| `server.database.migrations` | Boolean | `true` | Yes | Applies pending database schema migrations at startup. |

For SQLite, `server.database.url` accepts a filesystem path or a `file:` URL.
The path is resolved to one absolute filename before the driver opens it;
relative paths are resolved under `{DATABASE_DIR}` and percent-escapes in file
URLs are decoded. SQLite file URLs with query parameters or fragments are
rejected because connection pragmas and transaction behavior are controlled by
the application.

`DATABASE_URL` and `DATABASE_DRIVER` are first-run inputs and are persisted;
later environment changes do not replace saved values. Credential-bearing URLs
are stored in `secrets.yml`. PostgreSQL, MySQL/MariaDB, SQL Server, SQLite,
and libSQL URL schemes select the driver. libSQL is supported for a single
instance only; its token is stored separately as `server.database.token` in
`secrets.yml`, and token query parameters are removed from the saved URL. Plain
HTTP libSQL is accepted only for loopback or private-network hosts. libSQL is
not a cluster database. Clustered operation and full application verification
of PostgreSQL, MySQL, and SQL Server remain unfinished.

Remote migrations use 64-bit `BIGINT` columns for integer and Unix-second
values. Timestamp columns use PostgreSQL `TIMESTAMPTZ`, MySQL/MariaDB `DATETIME`,
and SQL Server `DATETIME2`; MySQL `TIMESTAMP` is not used because it ends in
2038. MySQL 8.0.28+ and MariaDB 11.5+ support `UNIX_TIMESTAMP()` values beyond
2038; on older releases the application supplies the current time.

## Storage

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.storage.backend` | String | `local` | No | Blob backend: `local`, `s3`, or `nfs`. |
| `server.storage.path` | File path | `{data_dir}/storage` | No | Root directory for local blob storage. |
| `server.storage.s3_endpoint` | URL or hostname | Empty | No | S3-compatible service endpoint. |
| `server.storage.s3_bucket` | String | Empty | No | Existing S3 bucket name. |
| `server.storage.s3_region` | String | `us-east-1` | No | S3 signing region. |
| `server.storage.s3_access_key` | Secret string | Empty | No | S3 access key, stored in `secrets.yml`. |
| `server.storage.s3_secret_key` | Secret string | Empty | No | S3 secret key, stored in `secrets.yml`. |
| `server.storage.s3_use_ssl` | Boolean | `true` | No | Uses HTTPS for the S3 endpoint. |
| `server.storage.nfs_server` | String | Empty | No | Expected NFS mount source. |
| `server.storage.nfs_path` | File path | Empty | No | Existing NFS mount path used for blobs. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.security.jwt_expiration` | Duration | `24h` | No | Expiry for signed API tokens. |
| `server.security.trusted_ips` | IP/CIDR list | Empty | No | Trusted source ranges; also populated from trusted proxies. |
| `web.cors` | String | `*` | No | CORS policy: `*` allows all without credentials; empty disables CORS; otherwise the allow-list adds configured origins, `DOMAIN` entries and learned trusted-proxy origins. `fqdn` and `remote` are optional list keywords. |
| `server.security.passkeys_enabled` | Boolean | `true` | No | Enables WebAuthn passkey authentication. |

Session signing and CSRF secrets are generated and persisted in the database
during startup. Do not configure or expose raw signing secrets in logs.

Password settings are read from `server.security.password` and can be changed in the file that supplies each key:

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.security.password.min_length` | Integer | `8` | No | Minimum account password length. |
| `server.security.password.require_uppercase` | Boolean | `false` | No | Requires an uppercase character. |
| `server.security.password.require_lowercase` | Boolean | `false` | No | Requires a lowercase character. |
| `server.security.password.require_number` | Boolean | `false` | No | Requires a number. |
| `server.security.password.require_special` | Boolean | `false` | No | Requires a special character. |
| `server.security.password.max_age_days` | Integer days | `0` | No | Maximum password age; zero disables expiry. |
| `server.security.password.history_count` | Integer | `0` | No | Number of prior password hashes rejected on change. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.i18n.default_language` | Language code | `en` | No | Fallback locale when request preferences do not match. |
| `server.i18n.available_languages` | Language-code list | All embedded locales | No | Locale catalogs available to the server. |

`default_language` is used when no request preference matches. The language
resolution order is `?lang=`, the `lang` cookie, the best supported
`Accept-Language` match, `default_language`, then English. A query selection is
saved in the `lang` cookie only when the visitor has accepted preference
cookies. The guest language selector is on `/server/preferences`; its
Automatic option clears the language cookie. The server renders translated
strings into HTML and the `data-*` attributes used by progressive enhancements;
locale catalogs are not exposed through an HTTP route.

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.privacy.data.sold` | Boolean | `false` | No | Selects the data-sale consent message and opt-out control. |
| `server.privacy.data.stored_on_server` | Boolean | `true` | No | States that service data is stored on this server. |
| `server.privacy.data.sharing` | List of sharing conditions | Three built-in cases | No | Discloses when data may be shared. |
| `server.privacy.data.sharing[].condition` | String | `analytics`, `email`, `user_initiated` | No | Names a sharing condition. |
| `server.privacy.data.sharing[].when` | String | Tracking consent, SMTP sending, or user-initiated sharing | No | Describes when the listed data is shared. |
| `server.privacy.data.sharing[].data` | String | Page/browser/country data, email/message, or user-selected content | No | Describes the data shared under this condition. |
| `server.privacy.retention.period` | String | Account-active and 30-day deletion statement; analytics up to 12 months | No | Retention period displayed on the privacy page. |
| `server.privacy.retention.export_available` | Boolean | `true` | No | States whether account data export is available. |
| `server.privacy.retention.deletion_available` | Boolean | `true` | No | States whether account deletion is available. |
| `server.privacy.consent.show_until_acknowledged` | Boolean | `true` | No | Shows the banner until a choice is saved. |
| `server.privacy.consent.message` | String | Localized fallback | No | Consent banner text when `data.sold` is false. |
| `server.privacy.consent.message_if_sold` | String | Localized fallback | No | Consent banner text when `data.sold` is true. |
| `server.privacy.consent.policy.text` | String | Localized fallback | No | Consent policy link label. |
| `server.privacy.consent.policy.url` | URL/path | `/server/privacy` | No | Consent policy destination. |
| `server.privacy.consent.policy.version` | String | `1` | No | Policy revision recorded with consent. |
| `server.privacy.consent.buttons.decline` | String | Localized fallback | No | Decline button label. |
| `server.privacy.consent.buttons.accept` | String | Localized fallback | No | Accept button label. |
| `server.privacy.consent.show_preferences` | Boolean | `true` | No | Offers granular preference choices. |
| `server.privacy.consent.preferences_text` | String | Localized fallback | No | Preference control label. |
| `server.privacy.cookies.preferences.enabled` | Boolean | `true` | No | Offers preference cookies. |
| `server.privacy.cookies.preferences.description` | String | Built-in description: remembers theme, language, and UI preferences | No | Explains preference cookies on the privacy page. |
| `server.privacy.cookies.analytics.enabled` | Boolean | `true` | No | Offers analytics cookies. |
| `server.privacy.cookies.analytics.description` | String | Built-in analytics description | No | Explains analytics cookies. |
| `server.privacy.cookies.analytics.description_suffix_not_sold` | String | `Analytics data is anonymized and never sold.` | No | Appended when data is not sold. |
| `server.privacy.cookies.analytics.description_suffix_sold` | String | `Analytics data may be shared with third parties.` | No | Appended when data may be sold. |
| `server.privacy.cookies.essential.enabled` | Boolean | Always `true` | No | Essential cookies cannot be disabled. |
| `server.privacy.cookies.essential.description` | String | Built-in essential-cookie description | No | Explains session management, CSRF, and authentication cookies. |
| `server.privacy.third_party.services` | Service list | Empty | No | Lists third-party services; enabled integrations may add entries automatically. |
| `server.privacy.third_party.services[].name` | String | Required | No | Service display name. |
| `server.privacy.third_party.services[].purpose` | String | Required | No | Service purpose. |
| `server.privacy.third_party.services[].data_sent` | String | Required | No | Data disclosed to the service. |
| `server.privacy.third_party.services[].policy_url` | HTTPS URL | Required | No | Service privacy policy. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.notifications.webui.position` | Enum string | `top-right` | No | Toast position: top/bottom and left/right. |
| `server.notifications.webui.duration` | Integer seconds | `3` | No | Success/info toast lifetime; zero requires manual dismissal. |
| `server.notifications.webui.warning_duration` | Integer seconds | `5` | No | Warning toast lifetime; zero requires manual dismissal. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.notifications.email.smtp.host` | Host string | Empty | No | SMTP server; empty enables autodetection. |
| `server.notifications.email.smtp.port` | Integer | `587` | No | SMTP server port. |
| `server.notifications.email.smtp.username` | String | Empty | No | SMTP authentication username. |
| `server.notifications.email.smtp.password` | Secret string | Empty | No | SMTP password in `secrets.yml`. |
| `server.notifications.email.smtp.tls` | Enum string | `auto` | No | TLS mode: `auto`, `starttls`, `tls`, or `none`. |
| `server.notifications.email.from.name` | String | Application title | No | Sender display name. |
| `server.notifications.email.from.email` | Email address | `no-reply@{fqdn}` | No | Sender address. |

Cache settings are under `server.cache`. The default `memory` cache supports a
single instance; Cluster and Mixed Mode require Valkey or Redis. Set `url` to
use a connection string, or use the individual connection fields. When `url`
is set, the individual host, port, and password fields are ignored. Supported
schemes include `redis://`, `rediss://`, `valkey://`, `valkeys://`, and
`unix:///absolute/socket/path`. A Unix socket supplied through
`CACHE_HOST` is saved as `server.cache.host`, not `server.cache.url`; the
separate username, password, and database fields still apply, while the port
is unused. A Unix socket supplied as `server.cache.url` may include a database
and optional password in the URL, but cannot use TLS.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.cache.type` | String | `memory` | No | Cache backend: `none`, `memory`, `valkey`, or `redis`. |
| `server.cache.url` | URL string | Empty | No | Connection URL; overrides host, port, and password. |
| `server.cache.host` | String | `localhost` | No | Cache host when URL is empty; may be an absolute `unix:///` socket path. |
| `server.cache.port` | Integer | `6379` | No | Cache port when URL is empty. |
| `server.cache.username` | String | Empty | No | Cache ACL username. |
| `server.cache.password` | Secret string | Empty | No | Cache password, stored in `secrets.yml`. |
| `server.cache.db` | Integer | `0` | No | Redis logical database. |
| `server.cache.tls` | Boolean | `false` | No | Enables TLS for the cache connection. |
| `server.cache.tls_skip_verify` | Boolean | `true` | No | Allows certificates that fail verification; setting `tls_ca` opts into certificate and hostname verification. |
| `server.cache.tls_ca` | File name | Empty | No | Private CA file under `{config_dir}/ssl/`. |
| `server.cache.tls_cert` | File name | Empty | No | Client certificate under `{config_dir}/ssl/`. |
| `server.cache.tls_key` | File name | Empty | No | Client private key under `{config_dir}/ssl/`. |
| `server.cache.pool_size` | Integer | `10` | No | Maximum cache connection pool size. |
| `server.cache.min_idle` | Integer | `2` | No | Minimum idle cache connections. |
| `server.cache.timeout` | Duration | `5s` | No | Cache operation timeout. |
| `server.cache.prefix` | String | `{project_name}:` | No | Prefix for cache keys. |
| `server.cache.ttl` | Duration | `1h` | No | Default cache entry lifetime. |
| `server.cache.cluster` | Boolean | `false` | No | Enables Redis Cluster mode. |
| `server.cache.cluster_nodes` | String list | Empty | No | Redis Cluster node addresses. |

`CACHE_URL` seeds `server.cache.url` only on first run. Credential-bearing URLs
are stored in `secrets.yml`; saved cache URLs take precedence over later
environment changes do not replace the saved URL or override its fields.

Enabling a setting does not guarantee its associated integration is complete.

## Feature flags, rate limits, quotas

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `features.search_enabled` | Boolean | `true` | No | Enables image and repository search. |
| `features.quotas_enabled` | Boolean | `true` | No | Enables quota enforcement. |
| `features.notifications_enabled` | Boolean | `true` | No | Enables application notifications. |
| `features.scanning_enabled` | Boolean | `true` | No | Enables configured image scanning. |
| `features.signature_verification` | Boolean | `true` | No | Enables image signature verification. |
| `features.allow_public_registries` | Boolean | `true` | No | Allows public registry visibility. |
| `features.allow_guest_access` | Boolean | `true` | No | Allows supported guest actions. |
| `server.users.enabled` | Boolean | `true` | No | Enables user accounts. |
| `server.users.registration.mode` | String | `open` | No | Registration policy: `open` or `private`. |
| `server.users.registration.require_email_verification` | Boolean | `true` | No | Requires verification when SMTP delivery is available. |
| `server.users.registration.allowed_domains` | String list | Empty | No | Exact email domains allowed for registration; empty allows all. |
| `server.users.registration.blocked_domains` | String list | Empty | No | Exact email domains denied for registration. |
| `server.auth.email_verify_ttl` | Duration | `48h` | No | Lifetime of an email-verification token. |
| `server.auth.password_reset_ttl` | Duration | `1h` | No | Lifetime of a password-reset token. |
| `server.quota.default_user_quota` | Integer bytes | `0` | No | Default user storage quota; zero is unlimited. |
| `server.quota.default_org_quota` | Integer bytes | `0` | No | Default organization storage quota; zero is unlimited. |
| `server.quota.default_repo_quota` | Integer bytes | `0` | No | Default repository storage quota; zero is unlimited. |
| `server.quota.grace_period` | Duration | `24h` | No | Grace period after a quota is exceeded. |
| `server.quota.cleanup_interval` | Duration | `1h` | No | Interval for quota cleanup work. |

Some flags describe planned or partial functions; see [current limits](index.md#current-implementation-limits).

Rate limiting is always enabled. The class limits below apply to IP addresses
or authenticated tokens as described by the class; they are not monetization
quotas.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---:|---|---|
| `server.rate_limit.read.requests` | Integer requests | `120` | No | Read request allowance per minute. |
| `server.rate_limit.read.window` | Integer seconds | `60` | No | Read request window. |
| `server.rate_limit.write.requests` | Integer requests | `10` | No | Write request allowance per minute. |
| `server.rate_limit.write.window` | Integer seconds | `60` | No | Write request window. |
| `server.rate_limit.health.requests` | Integer requests | `120` | No | Health/status request allowance per minute. |
| `server.rate_limit.health.window` | Integer seconds | `60` | No | Health/status request window. |
| `server.rate_limit.strict.requests` | Integer requests | `10` | No | Strict token-action allowance. |
| `server.rate_limit.strict.window` | Integer seconds | `900` | No | Strict token-action window. |
| `server.rate_limit.auth_failures.requests` | Integer requests | `5` | No | Failed-authentication allowance per IP. |
| `server.rate_limit.auth_failures.window` | Integer seconds | `900` | No | Failed-authentication window. |
| `server.rate_limit.auth_failures.prefix_requests` | Integer requests | `20` | No | Failed comparisons for one recognized token prefix across all IPs. |
| `server.rate_limit.auth_failures.global_requests` | Integer requests | `1000` | No | Failed authentication attempts across the server. |
| `server.rate_limit.file_upload.requests` | Integer requests | `10` | No | File-upload allowance per hour. |
| `server.rate_limit.file_upload.window` | Integer seconds | `3600` | No | File-upload request window. |
| `server.rate_limit.global_burst` | Integer requests | `240` | No | Absolute request ceiling per minute. |
| `server.rate_limit.auth.login.requests` | Integer requests | `5` | No | Login attempts per 15 minutes. |
| `server.rate_limit.auth.login.window` | Integer seconds | `900` | No | Login attempt window. |
| `server.rate_limit.auth.password_reset.requests` | Integer requests | `3` | No | Password-reset attempts per hour. |
| `server.rate_limit.auth.password_reset.window` | Integer seconds | `3600` | No | Password-reset request window. |
| `server.rate_limit.auth.registration.requests` | Integer requests | `5` | No | Registration attempts per hour. |
| `server.rate_limit.auth.registration.window` | Integer seconds | `3600` | No | Registration request window. |

When public registration requires email verification, the account remains
inactive and pending until it is verified. If SMTP is disabled or unavailable,
registration activates the account without email verification. If no public
origin resolves, the verification URL is not built and no email is sent; the
account remains pending.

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.update.branch` | Enum string | `stable` | No | Release channel: `stable`, `beta`, or `devel`. |
| `server.update.auto_install` | Boolean | `false` | No | Stages eligible updates and requests a supervised restart when permitted. |
| `server.update.defer_days` | Integer days | `0` | No | Delays scheduled stable/beta releases by 0–365 days. |
| `server.update.cli_min_version` | Version string | Empty | No | Minimum supported CLI version; empty sets no minimum. |
| `server.update.agent_min_version` | Version string | Empty | No | Minimum supported agent version; empty sets no minimum. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.maintenance.self_healing.retry_interval` | Duration | `30s` | No | Delay between automatic recovery attempts. |
| `server.maintenance.self_healing.max_attempts` | Integer | `0` | No | Retry limit; zero retries without a limit. |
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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.geoip.deny_countries` | ISO country-code list | Empty | No | Countries denied by country policy. |
| `server.geoip.allow_countries` | ISO country-code list | Empty | No | Countries allowed; takes precedence when both lists are populated. |
| `server.geoip.unknown_behavior` | Enum string | `allow` | No | Action when country lookup is unknown: `allow` or `block`. |
| `server.geoip.tor_behavior` | Enum string | `allow` | No | Action for Tor traffic: `allow` or `block`. |
| `server.geoip.content_restrictions` | Map of string lists | Empty | No | Resource restrictions by country or explicit `UNKNOWN`/`TOR` key. |
| `server.geoip.presets` | Map of string lists | Empty | No | Operator-defined named country lists. |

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

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.security.blocklists.enabled` | Boolean | `true` | No | Enables the built-in and configured blocklists. |
| `server.security.blocklists.auto_update` | Boolean | `true` | No | Enables scheduled refresh; startup obtains a first usable copy. |
| `server.security.blocklists.action` | Enum string | `reject` | No | Action for a match: `reject` or `drop`. |
| `server.security.blocklists.reject_message` | String | Empty | No | Optional translated forbidden-message override. |
| `server.security.blocklists.log_blocked` | Boolean | `true` | No | Logs blocked requests. |
| `server.security.blocklists.extra_sources` | Source list | Empty | No | Additional operator-managed IP/domain list sources. |
| `server.security.blocklists.extra_sources[].id` | String | Required | No | Unique lowercase source identifier. |
| `server.security.blocklists.extra_sources[].type` | Enum string | Required | No | Source content type: `ip` or `domain`. |
| `server.security.blocklists.extra_sources[].url` | HTTPS URL | Required | No | Source download URL. |
| `server.security.blocklists.extra_sources[].format` | Enum string | `auto` | No | Line format: `auto`, `plain`, `cidr`, or `hosts`. |
| `server.security.blocklists.extra_sources[].enabled` | Boolean | `true` | No | Enables this source. |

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

## External authentication providers

Providers are declared under `server.auth` and matched by `name` when
configuration layers merge. Provider-family switches default off and provider
lists default empty. Provider settings hot-reload. Secret values belong in
`secrets.yml`.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.auth.oidc.enabled` | Boolean | `false` | No | Enables OIDC provider login. |
| `server.auth.oidc.providers` | Provider list | Empty | No | Named OIDC provider configurations. |
| `server.auth.ldap.enabled` | Boolean | `false` | No | Enables LDAP provider login. |
| `server.auth.ldap.providers` | Provider list | Empty | No | Named LDAP provider configurations. |
| `server.auth.saml.enabled` | Boolean | `false` | No | Enables SAML provider login. |
| `server.auth.saml.providers` | Provider list | Empty | No | Named SAML provider configurations. |
| `server.auth.{oidc,ldap,saml}.providers[].name` | String | Required | No | Stable provider name used for lookup and merging. |
| `server.auth.{oidc,ldap,saml}.providers[].display_name` | String | Empty | No | Human-readable provider name. |
| `server.auth.{oidc,ldap,saml}.providers[].enabled` | Boolean | `true` | No | Enables a provider when its family is enabled. |
| `server.auth.{oidc,ldap,saml}.providers[].auto_register` | Boolean | `false` | No | Allows first-login account provisioning. |
| `server.auth.{oidc,ldap,saml}.providers[].username_resolution.mode` | String | `prompt_on_first_login` | No | First-login username resolution policy. |
| `server.auth.{oidc,ldap,saml}.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allows username selection during onboarding. |
| `server.auth.{oidc,ldap,saml}.providers[].admin_groups` | String list | Empty | No | Groups mapped to server-admin access. |
| `server.auth.{oidc,ldap,saml}.providers[].role_mapping` | String-list map | Empty | No | Maps external groups to application roles. |
| `server.auth.oidc.providers[].issuer` | URL string | Empty | No | OIDC issuer used for discovery. |
| `server.auth.oidc.providers[].client_id` | String | Empty | No | OIDC client identifier. |
| `server.auth.oidc.providers[].client_secret` | Secret string | Empty | No | OIDC client secret in `secrets.yml`. |
| `server.auth.oidc.providers[].scopes` | String list | Empty | No | OIDC scopes requested during authentication. |
| `server.auth.oidc.providers[].claims_mapping` | String map | Empty | No | Maps identity fields to OIDC claims. |
| `server.auth.oidc.providers[].pkce` | Boolean | `true` | No | Uses PKCE for authorization-code flow. |
| `server.auth.oidc.providers[].use_state` | Boolean | `true` | No | Validates OAuth state. |
| `server.auth.oidc.providers[].use_nonce` | Boolean | `true` | No | Validates the OIDC nonce. |
| `server.auth.oidc.providers[].discovery_cache_ttl` | Duration | `1h` | No | OIDC metadata cache lifetime. |
| `server.auth.oidc.providers[].clock_skew` | Duration | `2m` | No | Allowed token timestamp skew. |
| `server.auth.oidc.providers[].token_refresh_interval` | Duration | `15m` | No | Provider token refresh interval. |
| `server.auth.oidc.providers[].rp_initiated_logout` | Boolean | `true` | No | Enables relying-party initiated logout. |
| `server.auth.oidc.providers[].backchannel_logout` | Boolean | `false` | No | Enables provider back-channel logout. |
| `server.auth.oidc.providers[].revoke_sessions_on_delete` | Boolean | `true` | No | Revokes sessions when an identity is removed. |
| `server.auth.ldap.providers[].server` | Host/URL string | Empty | No | LDAP or Active Directory endpoint. |
| `server.auth.ldap.providers[].bind_dn` | Distinguished name | Empty | No | Service account used for directory searches. |
| `server.auth.ldap.providers[].bind_password` | Secret string | Empty | No | Bind credential in `secrets.yml`. |
| `server.auth.ldap.providers[].base_dn` | Distinguished name | Empty | No | Base for user and group searches. |
| `server.auth.ldap.providers[].user_filter` | LDAP filter | Empty | No | Filter used to locate users. |
| `server.auth.ldap.providers[].attributes` | String map | Empty | No | Maps account fields to directory attributes. |
| `server.auth.ldap.providers[].tls_mode` | String | `starttls` | No | LDAP transport security mode. |
| `server.auth.ldap.providers[].tls_verify` | Boolean | `true` | No | Verifies the LDAP server certificate. |
| `server.auth.ldap.providers[].connect_timeout` | Duration | `5s` | No | Connection establishment timeout. |
| `server.auth.ldap.providers[].request_timeout` | Duration | `10s` | No | LDAP operation timeout. |
| `server.auth.ldap.providers[].pool.max_conns` | Integer | `10` | No | Maximum pooled LDAP connections. |
| `server.auth.ldap.providers[].pool.max_idle` | Integer | `5` | No | Maximum idle LDAP connections. |
| `server.auth.ldap.providers[].pool.reconnect` | Boolean | `true` | No | Reconnects broken pooled connections. |
| `server.auth.ldap.providers[].failover_servers` | String list | Empty | No | Alternate LDAP server endpoints. |
| `server.auth.ldap.providers[].follow_referrals` | Boolean | `false` | No | Follows LDAP referrals. |
| `server.auth.ldap.providers[].page_size` | Integer | `500` | No | LDAP paged-search size. |
| `server.auth.ldap.providers[].nested_groups` | Boolean | `false` | No | Resolves nested group membership. |
| `server.auth.ldap.providers[].bind_failure_backoff` | Duration | `30s` | No | Delay after bind failures. |
| `server.auth.saml.providers[].idp_metadata_url` | URL string | Empty | No | Identity-provider metadata URL. |
| `server.auth.saml.providers[].idp_metadata_xml` | XML string | Empty | No | Inline identity-provider metadata. |
| `server.auth.saml.providers[].sp_entity_id` | URL/string | Empty | No | Service-provider entity identifier. |
| `server.auth.saml.providers[].acs_url` | URL string | Empty | No | Assertion consumer service endpoint. |
| `server.auth.saml.providers[].sign_requests` | Boolean | `true` | No | Signs SAML authentication requests. |
| `server.auth.saml.providers[].clock_skew` | Duration | `2m` | No | Allowed assertion timestamp skew. |
| `server.auth.saml.providers[].attribute_mapping` | String map | Empty | No | Maps SAML attributes to account fields. |
| `server.auth.saml.providers[].nameid_format` | String | Persistent NameID | No | Requested SAML NameID format. |
| `server.auth.saml.providers[].auto_generate_cert` | Boolean | `true` | No | Generates an SP certificate when absent. |
| `server.auth.saml.providers[].sp_cert_path` | File path | Empty | No | Service-provider certificate path. |
| `server.auth.saml.providers[].sp_key_path` | File path | Empty | No | Service-provider private-key path. |
| `server.auth.saml.providers[].sp_private_key_pem` | Secret PEM | Empty | No | Service-provider private key, encrypted in `secrets.yml`. |
| `server.auth.saml.providers[].cert_expiry_days` | Integer days | `3650` | No | Generated service-provider certificate lifetime. |
| `server.auth.saml.providers[].slo_enabled` | Boolean | `true` | No | Enables single logout. |
| `server.auth.saml.providers[].idp_slo_url` | URL string | Empty | No | Identity-provider single logout endpoint. |
| `server.auth.saml.providers[].allow_idp_initiated` | Boolean | `false` | No | Allows IdP-initiated SAML login. |

## Scheduler and overlay settings

Scheduler tasks are defined by ID. Each task accepts only the five task fields
shown below; built-in task defaults are listed in AI.md PART 5. The scheduler
timezone is independent of the process `TZ` setting.

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.scheduler.timezone` | IANA timezone | `America/New_York` | No | Timezone for cron schedules. |
| `server.scheduler.catch_up_window` | Duration | `1h` | No | Maximum missed schedule interval recovered after downtime. |
| `server.scheduler.tasks.<id>.enabled` | Boolean | Per task | No | Enables the named scheduled task. |
| `server.scheduler.tasks.<id>.schedule` | Cron/duration string | Per task | No | Task run schedule. |
| `server.scheduler.tasks.<id>.retry_on_fail` | Boolean | `false` | No | Retries a failed task. |
| `server.scheduler.tasks.<id>.retry_delay` | Duration | `5m` | No | Delay between task retries. |
| `server.scheduler.tasks.<id>.timeout` | Duration | `1h` | No | Maximum task runtime; lock lease is at least ten minutes and twice this timeout. |
| `server.cluster.enabled` | Boolean | `false` | No | Enables Cluster Mode using a remote database and shared cache. |
| `server.cluster.node_id` | String | Hostname-derived ID | No | Stable node identifier for cluster coordination. |
| `server.tor.binary` | File path | Empty | No | Tor executable path; empty uses runtime discovery. |
| `server.tor.expose` | Boolean | `false` | No | Enables the Tor hidden service. |
| `server.tor.contact_email` | Email address | Empty | No | Contact shown for the hidden service. |
| `server.tor.use_network` | Boolean | `false` | No | Allows user preference to route requests through Tor. |
| `server.tor.allow_user_preference` | Boolean | `true` | No | Allows user-selected Tor routing. |
| `server.tor.max_circuits` | Integer | `32` | No | Maximum Tor circuits. |
| `server.tor.startup_timeout` | Integer seconds | `60` | No | Tor process startup timeout. |
| `server.tor.circuit_timeout` | Integer seconds | `60` | No | Circuit establishment timeout. |
| `server.tor.bootstrap_timeout` | Integer seconds | `180` | No | Tor bootstrap health deadline. |
| `server.tor.safe_logging` | Boolean | `true` | No | Uses Tor safe-logging mode. |
| `server.tor.max_streams_per_circuit` | Integer | `100` | No | Stream limit for a circuit. |
| `server.tor.close_circuit_on_stream_limit` | Boolean | `true` | No | Closes circuits that exceed the stream limit. |
| `server.tor.bandwidth_rate` | Bandwidth string | `1 MB` | No | Tor bandwidth rate. |
| `server.tor.bandwidth_burst` | Bandwidth string | `2 MB` | No | Tor bandwidth burst. |
| `server.tor.max_monthly_bandwidth` | Bandwidth string | `100 GB` | No | Monthly Tor bandwidth limit. |
| `server.tor.num_intro_points` | Integer | `3` | No | Hidden-service introduction point count. |
| `server.tor.virtual_port` | Integer | `80` | No | Hidden-service virtual port. |
| `server.i2p.enabled` | Boolean | Container-dependent | No | Enables I2P; enabled by default in an application container. |
| `server.i2p.expose` | Boolean | `false` | No | Exposes the I2P service address. |
| `server.i2p.binary` | File path | Empty | No | I2P daemon executable path. |
| `server.i2p.sam_address` | Host:port | `127.0.0.1:7656` | No | I2P SAM endpoint. |
| `server.i2p.virtual_port` | Integer | `80` | No | I2P service virtual port. |
| `server.i2p.inbound_length` | Integer | `3` | No | Inbound tunnel length. |
| `server.i2p.outbound_length` | Integer | `3` | No | Outbound tunnel length. |
| `server.i2p.inbound_quantity` | Integer | `5` | No | Number of inbound tunnels. |
| `server.i2p.outbound_quantity` | Integer | `5` | No | Number of outbound tunnels. |
| `server.i2p.signature_type` | Integer | `7` | No | I2P destination signature type. |
| `server.i2p.bootstrap_timeout` | Integer seconds | `300` | No | I2P bootstrap health deadline. |

## Remaining application settings

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.notifications.backup_success` | Boolean | `false` | No | Sends a notification after a successful backup. |
| `server.notifications.backup_failure` | Boolean | `true` | No | Sends a notification after a failed backup. |
| `server.notifications.ssl_expiring` | Boolean | `true` | No | Sends a warning before a certificate expires. |
| `server.notifications.ssl_expiring_days` | Integer days | `7` | No | Certificate warning threshold. |
| `server.notifications.ssl_renewal_failed` | Boolean | `true` | No | Sends a warning after renewal failure. |
| `server.notifications.security_alerts` | Boolean | `true` | No | Enables administrator security notifications. |
| `server.notifications.update_available` | Boolean | `false` | No | Enables update-availability notifications. |
| `server.compliance.gdpr` | Boolean | `false` | No | Enables GDPR compliance profile settings. |
| `server.compliance.ccpa` | Boolean | `false` | No | Enables CCPA compliance profile settings. |
| `server.compliance.hipaa` | Boolean | `false` | No | Enables HIPAA password-policy requirements. |
| `server.compliance.soc2` | Boolean | `false` | No | Enables SOC 2 password-policy requirements. |
| `server.compliance.pci_dss` | Boolean | `false` | No | Enables PCI DSS password-policy requirements. |
| `server.compliance.iso27001` | Boolean | `false` | No | Declares the ISO 27001 compliance profile. |
| `server.compliance.fedramp` | Boolean | `false` | No | Declares the FedRAMP compliance profile. |
| `server.compliance.lgpd` | Boolean | `false` | No | Declares the LGPD compliance profile. |
| `server.compliance.pipeda` | Boolean | `false` | No | Declares the PIPEDA compliance profile. |
| `server.compliance.appi` | Boolean | `false` | No | Declares the APPI compliance profile. |
| `server.compliance.pdpa` | Boolean | `false` | No | Declares the PDPA compliance profile. |
| `server.security.account_lockout.soft_lock_attempts` | Integer | `5` | No | Failed attempts before a temporary soft lock. |
| `server.security.account_lockout.soft_lock_window` | Duration | `15m` | No | Window for soft-lock failures. |
| `server.security.account_lockout.soft_lock_duration` | Duration | `15m` | No | Soft-lock duration. |
| `server.security.account_lockout.hard_lock_attempts` | Integer | `10` | No | Failed attempts before a hard lock. |
| `server.security.account_lockout.hard_lock_window` | Duration | `1h` | No | Window for hard-lock failures. |
| `server.security.account_lockout.hard_lock_duration` | Duration | `1h` | No | Hard-lock duration. |
| `server.security.account_lockout.permanent_lock_attempts` | Integer | `15` | No | Failed attempts before permanent lock. |
| `server.security.account_lockout.permanent_lock_window` | Duration | `24h` | No | Window for permanent-lock failures. |
| `server.security.ip_blocks.enabled` | Boolean | `true` | No | Enables automatic IP blocks. |
| `server.security.ip_blocks.escalation` | Boolean | `true` | No | Escalates repeated offenses. |
| `server.security.ip_blocks.first_duration` | Duration | `1h` | No | First temporary IP block duration. |
| `server.security.ip_blocks.max_duration` | Duration | `168h` | No | Maximum escalated IP block duration. |
| `server.security.ip_blocks.history_retention_days` | Integer days | `90` | No | Retention for released block history. |
| `server.security.reports.retention_days` | Integer days | `365` | No | Security report retention period. |
| `web.hsts.enabled` | Boolean | `true` | No | Enables HSTS when HTTPS is active. |
| `web.hsts.max_age_seconds` | Integer seconds | `63072000` | No | HSTS max-age directive; zero disables HSTS. |
| `web.hsts.include_subdomains` | Boolean | `true` | No | Adds the HSTS `includeSubDomains` directive. |
| `web.hsts.preload` | Boolean | `true` | No | Adds the HSTS preload directive. |
| `server.orgs.enabled` | Boolean | `true` | No | Enables organizations. |
| `server.orgs.creation.mode` | String | `open` | No | Organization creation policy. |
| `server.orgs.invites.expiration_days` | Integer days | `7` | No | Organization invite lifetime. |
| `server.orgs.tokens.expiration_days` | Integer days | `90` | No | Default organization token lifetime. |
| `server.orgs.tokens.max_expiry_days` | Integer days | `365` | No | Maximum organization token lifetime. |
| `server.cli.binary_download.dir` | Directory path | `{data_dir}/cli` | No | Directory for downloaded CLI binaries. |
| `server.cli.binary_download.require_auth` | Boolean | `false` | No | Requires authentication for binary downloads. |
| `server.backup.encryption_password` | Secret string | Empty | No | Password used for encrypted backup archives; stored in `secrets.yml`. |
| `data.cve.api_key` | Secret string | Empty | No | API key for the configured CVE data source, stored in `secrets.yml`. |
| `server.logs.remote.loki.auth.bearer_token` | Secret string | Empty | No | Loki bearer credential in `secrets.yml`. |
| `server.logs.remote.loki.auth.username` | String | Empty | No | Loki basic-auth username. |
| `server.logs.remote.loki.auth.password` | Secret string | Empty | No | Loki basic-auth password in `secrets.yml`. |

## Logging, contact, and support settings

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.logs.level` | Enum string | Mode-derived | No | Minimum logging level: `debug`, `info`, `warn`, or `error`. |
| `server.logs.defaults.custom` | Format string | Empty | No | Default custom log format. |
| `server.logs.defaults.rotate` | Rotation policy | `weekly,50MB` | No | Default time/size rotation policy. |
| `server.logs.defaults.keep` | Retention policy | `none` | No | Default archive retention policy. |
| `server.logs.{access,server,error,audit,security,debug}.enabled` | Boolean | Per log | No | Enables that local log. |
| `server.logs.{access,server,error,audit,security,debug}.filename` | File name | `<kind>.log` | No | Log file name beneath the configured log directory. |
| `server.logs.{access,server,error,audit,security,debug}.format` | Enum string | Per log | No | Output format for that log kind. |
| `server.logs.{access,server,error,audit,security,debug}.custom` | Format string | Inherited | No | Custom format used by supported log kinds. |
| `server.logs.{access,server,error,audit,security,debug}.rotate` | Rotation policy | Inherited | No | Rotation rule for that log. |
| `server.logs.{access,server,error,audit,security,debug}.keep` | Retention policy | Inherited | No | Archive retention rule for that log. |
| `server.logs.{access,server,error,audit,security,debug}.compress` | Boolean | `false` | No | Compresses rotated log archives. |
| `server.logs.audit.group` | String | Empty | No | Optional system group given read access to the audit log. |
| `server.logs.audit.events` | Boolean map | Built-in event selection | No | Enables or disables audit event categories. |
| `server.logs.audit.mask_usernames` | Boolean | `false` | No | Masks usernames in audit output. |
| `server.logs.audit.include_user_agent` | Boolean | `true` | No | Includes the user-agent value in audit records. |
| `server.contact.{admin,security,abuse,general,dpo}.name` | String | Empty | No | Contact display name for the named role. |
| `server.contact.{admin,security,abuse,general,dpo}.email` | Email address | Empty except derived security contact | No | Contact email for the named role. |
| `server.contact.{admin,security,abuse,general}.webhooks` | Secret URL map | Empty | No | Role notification webhook URLs, stored in `secrets.yml`. |
| `server.pages.contact.enabled` | Boolean | `true` | No | Enables the public contact/report form. |
| `server.pages.contact.captcha` | String | `simple` | No | CAPTCHA method for contact submissions. |
| `server.pages.contact.captcha_site_key` | String | Empty | No | Public CAPTCHA site key. |
| `server.pages.contact.captcha_secret_key` | Secret string | Empty | No | CAPTCHA secret in `secrets.yml`. |
| `server.pages.contact.success_message` | String | `Thank you. We received your report.` | No | Confirmation shown after a submission. |
| `server.pages.contact.antispam.honeypot` | Boolean | `true` | No | Enables the hidden honeypot field. |
| `server.pages.contact.antispam.min_fill_seconds` | Integer seconds | `3` | No | Minimum plausible form completion time. |
| `server.pages.contact.antispam.max_age_seconds` | Integer seconds | `43200` | No | Maximum age of a contact form token. |
| `server.pages.contact.antispam.per_ip` | Integer | `5` | No | Per-IP submission allowance. |
| `server.pages.contact.antispam.per_email` | Integer | `3` | No | Per-email submission allowance. |
| `server.pages.contact.antispam.global` | Integer | `60` | No | Global submission allowance. |
| `server.pages.contact.antispam.window` | Duration | `1h` | No | Contact submission rate window. |
| `server.pages.contact.antispam.max_links` | Integer | `10` | No | Maximum links permitted in a submission. |
| `server.pages.contact.antispam.reject_markup` | Boolean | `true` | No | Rejects markup in submitted text. |
| `server.pages.contact.antispam.blocked_words` | String list | Empty | No | Terms rejected by content screening. |
| `server.pages.contact.antispam.blocked_email_domains` | String list | Empty | No | Email domains rejected by contact screening. |
| `server.pages.contact.antispam.strikes` | Integer | `3` | No | Rejected submissions before a temporary ban. |
| `server.pages.contact.antispam.ban_hours` | Integer hours | `24` | No | Duration of a contact-form ban. |
| `server.pages.contact.antispam.review_min_seconds` | Integer seconds | `2` | No | Minimum delay for suspicious-submission review. |
| `server.pages.contact.antispam.review_max_seconds` | Integer seconds | `900` | No | Maximum review delay. |
| `server.pages.contact.antispam.duplicate_window_hours` | Integer hours | `24` | No | Duplicate-submission detection window. |
| `server.support.enabled` | Boolean | `true` | No | Enables support ticketing. |
| `server.support.bot_enabled` | Boolean | `true` | No | Enables deterministic support bot automation. |
| `server.support.chat_enabled` | Boolean | `true` | No | Enables support chat. |
| `server.support.guest_tickets` | Boolean | `false` | No | Allows ticket creation by guests. |
| `server.support.file_attachments` | Boolean | `true` | No | Allows ticket file attachments. |
| `server.support.satisfaction_surveys` | Boolean | `true` | No | Enables satisfaction surveys. |
| `server.support.max_ticket_chars` | Integer characters | `10000` | No | Maximum ticket text length. |
| `server.support.max_attachment_mb` | Integer MB | `25` | No | Maximum attachment size. |
| `server.support.max_concurrent_chats` | Integer | `20` | No | Maximum concurrent support chats. |
| `server.support.agent_inactivity_min` | Integer minutes | `15` | No | Agent inactivity threshold. |
| `server.support.bot_max_attempts` | Integer | `3` | No | Bot response attempts before handoff. |
| `server.support.allowed_attachment_types` | MIME-type list | JPEG, PNG, WebP, PDF, plain text | No | Attachment MIME types accepted by support. |
| `server.support.ticket_rate_limit` | Integer | `10` | No | Ticket creation limit. |
| `server.support.chat_timeout_min` | Integer minutes | `15` | No | Chat inactivity timeout. |
| `server.support.sla_auto_close_days` | Integer days | `7` | No | Age before eligible tickets auto-close. |
| `server.support.business_hours.timezone` | IANA timezone | `UTC` | No | Timezone used for support business hours. |
| `server.support.business_hours.weekday_start` | Time | `09:00` | No | Weekday support opening time. |
| `server.support.business_hours.weekday_end` | Time | `17:00` | No | Weekday support closing time. |
| `server.support.business_hours.weekend` | Boolean | `false` | No | Includes weekends in support hours. |
| `server.support.rate_limit.*` | Integer limits | See PART 5 defaults | No | Guest and user ticket, search, chat, and upload limits. |

Support rate limits use integer counts in the applicable scope:

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---:|---|---|
| `server.support.rate_limit.guest_ticket_create` | Integer requests | `3` | No | Guest ticket creation allowance. |
| `server.support.rate_limit.guest_kb_search` | Integer requests | `30` | No | Guest knowledge-base search allowance. |
| `server.support.rate_limit.guest_file_upload_mb` | Integer MB | `10` | No | Guest upload allowance. |
| `server.support.rate_limit.user_ticket_create` | Integer requests | `10` | No | Signed-in ticket creation allowance. |
| `server.support.rate_limit.user_chat_messages` | Integer messages | `60` | No | Signed-in chat message allowance. |
| `server.support.rate_limit.user_file_upload_mb` | Integer MB | `25` | No | Signed-in upload allowance. |

Built-in scheduler tasks and defaults are below. Unless a task overrides them,
`retry_delay` defaults to `5m` and `timeout` defaults to `1h`; each value is
configurable per task. The scheduler lock lease is twice the task timeout, with
a ten-minute minimum.

| Task ID | Enabled | Schedule | Retry on failure | Retry delay | Meaning |
|---|---:|---|---:|---|---|
| `geoip_update` | `true` | `0 3 * * 0` | `true` | `1h` | Refreshes GeoIP country data weekly. |
| `blocklist_update` | `true` | `0 4 * * *` | `true` | Refreshes blocklist sources daily. |
| `cve_update` | `true` | `0 5 * * *` | `true` | Refreshes vulnerability data daily. |
| `log_rotation` | `true` | `0 0 * * *` | `false` | Applies log rotation and retention policies. |
| `session_cleanup` | `true` | `@every 15m` | `false` | Removes expired sessions. |
| `token_cleanup` | `true` | `@every 15m` | `false` | Removes expired tokens. |
| `backup_daily` | `true` | `0 2 * * *` | `false` | Runs the daily backup. |
| `backup_hourly` | `false` | `@hourly` | `false` | Optional hourly backup task. |
| `ssl_renewal` | `true` | `0 3 * * *` | `false` | Renews managed certificates with 30 days or less remaining. |
| `healthcheck_self` | `true` | `*/5 * * * *` | `false` | Runs the server's periodic self-check. |
| `health_probe` | `true` | `@every 30s` | `false` | Probes configured dependencies for health. |
| `tor_health` | `true` | `@every 10m` | `false` | Checks the Tor process and hidden service. |
| `i2p_health` | `true` | `@every 10m` | `false` | Checks the I2P destination. |
| `security_cleanup` | `true` | `30 3 * * *` | `false` | Applies security-data retention and cleanup. |
| `keyserver_retry` | `true` | `@every 15m` | `false` | Retries pending public-key publication. |
| `update_check` | `true` | `0 6 * * *` | `false` | Checks the configured update channel. |
| `privacy_request_worker` | `true` | `@every 1m` | `false` | Processes queued privacy requests. |
| `privacy_request_cleanup` | `true` | `45 3 * * *` | `false` | Removes expired privacy request data. |
| `public_ip_refresh` | `true` | `@every 12h` | `false` | Looks up one public address per family through the ordered external services; local global IPv6 is used only when no lookup answers over IPv6. |
| `ip_block_cleanup` | `true` | `@every 1m` | `false` | Removes expired IP blocks. |
| `cluster_heartbeat` | `true` | `@every 30s` | `false` | Refreshes node heartbeat data. |

## Backup retention and tracking

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.backup.retention.max_backups` | Integer | `1` | No | Number of daily full backups to keep; minimum `1`. |
| `server.backup.retention.keep_weekly` | Integer | `0` | No | Number of Sunday weekly backups to retain; zero disables weekly copies. |
| `server.backup.retention.keep_monthly` | Integer | `0` | No | Number of first-of-month backups to retain; zero disables monthly copies. |
| `server.backup.retention.keep_yearly` | Integer | `0` | No | Number of January 1 backups to retain; zero disables yearly copies. |
| `server.backup.retention.max_total_size` | Size or percentage | `10%` | No | Hard total-size cap; zero disables the cap and the cap takes precedence over count limits. |
| `server.tracking.type` | Enum string | `none` | No | Analytics provider: `none`, `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, or `cloudflare`. |
| `server.tracking.id` | String | Empty | No | Provider site, website, domain, or beacon identifier. |
| `server.tracking.url` | URL string | Empty | No | Provider URL; required for self-hosted providers that need one, optional for Fathom/Plausible. |

## Content Security Policy and browser headers

| Dotted path | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `web.csp.enabled` | Boolean | `true` | No | Emits the Content Security Policy. |
| `web.csp.mode` | Enum string | `enforce` | No | Policy delivery mode: `enforce` or `report-only`. |
| `web.csp.script_src_extra` | Source list | Empty | No | Appends sources to `script-src`. |
| `web.csp.style_src_extra` | Source list | Empty | No | Appends sources to `style-src`. |
| `web.csp.img_src_extra` | Source list | Empty | No | Appends sources to `img-src`. |
| `web.csp.font_src_extra` | Source list | Empty | No | Appends sources to `font-src`. |
| `web.csp.connect_src_extra` | Source list | Empty | No | Appends sources to `connect-src`. |
| `web.csp.frame_src_extra` | Source list | Empty | No | Appends sources to `frame-src`. |
| `web.csp.form_action_extra` | Source list | Empty | No | Appends destinations to `form-action`. |
| `web.csp.default_src_override` | Source string | Empty | No | Replaces `default-src` when set. |
| `web.csp.script_src_override` | Source string | Empty | No | Replaces `script-src` when set. |
| `web.csp.style_src_override` | Source string | Empty | No | Replaces `style-src` when set. |
| `web.csp.img_src_override` | Source string | Empty | No | Replaces `img-src` when set. |
| `web.csp.font_src_override` | Source string | Empty | No | Replaces `font-src` when set. |
| `web.csp.connect_src_override` | Source string | Empty | No | Replaces `connect-src` when set. |
| `web.csp.media_src_override` | Source string | Empty | No | Replaces `media-src` when set. |
| `web.csp.worker_src_override` | Source string | Empty | No | Replaces `worker-src` when set. |
| `web.csp.manifest_src_override` | Source string | Empty | No | Replaces `manifest-src` when set. |
| `web.csp.frame_src_override` | Source string | Empty | No | Replaces `frame-src` when set. |
| `web.csp.frame_ancestors_override` | Source string | Empty | No | Replaces `frame-ancestors` when set. |
| `web.csp.base_uri_override` | Source string | Empty | No | Replaces `base-uri` when set. |
| `web.csp.form_action_override` | Source string | Empty | No | Replaces `form-action` when set. |
| `web.csp.object_src_override` | Source string | Empty | No | Replaces `object-src` when set. |
| `web.csp.reports_enabled` | Boolean | `true` | No | Enables CSP violation reports. |
| `web.csp.reports_sample_rate` | Number, 0–1 | `1.0` | No | Fraction of CSP violations sampled. |
| `web.headers.clear_site_data.execution_contexts` | Boolean | `false` | No | Adds the `executionContexts` Clear-Site-Data directive. |
| `web.headers.clear_site_data.on_logout` | Boolean | `true` | No | Sends Clear-Site-Data on logout and session revocation. |
| `web.headers.clear_site_data.on_account_delete` | Boolean | `true` | No | Sends Clear-Site-Data after account deletion. |
| `web.headers.clear_site_data.on_consent_withdrawal` | Boolean | `true` | No | Clears site storage when consent is withdrawn. |
| `web.headers.honor_sec_gpc` | Boolean | `true` | No | Honors `Sec-GPC: 1` as a privacy opt-out signal. |
| `web.headers.honor_dnt` | Boolean | `false` | No | When enabled, honors `DNT: 1` by disabling personalization and non-essential cookies for the request and records an audit event. It does not signal a CCPA sale or sharing opt-out. |
| `web.headers.sec_fetch_validation` | Boolean | `true` | No | Validates browser `Sec-Fetch-*` request headers on frontend routes. |
| `web.headers.coop` | Enum string | `unsafe-none` | No | Cross-Origin-Opener-Policy value. |
| `web.headers.coep` | Enum string | `unsafe-none` | No | Cross-Origin-Embedder-Policy value. |
| `web.headers.corp` | Enum string | `cross-origin` | No | Cross-Origin-Resource-Policy value. |
| `web.headers.origin_agent_cluster` | Boolean | `true` | No | Emits `Origin-Agent-Cluster: ?1`. |
| `web.headers.cross_domain_policies` | String | `none` | No | Sets `X-Permitted-Cross-Domain-Policies`. |
| `web.headers.nel.enabled` | Boolean | `true` | No | Emits the Network Error Logging header. |
| `web.headers.nel.max_age_seconds` | Integer seconds | `2592000` | No | NEL policy lifetime. |
| `web.headers.nel.include_subdomains` | Boolean | `true` | No | Applies NEL to subdomains. |
| `web.headers.nel.sample_rate` | Number, 0–1 | `1.0` | No | Fraction of failed requests reported by NEL. |
| `web.headers.dns_prefetch_control` | String | Unset | No | Optional browser DNS prefetch directive; `off` disables prefetching. |
| `web.headers.server_timing_in_debug_only` | Boolean | `true` | No | Emits Server-Timing details only in debug mode. |
