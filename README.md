# casreg

casreg is a self-hosted image registry project for OCI and Incus images. It
provides a server-rendered web interface, an API, and a command-line client;
the complete replacement platform described in [IDEA.md](IDEA.md) is still
under implementation.

[![CI](https://github.com/webappsgo/casreg/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/casreg/actions/workflows/ci.yml)
[![Releases](https://img.shields.io/github/v/release/webappsgo/casreg)](https://github.com/webappsgo/casreg/releases)
[![License](https://img.shields.io/github/license/webappsgo/casreg)](LICENSE.md)
[![Documentation](https://readthedocs.org/projects/webappsgo-casreg/badge/?version=latest)](https://webappsgo-casreg.readthedocs.io)

---

## About

casreg is a self-hosted image registry for OCI and Incus images. It provides a
server-rendered web interface, management API, and command-line client. The
complete replacement platform described in [IDEA.md](IDEA.md) remains under
implementation.

## Official Site

The official project site is the [casreg GitHub repository](https://github.com/webappsgo/casreg).

## Features

- Public landing, search, image detail, documentation, health, and security
  reporting pages.
- User registration, login, public `/username` profiles, account/settings
  pages, separate account/notification emails, password/security endpoints,
  owner-scoped notification centers, API tokens, and support-ticket handlers.
- Organization public profiles at `/orgs/{slug}` and shared root vanity URLs,
  with filtered member lists, organization-owned registries, and raster avatar
  uploads.
- User-owned and organization-owned registry, repository, and tag management.
- Self-service account data exports and deletion requests with reauthentication,
  a deletion cooling-off period, encrypted export files, and administrator
  request review.
- Partial Docker Registry V2 support for manifests, blobs, uploads, and tag
  listing.
- Separate server-admin accounts and sessions, with setup, moderation,
  dashboard, TOTP security, owner-scoped tokens, profile email/password
  changes, and management pages for server info, SMTP and email templates,
  TLS, scheduling, logs, and audit history.
- Trusted-proxy-aware URL discovery with validated `DOMAIN` hosts, persistent
  learned proxy origins, and configured-origin protections for browser handoffs.
  Learned proxy hosts apply to requests; startup URLs use `DOMAIN` or the machine
  hostname/address fallback and may reuse only the trusted proxy's learned scheme.
  The URL settings page warns when generated links use HTTP without a configured
  public origin or a trusted HTTPS observation; URL setting changes are audited.
- Global Privacy Control requests disable stored theme and language
  personalization and suppress nonessential cookies. Operators may enable
  `DNT: 1` handling; it disables personalization and nonessential cookies
  without setting CCPA sale-or-sharing opt-out status. Analytics providers load
  only after analytics consent and are suppressed for GPC, opted-in DNT, Tor,
  and I2P requests.
- Optional OIDC, LDAP, and SAML sign-in for users and server administrators,
  with mapped identities, browser handoffs, and first-login username
  confirmation.
- Local and S3-compatible content-addressed storage. Linux NFS requires an
  already mounted export whose source the server verifies.
- Installable PWA with build-stamped updates and offline fallbacks for eligible
  public pages; authenticated pages and API traffic remain online-only.
- Scheduled server update checks with administrator notifications and optional
  staged installation for eligible root-started deployments.
- OCI layout and Incus image operations, remote copy/tag/delete, shell
  integration, and an interactive terminal interface in the CLI.
- The embedded translation catalog contains six locales: English, Spanish,
  French, Arabic, German, and Italian. Full application translation coverage
  remains in progress; see [Translating](docs/translating.md).

Incus REST and simplestreams routes are present, while full protocol
compatibility, pull-through caching, replication, and complete vulnerability
scanning remain unfinished. The scan endpoint currently records a pending
scan; it does not run Trivy. [IDEA.md](IDEA.md) describes the intended product
scope.

## Production

GitHub currently publishes a rolling Devel prerelease with server and CLI
binaries for Linux, macOS, Windows, and FreeBSD on `amd64` and `arm64`, plus
SHA-256 and SHA-512 manifests. The matching `ghcr.io/webappsgo/casreg:devel`
container image is also available. There is no stable release yet. For a local
build, use the Docker instructions below.

See [Installation](docs/installation.md) for configuration and deployment
details. After building a binary, install it as an operating-system service
with `sudo casreg --service --install` (or use the per-user form when supported)
and manage it with `casreg --service --help`.

### Linux

| Architecture | Server binary | CLI binary |
| --- | --- | --- |
| x86-64 | `casreg-linux-amd64` | `casreg-cli-linux-amd64` |
| ARM64 | `casreg-linux-arm64` | `casreg-cli-linux-arm64` |

### macOS

| Architecture | Server binary | CLI binary |
| --- | --- | --- |
| Intel | `casreg-darwin-amd64` | `casreg-cli-darwin-amd64` |
| Apple Silicon | `casreg-darwin-arm64` | `casreg-cli-darwin-arm64` |

### Windows

| Architecture | Server binary | CLI binary |
| --- | --- | --- |
| x86-64 | `casreg-windows-amd64.exe` | `casreg-cli-windows-amd64.exe` |
| ARM64 | `casreg-windows-arm64.exe` | `casreg-cli-windows-arm64.exe` |

### FreeBSD

| Architecture | Server binary | CLI binary |
| --- | --- | --- |
| x86-64 | `casreg-freebsd-amd64` | `casreg-cli-freebsd-amd64` |
| ARM64 | `casreg-freebsd-arm64` | `casreg-cli-freebsd-arm64` |

### Docker

Build and start the local Compose deployment:

```bash
make docker
docker compose -f docker/docker-compose.yml up -d --pull never
```

Review the Compose file's ports, persistent volumes, and environment settings
before exposing the service. Configuration options are documented in
[Configuration](docs/configuration.md). The standard image includes Tor and
I2P packages, but their complete application integration remains in progress.

---

## Client

The `casreg-cli` binary supports:

```text
casreg-cli [--server URL] [--token TOKEN] health
casreg-cli [--server URL] [--token TOKEN] list [registries|repositories|tags]
casreg-cli [--server URL] [--token TOKEN] search TERMS...
casreg-cli [--server URL] [--token TOKEN] push OCI_LAYOUT IMAGE
casreg-cli [--server URL] [--token TOKEN] pull IMAGE OCI_LAYOUT
casreg-cli [--server URL] [--token TOKEN] push --type incus METADATA ROOTFS casreg:ALIAS
casreg-cli [--server URL] [--token TOKEN] pull --type incus casreg:ALIAS DIRECTORY
casreg-cli [--server URL] [--token TOKEN] copy SOURCE_IMAGE DESTINATION_IMAGE
casreg-cli [--server URL] [--token TOKEN] tag SOURCE_IMAGE DESTINATION_IMAGE
casreg-cli [--server URL] [--token TOKEN] rm IMAGE
casreg-cli login [--token TOKEN]
casreg-cli logout
casreg-cli get /api/v1/path
casreg-cli --shell completions [SHELL]
casreg-cli --shell init [SHELL]
```

`health` checks `/server/healthz`; `list` and `search` query server resources;
`push` and `pull` exchange OCI image layouts; `copy`, `tag`, and `rm` operate on
remote image references; and `get` sends a GET request to an absolute `/api/`
path, using a token when one is configured. `login` saves an API token in the
private client config and `logout` removes it. Configure the server with
`--server` or the client profile. The embedded `OfficialSite` is tried last
only when its `/api/autodiscover` response identifies casreg; the repository
URL does not serve that endpoint. Tokens can come from `--token`, a
private `--token-file`, or the user's config directory. The server and client
provide shell completion generators. The CLI checks configured and embedded
server candidates through `/api/autodiscover`; pass `--server` when none
resolves. See the [CLI reference](docs/cli.md) for OCI and Incus client
operations.

## Configuration

The server loads built-in defaults, `server.yml`, sorted YAML drop-ins in
`server.d/`, `secrets.yml`, the documented every-start environment variables,
and command-line flags. Init-only environment variables seed configuration on
the first run only. Direct
`DATABASE_URL` and `CACHE_URL` variables seed saved connection settings only on
first run; explicit `${NAME}` and `${NAME:-default}` references in configuration
values are resolved from the environment on each load. Defaults include:

| Setting | Default |
| --- | --- |
| Config directory | Platform-specific; overridable with `CONFIG_DIR` or `--config` |
| Listen address | `[::]` (IPv4 fallback when IPv6 is unavailable), with a random available HTTP port from 64000–64999 outside application containers; `server.port` also accepts an HTTP,HTTPS pair |
| API version | `v1` |
| Admin path | `administration` |
| Database | SQLite at `{DATABASE_DIR}/server.db`, defaulting to `{DATA_DIR}/db/server.db`; the standard Docker image sets `DATABASE_DIR=/data/db/sqlite` |
| Blob storage | Local filesystem at `{DATA_DIR}/storage` |

The complete current settings and environment variables are in the
[configuration reference](docs/configuration.md). Do not put credentials in
command-line arguments or commit them to configuration examples.

## API

The versioned management API is rooted at `/api/v1` without a trailing slash.
That root returns the same public discovery document as `/api/autodiscover`;
`/api/v1/` redirects to `/api/v1`. Implemented route groups include
authentication, users, tokens, organizations, registries,
repositories, tags, support tickets, and server-admin profile email, password,
and token handlers. The OCI route
set is rooted at `/v2/` and remains partial: nested repository names and some
required OCI endpoints are not supported yet.

See the [API reference](docs/api.md) for registered routes and limitations.
OpenAPI JSON is available at `/api/swagger` and
`/api/{version}/server/swagger`. The GraphQL query API is available at
`/api/graphql` and `/api/{version}/server/graphql`, with its interactive
GraphiQL page at `/server/docs/graphql`. The current GraphQL schema exposes a
limited anonymous read surface, including public image search and repository
tag metadata. Visitor-personalized preference reads, preference-import GETs,
the GraphQL transport itself, and redirect-only GETs are not GraphQL fields;
other public REST reads still lack fields in the current schema.
The interactive, locally hosted Swagger UI is at `/server/docs/swagger`; it
loads the versioned OpenAPI document and provides a direct JSON link when
JavaScript is disabled. The route-derived MCP service is available at `/mcp`
and `/api/mcp` and requires a bearer token.

## Other

- Public health endpoints: `/server/healthz`, `/api/healthz`, and the
  versioned `/api/v1/server/healthz` endpoint. During graceful shutdown they
  return HTTP 503 with status `shutting_down` while active requests drain.
- Internal monitoring includes authenticated Prometheus exposition and a
  Grafana dashboard. SQLite write-wait, optional cache metrics, and outbound
  Loki delivery are unfinished.
- Embedded documentation is available at `/server/docs` and
  `/server/docs/{id}`.
- Public landing, search, image detail, sitemap, Atom/RSS feeds, and security
  reporting routes are present; discovery ranking and complete
  security-contact administration remain unfinished.
- Read the [security guidance](docs/security.md) before using this project with
  production images or credentials.

---

## Development

Go builds and tests use the project Docker toolchain. Docker and Make are
required; do not run Go builds or tests on the host.

```bash
make help
make build
make test
```

Build outputs are written outside the repository under the project-scoped
temporary directory. `tests/e2e.sh` runs the standalone browser suite, and
`tests/incus.sh` runs the full Incus lifecycle suite. See
[Development](docs/development.md) for the current workflow. The browser and
Incus suites are developer-initiated scripts; `make test` runs neither.

The local image is tagged with the repository version and `latest`; CI builds
the multi-architecture images.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at
your own risk.

- **No warranty:** The authors are not responsible for damages, data loss, or
  other issues arising from use of this software.
- **Not professional advice:** This software does not provide legal, financial,
  medical, or other professional advice.
- **Third-party services:** External services have their own terms of service.
- **Security:** No software can be guaranteed free of vulnerabilities.
- **Production use:** Evaluate the software and deployment environment before
  using it in production.

By using this software, you acknowledge that you have read and understood this
disclaimer.

## License

casreg is licensed under the MIT License. See [LICENSE.md](LICENSE.md).
