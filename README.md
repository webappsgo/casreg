# casreg

[![License](https://img.shields.io/github/license/webappsgo/casreg)](LICENSE.md)

casreg is a self-hosted image registry project for OCI and Incus images. The
product specification describes a broader registry platform; this checkout is
still under active implementation. The documentation describes the routes and
commands currently present in the code and calls out known feature gaps.

## Official Site

The project repository is [webappsgo/casreg](https://github.com/webappsgo/casreg).
No deployed registry URL is configured by this repository.

## Features

- Go server with health and documentation pages.
- User registration, login, profile and password endpoints.
- API token, organization, registry, repository, tag, and support-ticket
  handlers.
- A partial Docker Registry V2 route set for manifests, blobs, uploads, and
  tag listing.
- Separate server-admin account and session code, with setup and dashboard
  routes.
- Local content-addressed storage. Selecting the currently unimplemented S3 or
  NFS backend fails configuration validation before the server starts.
- A small command-line HTTP client with `health` and `get` commands.

Incus and simplestreams APIs,
pull-through caching, replication, full vulnerability scanning, and other
product features in [IDEA.md](IDEA.md) are not yet complete. The scan endpoint
currently queues a pending scan record; it does not run Trivy.

## Production

There are no verified release artifacts or production deployment instructions
in this checkout yet. The repository contains a Docker build target, but its
production behavior has not been verified. Do not treat this project as a
complete Docker Hub or Incus registry replacement yet.

## Client

The `casreg-cli` binary supports these commands:

```text
casreg-cli [--server URL] [--token TOKEN | --token-file FILE] health
casreg-cli [--server URL] [--token TOKEN | --token-file FILE] get /api/v1/path
```

`health` requests `/server/healthz`. `get` sends an authenticated GET request
to an absolute `/api/` path. The default server is
`http://localhost:8080`; `CASREG_SERVER` can override it. A token can be passed
with `--token`, read from a private `--token-file`, supplied through
`CASREG_TOKEN`, or read from the user's config directory at
`webappsgo/casreg/token`. Interactive TUI, OCI push/pull, Incus operations,
login, and copy commands are not implemented by this client.

## Configuration

The server loads `server.yml`, sorted YAML drop-ins in `yaml.d/`, `secrets.yml`,
then `CASREG_*` environment overrides. Defaults include:

| Setting | Default |
| --- | --- |
| Config directory | Platform-specific path derived from `IDEA.md` project variables; overridable with `CONFIG_DIR` or `--config` |
| Listen address | `0.0.0.0` with a random available port in 64000–64999 outside containers; port 80 in application containers |
| API version | `v1` |
| Admin path | `administration` |
| Database | SQLite at `{DATABASE_DIR}/server.db` (defaults to `{DATA_DIR}/db/server.db`) |
| Blob storage | Local filesystem at `{DATA_DIR}/storage` |

Common environment variables:

| Variable | Purpose |
| --- | --- |
| `CASREG_CONFIG_DIR` | Config and setup-token directory |
| `CASREG_HOST`, `CASREG_PORT`, `CASREG_BASE_URL` | Listener and base URL |
| `CASREG_API_VERSION`, `CASREG_ADMIN_PATH` | API version segment and admin path |
| `CASREG_DATABASE_TYPE`, `CASREG_DATABASE_URL` | Database selection and DSN |
| `CASREG_STORAGE_BACKEND`, `CASREG_STORAGE_PATH` | Blob storage backend and local path |
| `CASREG_CORS_ALLOWED_ORIGINS`, `CASREG_TRUSTED_IPS` | CORS origins and trusted proxy ranges |
| `CASREG_RATE_LIMIT_ENABLED`, `CASREG_RATE_LIMIT_REQUESTS`, `CASREG_RATE_LIMIT_WINDOW` | Rate-limit settings |
| `CASREG_SMTP_ENABLED`, `CASREG_SMTP_HOST`, `CASREG_SMTP_FROM` | SMTP settings |
| `CASREG_LOG_LEVEL`, `CASREG_DEBUG` | Logging settings |

The full current environment-variable list is in
[Configuration](docs/configuration.md). Do not put credentials in command-line
arguments or commit them to configuration examples.

## API

The versioned management API is rooted at `/api/v1/`. Implemented route groups
include authentication, users, tokens, organizations, registries,
repositories, tags, support tickets, and server-admin user/system handlers.
The current OCI route set is rooted at `/v2/` and covers registry version,
manifests, blobs, blob uploads, and tag listing. This is a partial protocol
implementation; nested repository names and several required OCI endpoints
are not supported yet.

See the [API reference](docs/api.md) for registered routes and current
limitations. The server does not currently provide a generated OpenAPI or
GraphQL reference.

## Other

- Public health endpoints: `/server/healthz`, `/api/healthz`, and the
  versioned `/api/v1/server/healthz` endpoint.
- Embedded documentation pages: `/server/docs` and `/server/docs/{id}`.
- Public landing, search, image detail, sitemap, Atom/RSS feeds, and
  security-reporting routes are present; discovery ranking and complete
  security-contact administration remain unfinished.
- `TODO.AI.md` tracks remaining implementation work against AI.md.

## Development

Go builds and tests are run in the project Go toolchain container. Docker and
Make are required for the documented build workflow.

```bash
make help
make build
make test
```

Build outputs are written outside the repository under the project-scoped
temporary directory. See [Development](docs/development.md) for the current
workflow and its limits.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at your
own risk.

- **No warranty:** The authors are not responsible for damages, data loss, or
  issues arising from use of this software.
- **Third-party services:** Their terms apply when the software is connected
  to external APIs or services.
- **Security:** No software can be guaranteed free of vulnerabilities.
- **Production use:** Evaluate the implementation and deployment carefully
  before using it with production images or credentials.

## License

casreg is licensed under the MIT License. See [LICENSE.md](LICENSE.md).
