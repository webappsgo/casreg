# casreg

casreg is a self-hosted image registry for OCI and Incus images. AI.md defines
implementation requirements and IDEA.md defines product behavior. Some planned
product areas remain in progress; see the
[current implementation limits](#current-implementation-limits).

## Quick Start

GitHub publishes a rolling Devel prerelease with checksummed server and CLI
binaries, and GHCR publishes `ghcr.io/webappsgo/casreg:devel`. There is no
stable release yet. To run the repository's Compose configuration from a local
build, build the image first and prevent Compose from pulling the image:

```bash
make docker
docker compose -f docker/docker-compose.yml up -d --pull never
```

Review the Compose ports, volumes, and environment settings before deployment.
See [Installation](installation.md) for binary and service setup.

## Features

- Public image browsing, search, and image detail pages.
- User and organization accounts with registry and repository management.
- Partial OCI Distribution V2 and Incus REST/simple-streams support.
- Local and S3-compatible image storage, with Linux pre-mounted NFS support.
- Server-rendered account, support, and administration pages with separate,
  owner-scoped user and administrator notification centers.

## Documentation

- [Installation](installation.md)
- [Configuration](configuration.md)
- [HTTP API](api.md)
- [Command line client](cli.md)
- [Administration](admin.md)
- [Public information pages](api.md#public-information-pages)
- [Security](security.md)
- [Install and offline use](pwa.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Server-rendered pages](templates.md)
- [Translation](translating.md)

## Current implementation limits

The service includes account, organization, registry metadata, repository
metadata, support tickets, partial OCI Distribution V2, Incus REST and
simplestreams routes, and server-rendered public and administrative pages. A
scan request is queued as a database record; it does not run a scanner. Local
filesystem and S3-compatible storage
are implemented. Linux NFS storage requires a pre-mounted export whose source
matches configuration; mount management and non-Linux NFS verification are
not implemented. The Incus route set is partial and does not establish full
protocol compatibility. Some product capabilities described in IDEA.md remain
unavailable. Metrics routes serve authenticated Prometheus, Grafana, and Loki
status responses. Rate-limit cache metrics and category-level Grafana panels
are available; SQLite busy/write-wait metrics, metrics for any other
application cache, and Loki delivery are not implemented. Local rate-limit
counters are persisted to `rate_limits` in `server.db` every 30 seconds and on
shutdown, then restored at startup. When Redis is unavailable, the in-process
fallback restores the last durable counters; a crash can lose up to 30 seconds
of requests.

The administration UI includes GeoIP, blocklist, allowlist, blocked-IP, and
cluster-node management pages. Startup database failures expose maintenance
status and retry details. Cluster join tokens, encrypted bootstrap, explicit
node leave, and shared-database heartbeat reporting are implemented.

The public consent banner supports server-rendered accept, decline, and
preferences choices, with CSRF protection and compliance audit events. OpenAPI
JSON is available at `/api/swagger`, with the interactive Swagger UI at
`/server/docs/swagger`; the page links directly to the JSON spec without
JavaScript. Bearer-protected MCP routes are available. GraphiQL is available at
`/server/docs/graphql`; its anonymous schema includes public image search and
repository tag metadata. Visitor-personalized preference reads,
preference-import GETs, the GraphQL transport route itself, and redirect-only
GETs are not GraphQL fields. The current schema is partial; other public REST
reads do not yet have GraphQL fields.

## Links

- Repository: [webappsgo/casreg](https://github.com/webappsgo/casreg)
- Project license: [MIT](https://github.com/webappsgo/casreg/blob/main/LICENSE.md)
- Runtime Swagger UI: `/server/docs/swagger` (route only; this documentation
  is hosted separately from a running casreg server)
- Runtime GraphiQL explorer: `/server/docs/graphql` (route only)
