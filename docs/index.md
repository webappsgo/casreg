# casreg documentation

casreg is a Go service for OCI image registry management. AI.md defines
implementation requirements and IDEA.md defines product behavior. Some planned
product areas remain in progress; see
[current limits](#current-implementation-limits) and TODO.AI.md.

## Start here

- [Installation](installation.md)
- [Configuration](configuration.md)
- [HTTP API](api.md)
- [Command line client](cli.md)
- [Administration](admin.md)
- [Public information pages](api.md#public-information-pages)
- [Security](security.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translation](translating.md)

## Current implementation limits

The service includes account, organization, registry metadata, repository
metadata, support tickets, partial OCI Distribution V2, and server-rendered
public and administrative pages. A scan request is queued as a database
record; it does not run a scanner. Local filesystem and S3-compatible storage
are implemented. Linux NFS storage requires a pre-mounted export whose source
matches configuration; mount management and non-Linux NFS verification are
not implemented. Some product capabilities described in IDEA.md remain
unavailable. Metrics routes serve authenticated Prometheus, Grafana, and Loki
status responses, but SQLite busy/write-wait and cache metrics, full dashboard
coverage, and Loki delivery are not implemented. Consult TODO.AI.md for the
remaining implementation work.

The public consent banner supports server-rendered accept, decline, and
preferences choices, with CSRF protection and compliance audit events. OpenAPI
JSON is available at `/api/swagger`, with the interactive Swagger UI at
`/server/docs/swagger`; the page links directly to the JSON spec without
JavaScript. Bearer-protected MCP routes are available. GraphiQL is available at
`/server/docs/graphql`; its anonymous schema includes public image search and
repository tag metadata but does not yet mirror every public REST read.

## Source and license

The source repository is [webappsgo/casreg](https://github.com/webappsgo/casreg).
The project license is [MIT](https://github.com/webappsgo/casreg/blob/main/LICENSE.md).
