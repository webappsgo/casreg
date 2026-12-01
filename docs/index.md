# casreg documentation

casreg is an in-development Go service for OCI image registry management. This
documentation describes the routes and settings currently present in the
repository. Several advertised product areas are not complete; see
[current limits](#current-implementation-limits).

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

The server has account, organization, registry metadata, repository metadata,
tag metadata, support-ticket, partial OCI Distribution V2, and server-rendered
public image and information pages. The About, Privacy, Terms, and Help pages
also have versioned JSON routes. A scan request is queued as a database record;
it does not run a scanner. Local filesystem storage is the implemented
backend. S3-compatible storage is implemented. Linux NFS storage requires a
pre-mounted export whose source matches configuration; mount management and
non-Linux NFS verification are not implemented. Many product capabilities
described in IDEA.md remain unavailable. Metrics routes serve authenticated Prometheus, Grafana, and
Loki status responses, but SQLite busy/write-wait and cache metrics, full
dashboard coverage, and Loki delivery are not implemented. Consult the
implementation before relying on a feature flag as proof that its feature is
operational.

## Source and license

The source repository is [webappsgo/casreg](https://github.com/webappsgo/casreg).
The project license is [MIT](https://github.com/webappsgo/casreg/blob/main/LICENSE.md).
