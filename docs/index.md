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
- [Security](security.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translation](translating.md)

## Current implementation limits

The server has account, organization, registry metadata, repository metadata,
tag metadata, support-ticket, and partial OCI Distribution V2 routes. A scan
request is queued as a database record; it does not run a scanner. The local
storage backend is the implemented backend. S3 and NFS support, a complete OCI
client, and many product capabilities described in IDEA.md are not available
yet. Selecting S3 or NFS storage fails configuration validation before startup.
The metrics route currently rejects requests instead of serving Prometheus
metrics. Consult the implementation before relying on a feature flag as proof
that its feature is operational.

## Source and license

The source repository is [webappsgo/casreg](https://github.com/webappsgo/casreg).
The project license is [MIT](https://github.com/webappsgo/casreg/blob/main/LICENSE.md).
