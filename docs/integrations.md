# Integrations

## OCI Distribution V2

The server includes a partial `/v2/` interface for registry version, manifests,
blobs, uploads, and tag listing. See [API](api.md#oci-distribution-v2).
Compatibility with arbitrary OCI clients is not established.

## Database and storage

The configuration model includes SQLite and external database settings. Local
and S3-compatible blob storage are implemented. S3 requires an existing bucket
and static credentials. Linux NFS storage uses a pre-mounted export and checks
that the mounted source matches configuration; other operating systems do not
yet verify NFS mounts. Redis configuration is present, but a complete
Redis-backed distributed deployment is not available.

## External services and protocols

There is no enabled external identity provider, OAuth/OIDC discovery service,
native application association file, webhook integration, or federation
protocol. The server does expose `/.well-known/security.txt`,
`/.well-known/llms.txt`, `/llms.txt`, and `/.well-known/change-password`; see
[Security](security.md) for their purpose. SMTP settings exist, but
notification delivery should not be assumed operational. The Swagger route
redirects to `/server/docs/swagger`, but that documentation page is not
currently served. GraphQL is not implemented; the sitemap's GraphQL URL is not
a functioning endpoint.
