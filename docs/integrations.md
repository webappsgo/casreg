# Integrations

## OCI Distribution V2

The server includes a partial `/v2/` interface for registry version, manifests,
blobs, uploads, and tag listing. See [API](api.md#oci-distribution-v2).
Compatibility with arbitrary OCI clients is not established.

## Database and storage

The configuration model includes SQLite and external database settings. Local
storage is implemented. Selecting S3 or NFS currently fails configuration
validation before startup; those backends are not available. Redis
configuration is present, but a complete Redis-backed distributed deployment
is not documented as available.

## External services and protocols

There is no enabled external identity provider, OAuth/OIDC discovery service,
native application association file, webhook integration, federation protocol,
or `/.well-known/` endpoint in the current router. SMTP settings exist, but
notification delivery should not be assumed operational. The Swagger route is
registered, but its current redirect target is not a served documentation page.
