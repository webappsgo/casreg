# Integrations

## OCI Distribution V2

The server includes a partial `/v2/` interface for registry version, manifests,
blobs, uploads, and tag listing. See [API](api.md#oci-distribution-v2).
Compatibility with arbitrary OCI clients is not established.

## Incus and simplestreams

The server exposes Incus-compatible metadata, image, alias, export, and
operation routes under `/1.0/`. These routes use the server's authenticated
identity and image access rules. Public simplestreams discovery is available
at `/streams/v1/index.json` and `/streams/v1/images.json`; public image files
are served from `/streams/v1/images/{fingerprint}/{file}`. The client supports
Incus image push, pull, copy, tag, and removal operations. See the
[API route reference](api.md#incus-and-simplestreams) for methods and access
details. The implemented subset does not claim full Incus or simplestreams
protocol compatibility.

## Database and storage

The configuration model includes SQLite and external database settings. Local
and S3-compatible blob storage are implemented. S3 requires an existing bucket
and static credentials. Linux NFS storage uses a pre-mounted export and checks
that the mounted source matches configuration; other operating systems do not
yet verify NFS mounts. Redis configuration is present, but a complete
Redis-backed distributed deployment is not available.

## External services and protocols

OIDC, LDAP, and SAML sign-in flows are available for configured, enabled
providers, including account onboarding and provider-specific identity
mapping. Public LDAP and SAML provider catalogs support login selection.
Server-admin APIs can read and manage provider configuration with secrets
redacted. They support provider creation, updates, deletion, connection tests,
SAML metadata, and certificate actions; uploaded SAML private keys are
encrypted at rest. Federation discovery is not enabled, and there is no
OAuth/OIDC discovery metadata or native application association file.

Server administrators can create, inspect, update, and delete webhook
configuration through the API. Webhook delivery and retry processing are not
implemented, so configured webhooks do not deliver events. SMTP settings and
email test actions are available; configure and test SMTP before relying on
notification delivery.

The public `GET /api/autodiscover` endpoint and versioned `GET /api/{version}`
root return the same discovery document with the application name and version,
current API version, the request origin followed by configured `DOMAIN` and
qualified trusted-proxy origins, plus the verified CLI binaries provisioned
in the server's CLI directory and the configured minimum CLI version.
Duplicate origins are removed, and Tor/I2P requests omit overlay origins from
`urls`. Agent update fields are omitted because this project has no agent.
The trailing-slash versioned root redirects to the canonical path. These
endpoints do not return secrets or configuration.
`/.well-known/llms.txt` and `/llms.txt` return a plain-text service summary;
`/.well-known/change-password` directs browsers to the account password page
or password recovery according to sign-in state. See [Security](security.md)
for `/.well-known/security.txt` and the security reporting pages.

The public provider catalogs are `GET /api/{version}/server/auth/ldap` and
`GET /api/{version}/server/auth/saml`; they return only enabled provider names
and display names. Server-admin provider metadata is available under
`/api/{version}/server/{admin_path}/security/auth/{oidc|ldap|saml}/providers`.
Provider configuration, mutation, connection tests, SAML metadata, and
certificate actions are supported. Webhook configuration CRUD is available under
`/api/{version}/server/{admin_path}/webhooks`, but it does not trigger event
delivery.

The route-derived MCP service is available at `/mcp`, `/api/mcp`, and
`/api/{version}/server/mcp`; it requires a bearer token. The help page at
`/server/help/mcp` lists the read-scoped tools currently exposed from the API
route registry. `RouteRegistry` owns mounted HTTP declarations, while the
composed Help and Preferences `PageRegistry` entries drive their hub links and
the public sitemap page set. OpenAPI JSON is available at `/api/swagger` and
`/api/{version}/server/swagger`. The query-only GraphQL API is available at
`/api/graphql` and `/api/{version}/server/graphql`; its locally hosted GraphiQL
explorer is at `/server/docs/graphql`. Its current public read schema is
partial: it exposes health and information pages, filtered user and
organization data, public image search, and public repository tag metadata.
Visitor-personalized preference reads, preference-import GETs, the GraphQL
transport itself, and redirect-only GETs are not GraphQL fields. Other public
REST reads still have no GraphQL equivalent in the current schema. The
interactive Swagger UI is at `/server/docs/swagger` and loads the versioned
OpenAPI spec;
the spec is also available at `/api/swagger` for clients without JavaScript.
