# Security

casreg is in development. Review the implementation and deployment environment
before exposing an instance to an untrusted network.

## Route access

- Health and the support documentation endpoints are public.
- Login, registration, and refresh are public authentication endpoints.
- Browser account pages use session authentication. Management API routes use
  bearer-token authentication, with selected profile and preference routes
  also available to browser sessions.
- Server administration API and pages require an admin session and server-admin
  authorization.
- OCI V2 routes use optional authentication; whether a registry permits
  anonymous access depends on its policy.

See [API](api.md) for the route list. When metrics are enabled, the Prometheus,
Grafana, and Loki endpoints require their service-specific bearer token unless
unauthenticated metrics access is explicitly enabled. Tokens belong in the
`Authorization` header; query-string credentials are rejected. The Loki
endpoint reports a disabled sender state, and metrics do not imply that Loki
delivery is active.

## Secrets and sessions

The application creates cookie-signing and CSRF secrets and stores them in the
database. Use HTTPS at the deployment boundary, restrict access to the
database/storage paths, and protect the initial setup token. Do not put real
credentials in configuration examples or logs.

## Network settings

Configure `CASREG_CORS_ALLOWED_ORIGINS` with the intended browser origins and
`CASREG_TRUSTED_IPS` only for trusted proxy/client addresses. Do not trust
forwarded headers from arbitrary clients. The server binds to `0.0.0.0` by
default; firewall or proxy it as appropriate.

## Security reporting and discovery

The server provides a public security page at `/server/security`, a disclosure
policy at `/server/security/policy`, and `/.well-known/security.txt`. The
machine-readable file currently directs reports to the casreg GitHub Security
Advisories form, links to the disclosure policy, and sets an expiry one year
from generation. The `Policy` value is built from the request's public origin.
`/.well-known/llms.txt` and `/llms.txt` publish a plain-text service summary.
These endpoints do not replace the deployment operator's own security
contact or disclosure process.
