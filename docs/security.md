# Security

Review the implementation limits and deployment environment before exposing an
instance to an untrusted network. The security controls documented here do not
imply that unfinished integrations are operational.

## Route access

- Health and the support documentation endpoints are public.
- Login, registration, and refresh are public authentication endpoints.
- Browser account pages use session authentication. Management API routes use
  bearer-token authentication, with selected profile and preference routes
  also available to browser sessions.
- Server administration pages require a server-admin session. The
  server-administration API requires a server-admin bearer token and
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

Password requirements, expiry, and history are configured under
`server.security.password`. Expired and temporary passwords enter a restricted
login session that can log out, refresh CSRF state, and submit a forced
password change. A successful reset invalidates the account's existing
sessions and API tokens. Email verification, account activation, and password
reset links are one-shot credentials: their pages set `Cache-Control:
no-store` and `Referrer-Policy: no-referrer`. Invalid or replayed links return
a generic 404, and the token is not included in the response body or canonical
URL.

## Network settings

Configure `CASREG_CORS_ALLOWED_ORIGINS` with the intended browser origins and
`CASREG_TRUSTED_IPS` only for trusted proxy/client addresses. Do not trust
forwarded headers from arbitrary clients. The server binds to `0.0.0.0` by
default; firewall or proxy it as appropriate.

## Security reporting and discovery

The server provides public security pages at `/server/security`,
`/server/security/policy`, and `/server/security/thanks`, plus
`/.well-known/security.txt`. The
machine-readable file lists GitHub private vulnerability reporting first, then
the instance report form when enabled and a safe request origin resolves, and
the configured security email last. The instance form link carries a rotating
48-hour identifier; the raw identifier is never persisted. `Policy` and form
links use the request's resolved public origin. Security reports are persisted
with AES-256-GCM encrypted report and contact data and receive a one-use-per-day
researcher status link. The researcher status page and public acknowledgments
page/API and the authenticated HTML and Bearer API operator triage routes are
available. Status-link pages are non-cacheable, suppress referrers, and return
a generic 404 for invalid tokens. Report detail decryption is audited without
storing report contents in the audit log. The project GPG keypair,
researcher-key encryption, encrypted notification delivery, and retention job
remain incomplete.
`/.well-known/llms.txt` and `/llms.txt` publish a plain-text service summary.
Let's Encrypt HTTP-01 validation uses
`/.well-known/acme-challenge/{token}`; only an active challenge token returns
its text response, and missing or expired tokens return `404`. The application
also serves `/.well-known/change-password`, `/.well-known/security.txt`,
`/.well-known/llms.txt`, and the `/llms.txt` alias. Other unimplemented
`/.well-known/*` paths return `404`; the namespace has no directory listing.
