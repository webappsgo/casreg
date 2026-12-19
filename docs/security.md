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

Passkeys are available when `server.security.passkeys_enabled` is enabled. A user or
administrator can register multiple WebAuthn credentials, name them, and
revoke them individually from the account security page. Registration returns
a fresh recovery-key set once; the credential stays unusable for login until
the owner acknowledges that set. A passkey can be a primary login method or a
second factor after password login. Assertion challenges are short-lived and
single-use, and are checked against the resolved request origin and relying
party ID. Sensitive user data operations require a fresh password and, when
configured, a fresh TOTP or passkey proof bound to the current session.

Configured OIDC, LDAP, and SAML providers can authenticate regular users and
server administrators according to the provider's user and role mappings.
Providers are managed by server administrators under
`/server/{admin_path}/security/auth/`. OIDC and SAML sign-in use a browser
redirect; LDAP uses a provider-specific login form. A new external user must
confirm a username on first sign-in, even when the mapped name is available.
Every new external Server Admin also sets and confirms a local fallback
password during that step. The password follows the configured account policy
and remains available when the identity provider is down.
External identities match the provider source and stable external ID, not a
mutable username or email address. Removing an external administrator from all
configured admin groups disables the existing admin account, revokes its admin
sessions and API tokens, and preserves its identity record. Sign-in then
continues as the existing regular-user account or, when auto-registration is
enabled, through first-login username confirmation. Restoring the admin group
reuses the same admin account.
The API client flow uses short-lived, single-use transactions to hand browser
authentication back to the client. See [Integrations](integrations.md) and
[API](api.md#authentication) for the routes and flow details.

## Network settings

Configure `web.cors` with the intended browser origins and `proxy.trusted` with
only the IP addresses and CIDRs of trusted proxies. DNS names are rejected.
Do not trust forwarded headers from arbitrary clients. The server binds to `[::]` by
default, accepting IPv4 through dual-stack where supported; it falls back to
`0.0.0.0` when IPv6 is unavailable. Firewall or proxy it as appropriate.

`security.allowlist` is a separate client bypass list. Use entries such as
`{ cidr: 192.0.2.0/24, description: Office }` to skip IP blocks, blocklists,
rate limits, GeoIP country blocking and login lockout counters. This never
skips authentication, API token validation, CSRF protection or path checks.
Configuration entries appear as read-only rows in the admin allowlist; entries
added by an administrator are stored in the shared security allowlist table.

The security log can use the Fail2ban-compatible format. The administrator's
Fail2ban page and API generate a filter and jail file for manual installation;
casreg never edits Fail2ban configuration or changes firewall state. The
generated routes are available only while `log.security.type` is `fail2ban`.

Browser state-changing requests use CSRF tokens and same-site cookies. When a
request supplies an `Origin`, the server checks it against its own configured
or trusted learned origins; it never treats the request `Host` alone as proof
that an origin belongs to the server. MCP and browser WebSocket handshakes use
the same own-origin check, while MCP may also use an explicitly allowed CORS
origin. A wildcard CORS setting does not make an origin an own origin.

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
storing report contents in the audit log. Browser-report log entries include
the full resolved client IP for investigation and abuse blocking. The project GPG keypair,
researcher-key encryption, encrypted notification delivery, and retention job
remain incomplete.
`/.well-known/llms.txt` and `/llms.txt` publish a plain-text service summary.
Let's Encrypt HTTP-01 validation uses
`/.well-known/acme-challenge/{token}`; only an active challenge token returns
its text response, and missing or expired tokens return `404`. The application
also serves `/.well-known/change-password`, `/.well-known/gpc.json` (public
JSON declaring GPC support and the build date), `/.well-known/security.txt`,
`/.well-known/llms.txt`, and the `/llms.txt` alias. When a security-report
public key is configured, `/.well-known/pgp-key.asc` serves its ASCII-armored
form; otherwise that path returns `404`. Other unimplemented `/.well-known/*`
paths return `404`; the namespace has no directory listing.
# Account data requests

Data export files are encrypted with the instance encryption key and stored
with owner-only permissions. A download is available only to the requesting
account and expires seven days after readiness. Deletion requires recent
identity verification, explicit confirmation, and a 24-hour cooling-off
period. The account can cancel while the request remains queued. Organization
ownership must be transferred before deletion can be requested.
Deletion also removes account-owned avatar and support-ticket attachment
objects from storage. The request stays processing until those file cleanups
succeed.

While signed in, the owner can review an individual request at
`/users/data/requests/{request_id}`. After account removal, the separate
`/users/data/requests/{request_id}/status` page accepts the one-time capability
without placing that token in the URL.

The deletion status capability is a one-time random token. Only its SHA-256
hash is stored, and the token is never placed in a URL or log. Consent history
is bound to the account and records decisions as append-only events.
