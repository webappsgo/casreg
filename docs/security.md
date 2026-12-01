# Security

casreg is in development. Review the implementation and deployment environment
before exposing an instance to an untrusted network.

## Route access

- Health and the support documentation endpoints are public.
- Login, registration, and refresh are public authentication endpoints.
- Account, token, organization, registry, repository, tag, scan, and ticket
  endpoints use bearer-token authentication.
- Server administration API and pages require an admin session and server-admin
  authorization.
- OCI V2 routes use optional authentication; whether a registry permits
  anonymous access depends on its policy.

See [API](api.md) for the route list. The metrics route currently responds with
unauthorized status and does not expose metrics.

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

## Security reporting

No dedicated security-reporting endpoint or published disclosure address is
currently configured in this repository. Report vulnerabilities privately to
the repository maintainers rather than posting exploit details publicly.
