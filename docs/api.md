# HTTP API

The default API prefix is `/api/v1`; change the version with
`server.api_version`. AI.md and IDEA.md define the route and behavior
contracts. Authenticated API routes require the documented account or bearer
credentials. Authentication and public documentation routes do not require
one. Server administration browser pages require an admin session. The
separate server administration API requires a server-admin bearer token.
JSON error messages follow the request language resolved from `?lang=`, the
`lang` cookie, `Accept-Language`, and the configured default.

## Health and documentation

| Method | Path | Access |
|---|---|---|
| GET | `/api/{version}` | Public discovery document; same envelope as `/api/autodiscover` |
| GET | `/api/autodiscover` | Public client discovery metadata |
| GET | `/api/{version}/cli/binaries/{filename}` | Public verified CLI binary; requires a bearer token when `cli.binary_download.require_auth` is enabled |
| GET | `/server/healthz` | Public health page |
| HEAD | `/server/healthz` | Header-only public health status |
| GET | `/api/healthz` | Public JSON health alias |
| HEAD | `/api/healthz` | Header-only health alias |
| GET | `/api/{version}/server/healthz` | Public JSON health status |
| HEAD | `/api/{version}/server/healthz` | Header-only public health status |
| GET, HEAD | `/api/{version}/server/healthz.txt` | Public plain-text health status |
| GET | `/server/docs/graphql` | Themed GraphiQL explorer in the shared public page shell |
| GET, POST | `/api/{version}/server/graphql` | Anonymous, read-only GraphQL queries; GET accepts `query`, optional `variables`, and `operationName` |
| GET, POST | `/api/graphql` | Direct alias to the current versioned GraphQL query handler |
| GET | `/server/docs` and `/server/docs/{id}` | Documentation page |
| GET, HEAD, POST | `/server/preferences` | Guest preference page and CSRF-protected save form |
| POST | `/server/consent` | CSRF-protected consent choice; redirects to a safe local referrer |
| GET, HEAD | `/support/docs` and `/support/docs/{id}` | Searchable knowledge base and article pages |
| POST | `/support/docs` | Support agent article authoring form |
| POST | `/support/mode` | Enter or exit agent support mode |
| GET, HEAD | `/support/verify?token={token}` | Read-only guest ticket verification page; confirmation requires POST |
| POST | `/support/verify?token={token}` | CSRF-protected guest email confirmation or ticket reply |
| GET, HEAD | `/support/tickets` | Authenticated ticket list and submission form |
| POST | `/support/tickets` | Create a ticket from the server-rendered form; signed-in users need the `write` permission |
| GET, HEAD | `/support/tickets/{id}` | Owner or support staff ticket conversation |
| POST | `/support/tickets/{id}/comments` | Add a public reply or staff-only internal note |
| POST | `/support/tickets/{id}/resolve` | Support staff resolution form |
| POST | `/support/tickets/{id}/reopen` | Owner or administrator reopen form |
| GET | `/api/{version}/support/docs` | Public articles; agents also see internal articles; supports `q` and `category` |
| GET | `/api/{version}/support/docs/{id}` | Public or authorized internal article |
| POST, PUT | `/api/{version}/support/docs[/{id}]` | Support article create and update; admins publish |
| DELETE | `/api/{version}/support/docs/{id}` | Admin article archive |
| POST | `/api/{version}/support/guest-tickets` | Create a guest request pending email verification |
| GET, HEAD | `/api/{version}/support/verify` | Read-only guest ticket status; bearer token may be supplied in `Authorization` |
| POST | `/api/{version}/support/verify` | Confirm guest email or post a reply using `action=verify|reply`; send the guest link token as a Bearer token |
| POST, PUT | `/api/{version}/support/tickets/drafts[/{id}]` | Save or update a private draft |
| POST | `/api/{version}/support/tickets/{id}/submit` | Submit an owned draft |
| POST | `/api/{version}/support/tickets/{id}/attachments` | Upload an allowed ticket attachment within the configured size limit |
| GET | `/api/{version}/support/tickets/{id}/attachments/{aid}` | Download an authorized attachment |
| POST | `/api/{version}/support/bot/prescreen` | Deterministic keyword suggestions for ticket creation |
| GET, POST | `/api/{version}/support/chat/sessions/{id}` | Retrieve transcript or post a message |
| GET | `/api/{version}/support/chat/status` | Chat availability |
| POST | `/api/{version}/support/chat/sessions` | Start an assigned chat session |
| POST | `/api/{version}/support/chat/sessions/{id}/end` | End a chat session |
| POST | `/api/{version}/support/chat/sessions/{id}/transfer` | Transfer a chat to an available agent |
| GET, POST, PUT, DELETE | `/api/{version}/support/canned[/{id}]` | List and manage canned responses |
| GET | `/api/{version}/support/agents` | List support agents and availability |
| PUT | `/api/{version}/support/agents/me/status` | Set agent presence and profile |
| PUT | `/api/{version}/support/agents/me/mode` | Toggle support mode |
| GET | `/api/{version}/support/metrics` | Admin support queue metrics |
| GET | `/server/metrics[/{service}]` | Internal; independent service bearer token |
| GET | `/api/{version}/server/metrics[/{service}]` | Internal; same service handlers |
| GET | `/api/metrics[/{service}]` | Internal; unversioned service alias |
| GET | `/metrics[/{service}]` | Internal; root aliases enabled by default |

The discovery document lists the request origin first, followed by configured
`DOMAIN` origins and qualified trusted-proxy origins, with duplicates removed.
Tor and I2P request origins are omitted from `urls`; exposed overlay addresses
are returned in their dedicated fields. `cli_versions` contains only binaries
provisioned in the configured CLI directory whose SHA-256 matches the manifest;
`cli_min_version` is the configured minimum accepted client version.

## Public information pages

The server-rendered public browser surface includes the landing, search, image,
profile, information, security, support, and discovery pages below. Public
profile and image visibility follows each resource's access policy.

| Page | Route |
|---|---|
| Landing page | `/` |
| Search | `/search` |
| Image detail | `/images/{registry}/*` |
| User profile | `/users/{username}` and `/{username}` vanity route |
| Organization profile | `/orgs/{slug}` |
| Sitemap and crawler rules | `/sitemap.xml`, `/robots.txt` |
| Atom and RSS feeds | `/feed.xml`, `/rss.xml` |
| Security contact file | `/.well-known/security.txt` |
| Global Privacy Control declaration (GET, HEAD) | `/.well-known/gpc.json` (public JSON with `gpc: true` and the build date in `lastUpdate`) |
| Plain-text service summary | `/.well-known/llms.txt` and `/llms.txt` |
| Change password discovery | `/.well-known/change-password` |

The server renders these pages as HTML and exposes a matching public JSON route
under the versioned API prefix. Sending `Accept: application/json` to the page
route returns the same JSON document as its API pair.

| Page | HTML path | JSON path |
|---|---|---|
| About | `/server/about` | `/api/{version}/server/about` |
| Privacy | `/server/privacy` | `/api/{version}/server/privacy` |
| Terms | `/server/terms` | `/api/{version}/server/terms` |
| Help | `/server/help` | `/api/{version}/server/help` |
| Data protection contact | `/server/dpo` | `/api/{version}/server/dpo` |
| Contact and reporting form | `/server/contact` | `/api/{version}/server/contact` |
| Security reporting overview | `/server/security` | `/api/{version}/server/security` |
| Security disclosure policy | `/server/security/policy` | `/api/{version}/server/security/policy` |
| Security acknowledgments | `/server/security/thanks` | `/api/{version}/server/security/thanks` |
| Researcher report status | `/server/security/report/{tracking_id}?token=...` | None; the emailed status token is single-use per UTC day |

The contact API `GET` returns the active form fields, CAPTCHA descriptor,
single-use form token, available report types, request-aware `security_url`,
and public `abuse_email` when configured. Its `POST` uses a two-step review
and confirmation flow; only the confirmation sends or stores a report.
Security report status links are token-gated one-shot daily reads and have no
API mirror.

## Account and support browser pages

These page families complement the public information pages above. Mutating
browser actions use CSRF-protected forms; API equivalents and exceptions are
documented in the account, organization, and support sections below.

| Page family | Routes |
|---|---|
| Authentication | `/server/auth/login`, `/server/auth/passkey`, `/server/auth/2fa`, `/server/auth/register`, `/server/auth/password/forgot`, `/server/auth/password/reset/{token}`, `/server/auth/password/change-required`, `/server/auth/username/forgot`, `/server/auth/verify/{token}`, `/server/auth/activate/{token}`, `/server/auth/invite/{user|server}/{token}`, `/server/auth/external/username` |
| User account | `/users`, `/users/settings`, `/users/settings/{privacy|appearance|notifications}`, `/users/settings/email`, `/users/tokens`, `/users/notifications`, `/users/security`, `/users/security/{password|sessions|2fa|recovery|passkeys}` |
| User data and consent | `/users/data/export`, `/users/data/export/{id}`, `/users/data/requests/{request_id}`, `/users/data/requests/{request_id}/status`, `/users/consents` |
| Organizations (when enabled) | `/orgs`, `/orgs/new`, `/orgs/{slug}`, `/orgs/{slug}/{settings|members|members/invite|tokens|email|security|security/sessions|security/audit|security/audit/export}`, `/orgs/invite/accept/{token}`, `/orgs/{slug}/email/verify/{token}` |
| Support | `/support/docs`, `/support/docs/{id}`, `/support/verify`, `/support/tickets`, `/support/tickets/{id}` |
| Server documentation | `/server/docs`, `/server/docs/{id}`, `/server/help/mcp` |
| Guest preferences | `/server/preferences`, `/server/preferences/sync` |

Organization and account page routes are feature-gated where required. Form
actions, WebSocket upgrades, and downloads may have separate routes but do not
render another page.

The About, Terms, and Help JSON responses use the standard public-page
envelope with `title`, `content` (Markdown), and `format` (`markdown`). Privacy
uses a structured policy object instead: `summary`, `cookies`, `data`,
`tracking`, `retention`, `third_party`, `content`, and the sanitized operator
`extension`. Its `content.data_usage` is the complete built-in disclosure and
changes with `privacy.data.sold`; `cookies.analytics.description` combines the
translated analytics description with the matching sold/not-sold suffix. The
`ccpa` object is present only when data is sold. The HTML privacy page also
renders the built-in collection, usage, and security disclosures before any
operator extension. Consent banner text, policy link, button labels,
visibility, and offered preference/analytics categories are configured under
`privacy.*`; the public banner appears on HTML pages until the browser
records a valid choice. `POST /server/consent` accepts the
CSRF-protected `choice=accept`, `choice=decline`, or `choice=save` form and
stores the result in the server-readable `cookie_consent` cookie. The guest
preferences form at `/server/preferences` also offers configured consent
categories and local theme/language choices.

The DPO JSON response contains `name`, `email`, and `privacy_url`. The email
uses the configured DPO address, falling back to the general contact address;
when neither is configured, both contact fields are empty. `privacy_url` is
absolute when the request origin or configured `DOMAIN` resolves, and `null`
otherwise. The HTML page links to the privacy policy and, when no address is
configured, the security information page. It never links to the report form.

The GraphQL endpoint uses the standard GraphQL `data` and `errors` response
shape. It accepts JSON POST bodies up to 1 MiB and limits query size to 16 KiB,
100 selected fields, and 12 selection levels. Mutations are rejected. Its
current public schema includes health, standard information pages, support
documentation, filtered public user and organization data, public image search,
and public repository metadata with safe tag summaries. `searchImages` accepts
optional `query`, `os`, `architecture`, `page`, and `limit` arguments;
`publicImage` accepts a registry and repository name. Private registries and
repositories are omitted. Visitor-personalized preference reads and the GET
that imports preferences by writing cookies are not GraphQL fields; neither
are the GraphQL transport route, redirect-only GET routes, or API description
documents. The typed `apiRoot` field exposes the versioned API root discovery
document. The schema is partial: other public REST reads do not yet have
GraphQL fields. A GET without a `query` returns usage text.
The GraphiQL page and its pinned React/GraphiQL assets are served locally, and a
native GET form remains available with JavaScript disabled.

Metrics services are `prometheus` (default), `grafana`, and `loki`. Their
independent bearer tokens are generated and stored in `secrets.yml`. Prometheus
currently exports application/runtime, HTTP, database query, latency, error,
connection-pool, scheduler execution, rate-limit decisions, user/token business
gauges, and configured system CPU/memory/disk metrics. Cache hit/miss/eviction/
size metrics cover in-memory rate-limit buckets; SQLite busy/write-wait and
application cache metrics remain unfinished. Grafana returns an importable
schema-42 dashboard with a Prometheus datasource variable and panels for HTTP,
database, cache, scheduler, system, and business metrics.
Loki reports `disabled` until outbound Loki delivery is implemented. The root
aliases can be disabled with `server.metrics.root.enabled: false`.
Server administrators can read and update the shared metrics controls at
`/api/{api_version}/server/{admin_path}/metrics`; changes in Cluster Mode are
stored in `srv_config` and propagated to each node. Service tokens remain in
`secrets.yml` and are not returned by this settings endpoint.

Health JSON reports configured application mode, persisted lifetime request
totals, a rolling 24-hour count, and the number of in-flight requests. Health
and metrics scrapes do not contribute to request totals. Totals are flushed to
the database every 30 seconds and during graceful shutdown. Cached probes
cover the database, configured Redis, disk write/free space, OCI storage
availability, and scheduler heartbeat. During startup database failures, health reports maintenance mode,
recovery attempts and the retry schedule while initialization is retried.
Blocklist and GeoIP manager checks are published when those datasets are
enabled, including a degraded check when a manager cannot initialize. The
cached health response also reports cluster connectivity and
primary state, Tor and I2P feature state, and pending-restart reasons. Tor and
I2P hostnames are included only when their respective exposure settings are
enabled. `features.cache.fallback` is true only when an
external Redis backend is configured, its counter operations fail, and the
local rate-limit counters successfully serve requests; a failed health probe by
itself does not report an active fallback. Those fallback counters are
held in memory and flushed to `rate_limits` in `server.db` every 30 seconds and
on shutdown, then restored at startup. When Redis is unavailable, each process
uses the locally restored counters; a crash can lose up to 30 seconds of
requests, and this fallback is not shared across instances.
The direct `/healthz` alias is disabled by default and can be enabled with
`server.healthz.root.enabled: true`; it maps to the same handler without a
redirect.

Administrator display preferences are stored per account and applied by the
server-rendered admin pages. Guest preferences are managed at
`/server/preferences`; the API mirror is `GET` and `POST
/api/{version}/server/preferences`. Preference export is available at
`/server/preferences/sync` and its API mirror is read-only. SERVER projects do
not register `/server/preferences/tokens`; that page is reserved for
API/HYBRID owner-token models. Regular users manage their own tokens at
`/users/tokens` through an authenticated browser session or versioned API.
Browser user sessions are available through the shared login flow.

## Authentication

| Method | Path | Access |
|---|---|---|
| POST | `/api/{version}/server/auth/login` | Public |
| POST | `/api/{version}/server/auth/2fa` | Public; requires a valid partial token |
| POST | `/api/{version}/server/auth/passkey/challenge` | Public; starts discoverable login or a partial-session second-factor ceremony |
| POST | `/api/{version}/server/auth/passkey/verify` | Public; consumes a one-time assertion challenge |
| POST | `/api/{version}/server/auth/recovery/use` | Public; consumes a one-time recovery key and partial token |
| POST | `/api/{version}/server/auth/password/forgot` | Public; sends a reset link when a verified account matches, with a generic response |
| POST | `/api/{version}/server/auth/password/reset` | Public; consumes a one-time token and invalidates existing user sessions and API tokens |
| POST | `/api/{version}/server/auth/password/change-required` | Restricted authenticated session; changes the password and rotates the session row |
| POST | `/api/{version}/server/auth/username/forgot` | Public; sends a username reminder to a verified matching address, with a generic response |
| POST | `/api/{version}/server/auth/register` | Public (when multi-user is enabled and registration mode is `open`) |
| POST | `/api/{version}/server/auth/verify` | Public; consumes a single-use email verification token |
| POST | `/api/{version}/server/auth/refresh` | Public |
| GET | `/api/{version}/server/auth/check` | Bearer only; returns the credential kind, never the token |
| GET | `/api/{version}/server/auth/oidc/{provider}` | Begin OIDC login; returns a browser redirect URL and short-lived request ID |
| POST | `/api/{version}/server/auth/oidc/{provider}/callback` | Exchange the browser-completed OIDC transaction for a session token |
| GET | `/api/{version}/server/auth/ldap` | List enabled LDAP providers and display names |
| POST | `/api/{version}/server/auth/ldap/{provider}` | Authenticate against LDAP; a new account may require browser username confirmation |
| POST | `/api/{version}/server/auth/ldap/{provider}/exchange` | Exchange a completed LDAP onboarding transaction for a session token |
| GET | `/api/{version}/server/auth/saml` | List enabled SAML providers and display names |
| GET | `/api/{version}/server/auth/saml/{provider}` | Begin SAML login; returns a browser redirect URL and short-lived request ID |
| GET | `/api/{version}/server/auth/saml/{provider}/metadata` | Return service-provider metadata XML |
| POST | `/api/{version}/server/auth/saml/{provider}/exchange` | Exchange the browser-completed SAML transaction for a session token |
| POST | `/api/{version}/server/auth/saml/{provider}/slo` | End the current session and return an optional IdP logout redirect URL |

Successful API login returns an `adm_` server-admin or `usr_` regular-user
Bearer token named `login` with the configured JWT expiry (24 hours by
default); the server stores only its SHA-256 hash. When an account has TOTP
enabled, password login returns
`requires_2fa` and a five-minute, one-time `partial_token`; it does not create
a full API token. Send
that token with a six-digit code to `POST
/api/{version}/server/auth/2fa`, or with a one-time recovery key to `POST
/api/{version}/server/auth/recovery/use`. Successful completion returns the
normal `usr_` or `adm_` API token. Failed proofs return the
same generic credential error as a wrong password. Recovery-key completion
also returns the number of unused recovery keys. The browser login uses
`/server/auth/2fa` and `/server/auth/recovery/use` with the HttpOnly partial
session cookie; successful verification creates the browser session and
redirects to the account or admin landing page.
Passkey sign-in is available at `/server/auth/passkey`; the browser ceremony
uses `/server/auth/passkey/challenge` and `/server/auth/passkey/verify`. API
clients use the versioned routes in the table. For a second-factor ceremony,
the API request includes its partial token; primary login uses discoverable
credentials. Challenges are short-lived and single-use.
Browser user sessions open `/users`; server-admin sessions open the
administration dashboard.

External provider API routes are mounted only for enabled providers (the LDAP
and SAML catalogs appear when at least one provider of that type is enabled).
OIDC and SAML use a system browser for provider sign-in; the client starts a
transaction through the API and polls the matching exchange route until the
browser callback completes. LDAP authenticates credentials directly; a new
external account uses a short-lived browser handoff to confirm its username
before the exchange returns a token. The same configured identity mappings
can provision regular users and server administrators. New regular users
complete username confirmation on first sign-in, including when the mapped
name is available. Browser routes are under `/server/auth/oidc/*`,
`/server/auth/ldap/*`, and `/server/auth/saml/*`; SAML also exposes the ACS
POST and logout callbacks used by the identity provider. See
[Integrations](integrations.md#external-services-and-protocols) for provider
configuration and protocol details.

Browser login routes include `GET /server/auth/oidc/{provider}` and
`GET /server/auth/oidc/{provider}/callback`; `GET /server/auth/ldap` lists
providers, and `GET` or `POST /server/auth/ldap/{provider}` displays or submits
the login form. SAML uses `GET /server/auth/saml` for its provider list,
`GET /server/auth/saml/{provider}` to start login,
`POST /server/auth/saml/{provider}/acs` for the identity provider's assertion,
and `GET /server/auth/saml/{provider}/metadata` for SP metadata. SAML logout
uses `/server/auth/saml/{provider}/slo` and the GET/POST
`/server/auth/saml/{provider}/slo/callback` protocol endpoint. The shared
`/server/auth/external/username` page handles first-login username confirmation.
When a new Server Admin is provisioned, the same page requires a policy-valid
local fallback password and confirmation before creating the account; failed
validation leaves the short-lived pre-authentication transaction available for
another attempt. The provider never supplies this local password.

When a password expires or an account password is temporary, login creates a
restricted session marked `must_change_password` and sends the browser to
`/server/auth/password/change-required`. The versioned API route accepts
`{ "new_password": "…" }` and returns the standard success envelope with
`data: { "changed": true }`. The supplied Bearer credential remains valid
while the server clears the restriction on that token's existing session row.
Browser-cookie sessions receive a new database session ID while keeping the
cookie value. A restricted session can use logout, CSRF refresh, and the
forced-change flow. Password changes apply the configured requirements and
history check and update `password_changed_at` atomically.

Server-admin token management is scoped to the authenticated administrator.
`GET /api/{version}/server/{admin_path}/security/tokens` lists that admin's
metadata only. `DELETE /api/{version}/server/{admin_path}/security/tokens/{id}`
revokes one owned token and returns `204`; `POST
/api/{version}/server/{admin_path}/security/tokens/{id}/rotate` replaces an
owned token and returns its plaintext exactly once. Lists never return token
hashes or plaintext. A missing token and a token owned by another admin both
return the same `404` response.

`GET /api/{version}/server/{admin_path}/{username}/profile/token` returns safe
metadata for the administrator's dedicated `profile` token, or `404` when it
does not exist. `POST` creates that token (`201`) or regenerates it in place
(`200`) and returns its value once. Regeneration preserves its scopes and
expiry and does not change other tokens. The username must match the
authenticated administrator; any valid admin Bearer token can authenticate
these requests. `POST` requires JSON `current_password` and, when MFA is
enrolled, exactly one applicable proof: `totp_code` for TOTP or both
`challenge_id` and a WebAuthn `credential` for a passkey-only administrator.
The passkey challenge is issued by
`POST /api/{version}/server/{admin_path}/{username}/profile/security/reauthenticate/passkey/challenge`
and is bound to the account, Bearer token fingerprint, request origin, and RP
ID. With no enrolled second factor, the password alone is required.

Password recovery accepts `{ "email": "…" }` at
`POST /api/{version}/server/auth/password/forgot` and always returns `202` with
the same generic message. When SMTP is enabled, a verified active user match
receives a one-hour reset link (configurable with
`user.password_reset_ttl`). `POST
/api/{version}/server/auth/password/reset` accepts `{ "token": "…",
"password": "…" }`, consumes the token atomically, changes the password, and
revokes existing sessions and API tokens after checking configured password
requirements and history. The browser flow uses
`GET/POST /server/auth/password/reset/{token}`; GET validates without
consuming, and POST changes the password. Account activation at
`/server/auth/activate/{token}` also checks configured password requirements
and marks the password temporary for first login. Username reminders use
`POST /api/{version}/server/auth/username/forgot` and disclose the username
only by email to a verified account address.

Registration returns the new account's ID, username, masked email, and status.
Public registration checks configured `allowed_domains` and `blocked_domains`
by exact, case-insensitive domain match; a blocked domain takes precedence.
When email verification is required and SMTP delivery succeeds, the account
remains inactive with `pending_verification` status until the one-time link is
opened at `/server/auth/verify/{token}` and explicitly confirmed with its
CSRF-protected form, or the token is submitted as JSON to the API verification
route. The link GET validates and renders without consuming the token, so link
preview scanners cannot verify an address. Invalid, expired, malformed, and
replayed API tokens return `400 INVALID_VERIFICATION_TOKEN`. Verification
tokens are stored as SHA-256 hashes and expire after
`user.registration.email_verify_ttl` (default `48h`).
If no public origin resolves, the verification URL is not built, no email is
sent, and the account remains inactive and pending verification.

## Account TOTP management

All TOTP management routes require the authenticated account's own API token.
Setup requires the current password. Replacing an existing authenticator also
requires its current six-digit code; the old factor remains active until the
replacement is verified and its recovery keys are acknowledged. Verification
returns ten recovery keys once and a single-use acknowledgment ID. TOTP stays
inactive until that ID is acknowledged. Disabling TOTP requires the current password and exactly one
TOTP code or recovery key. Regenerating recovery keys requires the current
password and one enrolled second factor; passkey-only accounts submit a
WebAuthn assertion and accounts without MFA submit the password alone.

| Method | Path | Contract |
|---|---|---|
| GET | `/api/{version}/users/security/2fa` | TOTP enabled state and remaining recovery-key count |
| POST | `/api/{version}/users/security/2fa/start` | JSON `{ "current_password": "…" }`; when TOTP is already enabled, also requires `totp_code`; returns the replacement secret and `otpauth` QR payload |
| POST | `/api/{version}/users/security/2fa/verify` | JSON `{ "code": "123456" }`; returns recovery keys and `acknowledgement_id` once |
| POST | `/api/{version}/users/security/recovery-keys/ack` | JSON acknowledgment; activates the pending factor |
| POST | `/api/{version}/users/security/2fa/disable` | JSON `{ "current_password": "…", "totp_code": "…" }` or `{ "current_password": "…", "recovery_key": "…" }`; exactly one second factor is required |
| GET | `/api/{version}/users/security/recovery` | TOTP status and remaining recovery-key count |
| POST | `/api/{version}/users/security/recovery/regenerate` | JSON `current_password` plus `totp_code` for TOTP, `challenge_id` and WebAuthn `credential` for passkey-only accounts, or password alone when no second factor is enrolled; returns replacement recovery keys once |

Server-admin equivalents are under
`/api/{version}/server/{admin_path}/{admin_username}/profile/security`:
`GET` the base status, `POST /totp/setup`, `/totp/verify`,
`/recovery-keys/ack`, `/totp/disable`, and `/totp/recovery-keys`. The admin
username must match the authenticated administrator. Recovery-key
regeneration uses the same password and second-factor rules above. Starting a
replacement authenticator also requires the active TOTP code and keeps the
current factor active until the new recovery keys are acknowledged. The
passkey challenge also has a cookie-authenticated web route at
`/server/{admin_path}/{username}/profile/security/reauthenticate/passkey/challenge`;
browser requests send an empty body and the CSRF token in `X-CSRF-Token`.

## Passkey management

All user passkey routes require the authenticated user's own API token. A
registration challenge must be completed within five minutes; successful
registration returns a fresh recovery-key set and acknowledgment ID. The
credential remains pending until the acknowledgment confirms the keys were
saved. The browser page at `/users/security/passkeys` uses CSRF-protected
forms for registration and revocation.

| Method | Path | Contract |
|---|---|---|
| GET | `/api/{version}/users/security/passkeys` | List the caller's passkeys |
| POST | `/api/{version}/users/security/passkeys/registration/start` | Start registration |
| POST | `/api/{version}/users/security/passkeys/registration/complete` | Complete registration and return one-time recovery keys |
| DELETE | `/api/{version}/users/security/passkeys/{passkey_id}` | Revoke one of the caller's passkeys |
| POST | `/api/{version}/users/reauthenticate/passkey/challenge` | Start a session-bound reauthentication assertion |
| POST | `/api/{version}/users/reauthenticate` | Verify password and any required second factor for a fresh proof |

Administrator equivalents are under
`/api/{version}/server/{admin_path}/{admin_username}/profile/security`; the
administrator username must match the authenticated account. The API supports
status, setup, registration, acknowledgment, rename, and revocation. The
`POST /api/{version}/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge`
route returns a five-minute, single-use WebAuthn assertion challenge bound to
the admin account, session or token fingerprint, origin, and RP ID. Admin
browser actions use CSRF-protected forms on the same profile security page.
The page script requests an admin-bound challenge through
`POST /server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge`
with the `admin_session` cookie and `X-CSRF-Token`; this web route accepts no
request body or Bearer token.

## Account and tokens

Organization pages, API routes, OpenAPI operations, and GraphQL fields are
mounted only when both `user.enabled` and `org.enabled` are
true. The organization setting defaults to enabled; disabling either setting
removes the organization route family.

| Methods | Paths | Access |
|---|---|---|
| GET, PUT | `/users/me` | Authenticated |
| POST | `/users/security/password` | Authenticated; canonical password-change API |
| GET | `/users/security/sessions` | Authenticated; list current user's active sessions |
| DELETE | `/users/security/sessions/{session_id}` | Authenticated; revoke a session owned by the current user; `session_id` is returned by the list endpoint and retains the stored key type |
| GET | `/api/{version}/users/{username}` | Public profile fields only; private profiles return `404`; email requires user opt-in |
| GET | `/api/{version}/orgs/{slug}` | Public organization profile; private organizations return `404` unless the caller is a member |
| GET | `/api/{version}/orgs/{slug}/members` | Public-profile members for public organizations; private organization members only |
| GET, POST | `/api/{version}/orgs/{slug}/registries` | Public registry listing; members can read private registries; owner/admin can create |
| GET, POST | `/users/tokens` | Authenticated; only the current user's metadata is listed and a new token is returned once |
| GET | `/users/tokens/{token_id}` | Authenticated; current user's token metadata, never plaintext or hash |
| DELETE | `/users/tokens/{token_id}` | Authenticated; revoke only the current user's token; returns `204` |
| POST | `/users/tokens/{token_id}/rotate` | Authenticated; returns the replacement token once |

The matching server-rendered page is `/users/tokens`. It supports create,
rotate, and revoke with CSRF-protected forms. A created or rotated plaintext
token is shown only in that response; subsequent page loads show its stored
prefix and metadata only.

Regular-user profiles and preferences use the versioned API routes below.
`GET /users` returns the authenticated user's private profile; `PATCH /users`
accepts partial updates to editable profile fields. Settings responses group
account, privacy, notification, and appearance values. A settings PATCH only
changes fields present in the request, and required security notification
events cannot be disabled.

Usernames and organization slugs share one case-insensitive namespace. Both
are normalized with Unicode NFKC and stored as lowercase 2–39 character
alphanumeric/hyphen slugs. The same reserved-name check applies to registry and
repository slugs, vanity routes, and aliases. It rejects reserved route names,
file-like names, privileged names with numeric suffixes, and the exact
casreg-protected image and vendor names listed in IDEA.md without revealing
which rule matched. These reservations are fixed at build time; there is no
runtime reservation editor or fuzzy matching.

| Methods | Path | Access |
|---|---|---|
| GET, HEAD, PATCH | `/api/{version}/users` | Authenticated user; own profile only |
| GET, HEAD | `/api/{version}/users/{username}` | Public filtered profile; private profiles return `404`; email requires user opt-in |
| GET, HEAD, PATCH | `/api/{version}/users/settings` | Authenticated user; flat account settings resource (`display_name`, `bio`, `location`, `website`, `timezone`) |
| GET, PATCH | `/api/{version}/users/settings/privacy` | Authenticated user; flat privacy settings resource |
| GET, PATCH | `/api/{version}/users/settings/appearance` | Authenticated user; flat appearance settings resource |
| GET, PATCH | `/api/{version}/users/notifications/preferences` | Authenticated user; notification preferences |
| GET, HEAD, POST, PATCH, DELETE | `/api/{version}/users/avatar` | Authenticated user; current user's avatar |
| GET, POST, PATCH, DELETE | `/api/{version}/orgs/{slug}/avatar` | Organization member; mutations require owner/admin |
| GET | `/api/{version}/orgs/{slug}/security/audit` | Organization owner/admin; paginated and filterable audit events |
| GET | `/api/{version}/orgs/{slug}/security/audit/retention` | Organization owner/admin; current retention policy |
| PATCH | `/api/{version}/orgs/{slug}/security/audit/retention` | Organization owner; `retention_days` must be at least 90 |
| POST | `/api/{version}/orgs/{slug}/security/audit/export` | Organization owner/admin; queues one JSON, CSV, or PDF export |
| GET | `/api/{version}/orgs/{slug}/security/audit/export/{export_id}` | Export requester or organization owner; ready, unexpired exports only |

Avatar uploads use a single multipart `file` field and are limited to 2 MiB.
PNG, JPEG, GIF, BMP, WebP, and ICO raster inputs are decoded and normalized
into square PNG variants. SVG and external avatar URLs are rejected. Generated
variants are served by `/uploads/avatars/{filename}` with ownership and
visibility checks; private profiles' files require the owner session.
For requests to an `.onion` host, Gravatar URLs are replaced by the bundled
default avatar so the browser makes no clearnet image request.

Public user profiles render at `/users/{username}` and the root vanity URL
`/{username}`. They list public user-owned registries and up to six public
repositories per registry, ordered by pull count. Private profile requests are
indistinguishable from missing profiles. User-supplied email appears only when
the profile owner opts in, and never on `.onion` requests.

Organization profile website and location fields are validated and editable
through the organization management API. Organization avatars use the raster
upload pipeline, generated variants, content-addressed storage, and
visibility-aware serving described above.
Organization-owned registries can be listed and created at
`/api/{version}/orgs/{slug}/registries`; member reads and owner/admin writes
follow organization membership roles.

Organization profiles render at `/orgs/{slug}` and use the same root vanity
resolver when no user owns the slug. The versioned `/orgs/{slug}` API returns
filtered profile fields and member count; its members endpoint omits private
account fields and hides private user profiles unless the user enabled
organization visibility. Public organization pages list public registries and
up to six public repositories per registry, ordered by pull count.
Owners and admins also see up to 20 current organization notices from their
own inbox on the profile page; members and anonymous visitors do not. Security
notices for organization settings, notification email changes, and ownership
transfers cannot be disabled. They appear in manager inboxes and use the
configured owner or verified organization email when SMTP is enabled.

### Notifications

The regular-user notification center is `/users/notifications`. Its history is
newest first and scoped to the authenticated user. The server-admin center is
`/server/{admin_path}/{admin_username}/notifications`; it is scoped to the
signed-in administrator, whose username must match the path.

| Method | Path | Access and behavior |
|---|---|---|
| GET, HEAD | `/api/{version}/users/notifications` | User Bearer token; own history, optionally filtered with `?unread=true` or `?unread=false` |
| GET | `/api/{version}/users/notifications/preferences` | User Bearer token; read the caller's event and channel preferences |
| PATCH | `/api/{version}/users/notifications/preferences` | User Bearer token; partially update the caller's event and channel preferences |
| POST | `/api/{version}/users/notifications/{notification_id}/read` | User Bearer token; marks only the owner's notification read |
| POST | `/api/{version}/users/notifications/read-all` | User Bearer token; marks only the owner's notifications read |
| DELETE | `/api/{version}/users/notifications` | User Bearer token; clears only the owner's notification history |
| GET, HEAD | `/api/{version}/server/{admin_path}/{admin_username}/notifications` | Admin Bearer token; own history, optionally filtered with `?unread=true` or `?unread=false` |
| POST | `/api/{version}/server/{admin_path}/{admin_username}/notifications/{notification_id}/read` | Admin Bearer token; marks only the owner's notification read |
| POST | `/api/{version}/server/{admin_path}/{admin_username}/notifications/read-all` | Admin Bearer token; marks only the owner's notifications read |
| DELETE | `/api/{version}/server/{admin_path}/{admin_username}/notifications` | Admin Bearer token; clears only the owner's notification history |
| GET | `/api/{version}/server/{admin_path}/{admin_username}/notifications/preferences` | Admin Bearer token; read the caller's event and channel preferences |
| PATCH | `/api/{version}/server/{admin_path}/{admin_username}/notifications/preferences` | Admin Bearer token; partially update the caller's event and channel preferences |
| GET | `/api/{version}/users/notifications/ws` | User Bearer token; owner-scoped live events and unread counts |
| GET | `/api/{version}/server/{admin_path}/{admin_username}/notifications/ws` | Admin Bearer token; owner-scoped live events and unread counts |

The browser centers use session authentication and CSRF-protected forms for
mark-read, mark-all-read, clear, and preference changes. Required security
events are always enabled and are not stored as user overrides. WebSocket
browser routes use the same-origin session; API routes use Bearer tokens. Both
channels send an initial unread count and owner-scoped changes, accept `read`,
`read_all`, and `pong` messages, and enforce the documented connection and
frame limits. The browser client reconnects with backoff, refreshes recent
server-rendered history once after each WebSocket connection or reconnection,
and refreshes after notification events; it never polls while disconnected.
The server-rendered center remains the fallback when a socket is unavailable.
Audit events remain available after clearing notification history.

The browser forms work without JavaScript and require the normal CSRF token:
`GET, HEAD, POST /users`, `/users/settings`, and
`/users/settings/{privacy,appearance,notifications}`, plus
`GET, HEAD /users/settings/email` and the email actions below. Notification
email controls are hidden when SMTP is unavailable. Admin notification
preferences use `GET, HEAD, POST
/server/{admin_path}/{admin_username}/notifications/preferences`; the route is
scoped to the signed-in admin and preserves hidden email choices when SMTP is
unavailable. Browser POST actions redirect after successful saves. The profile
supports profile text, visibility, and avatar upload/reset.

Each settings API returns only the fields owned by that resource. PATCH bodies
are partial flat objects; unknown fields return `400`, invalid values return
`422`, and browser forms use the corresponding page route with CSRF protection
and redirect after a successful save. The account timezone may be `null` to
leave it unset; date and time formats belong to appearance settings.

| Method | Path | Behavior |
|---|---|---|
| POST | `/users/settings/email/account` | Change the account email; requires the current password and TOTP or a recovery key when TOTP is enabled |
| POST | `/users/settings/email/notification` | Set or change the notification email |
| POST | `/users/settings/email/notification/remove` | Remove the separate notification email |
| POST | `/users/settings/email/use-account` | Use the account email for notifications |

When email verification is enabled and SMTP is configured, address changes
send a hashed, single-use verification link and leave the current address active
until the new address is verified. If verification is not active, the address
is saved as verified immediately. Failed verification delivery leaves the
existing settings unchanged. Guest cookie preferences remain separate at
`/server/preferences`.

Bearer token scopes are enforced on authenticated API and browser requests:
`read` permits safe read methods only; `read-write` permits writes but not
deletion or server-administration routes; `global` permits all operations
available to the token owner; and `agent` is limited to agent routes. Resource
scopes such as `registry:read` and `org:write` apply only to their matching
route families. Insufficient Bearer-token scope returns `403` with
`WWW-Authenticate: Bearer error="insufficient_scope"`.

## Organizations

Organization routes are mounted only when Organizations are enabled. Public
profile and member reads use `GET /orgs/{slug}` and
`GET /orgs/{slug}/members`; private organization data is hidden from
non-members. Authenticated users can list their organizations at `/orgs` and
use the server-rendered pages `/orgs/new`, `/orgs/{slug}/settings`,
`/orgs/{slug}/email`, `/orgs/{slug}/email/verify/{token}`,
`/orgs/{slug}/members`, `/orgs/{slug}/members/invite`,
`/orgs/{slug}/tokens`, `/orgs/{slug}/security`,
`/orgs/{slug}/security/sessions`, and
`/orgs/{slug}/security/audit/export`. The invitation confirmation page is
`/orgs/invite/accept/{token}`; its GET validates and displays the invitation,
and its CSRF-protected POST accepts it for the signed-in invited account.
These forms use the browser session,
CSRF protection, and the same authorization and validation as the versioned
API. Organization creation is available to users only in `open` or `invite`
mode. Owner/admin invitations, tokens, email settings, and session management
are scoped to the organization.

When Organizations is enabled, `POST /orgs/{slug}/transfer` accepts
`member_id`, the current owner's `password`, and `confirm` equal to the exact
organization slug. It transfers ownership only to an active existing member,
atomically makes the former owner an organization admin, and records an audit
event. The response contains the new owner's membership ID and username.

Organization email settings are available to owners and admins at
`/orgs/{slug}/email`. Posting an address sends a one-time verification link;
the active address remains unchanged until the link is confirmed. The
confirmation page requires an explicit CSRF-protected POST. Removing the
address clears it immediately. Verification links use the configured account
email-verification lifetime and store only a token hash.

| Method | Path | Behavior |
|---|---|---|
| GET | `/api/{version}/orgs/{slug}/email` | Read the active address, verification state, and pending address; owner/admin only |
| PUT | `/api/{version}/orgs/{slug}/email` | Set `{ "email": "…" }` to request verification, or `{ "email": null }` to remove the organization address |
| POST | `/api/{version}/orgs/invite/accept/{token}` | Accept the invitation for the signed-in invited account; token consumption and membership creation are atomic, and invalid or expired tokens return the generic not-found response |
| GET | `/api/{version}/orgs/{slug}/email/preferences` | Read the seven organization notification preferences; owner/admin only |
| PUT | `/api/{version}/orgs/{slug}/email/preferences` | Replace all seven preferences; unknown or missing fields are rejected |

Organization notices use the owner's account email when `use_owner_email` is
true. Otherwise they use the verified organization address, falling back to
the owner's account email when the organization address is absent or
unverified. The preference defaults to false. Security notices are always on
and cannot be disabled.

The server-rendered `/orgs/{slug}/security/audit` page lists the same
organization-scoped events without JavaScript and shows the active retention
period. The audit-export page requests an export and shows its status; its
CSRF-protected form posts `format` (`json`, `csv`, or `pdf`) and optional
`from`/`to` dates, then redirects back with the result. The list API accepts
`page`, `per_page` (maximum 100), `from`, `to`,
`event`, `actor`, `target`, and `search` filters. Retention defaults to 730
days and cannot be lowered below 90 days. Export requests accept
`{"format":"json|csv|pdf","from":"RFC 3339","to":"RFC 3339"}`; the
range is optional and defaults to the retained audit window. The request
returns `202` with a queued ID. Only one export may be queued or processing
per organization. A ready file is available to its requester or an owner for
seven days at `GET /orgs/{slug}/security/audit/export/{export_id}`; the token
cleanup task removes the artifact and its request row after expiry.

## Registries, repositories, tags, and scans

Authenticated routes:

- Registries: `GET, POST /registries`; `GET, PUT, DELETE /registries/{name}`.
- Repositories: `GET, POST /registries/{registry}/repositories`;
  `GET, PUT, DELETE /registries/{registry}/repositories/{repo}`.
- Tags: `GET /registries/{registry}/repositories/{repo}/tags` and
  `GET, DELETE /registries/{registry}/repositories/{repo}/tags/{tag}`.
- Scan requests: `POST .../{tag}/scan`; results: `GET .../{tag}/scan-results`.

A scan request currently records/queues a scan job; it does not run a scanner.

## Support tickets

Authenticated ticket listing accepts `page` and `per_page` query parameters
(default 1 and 20, maximum 100) and returns total/page metadata with an RFC 8288
`Link` header. Users with the built-in `user` role can read their own tickets;
ticket creation and owner mutations require `write`. The `support` role is a
custom regular-user role named `support` with `read`, `write`, and `moderate`
permissions and no `delete`. Support actions on another account's ticket need
`moderate` as well as the method permission. Support agents can assign and
resolve tickets; owners can reopen resolved or closed tickets. Comment authors
can edit their comments for five minutes, and administrators can delete tickets
and comments. Closed tickets remain readable and reject new comments. Ticket
comments transition between awaiting-user and awaiting-agent states. See the
IDEA.md API route inventory for the complete support contract.

The server-rendered `/support/tickets` flow requires a signed-in user and
session-bound CSRF tokens on mutations. Owners see only their tickets and
public replies; support staff see their personal tickets until they enter
support mode, where they can see the queue and internal notes. `/support/docs`
serves searchable public articles and provides an authoring form for support
staff. Chat messages are persisted and retrieved through polling or an RFC 6455
WebSocket connection. WebSocket events include message delivery, typing and
read receipts; text messages support standard masked and fragmented client
frames, and each saved message rechecks session state and participant access.

## Server administration API

The default server administration prefix is
`/api/{version}/server/administration`. Administrative API routes require an
`adm_` bearer token:

- `GET /info` returns the application version and commit, build date, runtime
  platform, configured server mode, and database and storage backend names.
  The matching server-rendered page is `/server/{admin_path}/info`; both paths
  require server-admin authentication and omit secrets and host environment
  values.
- `GET /storage` reports cataloged image bytes and blob counts by registry,
  user, and organization. The `reclaimable` list contains only blobs whose
  reference count is zero and accepts `after_id` and `limit` (1–100, default
  50) for pagination. The response includes the latest ten garbage-collection
  operations from the prior 30 days. Sizes come from image and blob metadata.
- `GET /url/settings` returns the URL Detection page's writable
  `url_detection` values and `public_origin`, plus read-only
  `detected_domains` and `inferred_wildcard`. `PATCH /url/settings` accepts a
  partial update of `url_detection.learning`, `min_samples`, `sample_window`,
  `log_changes`, `live_reload`, and `public_origin`. Unknown or read-only keys
  return `400`; invalid values return `422` and identify the setting. A
  successful save applies without restart and records one `config.updated`
  audit event. In Cluster Mode, shared settings are written to `srv_config`
  and propagated to each node.
- `POST /storage/garbage-collections` queues a cleanup and returns `202` with
  an operation ID and `queued` status. The body requires the fresh
  `current_password` and exact `confirm: "GARBAGE COLLECT"`. When TOTP is
  enabled, provide exactly one of `totp_code` or `recovery_key`; a recovery key
  is consumed. Optional `confirm_password` must match `current_password`.
  The scheduled worker processes queued operations and records completion,
  deleted blob count, and reclaimed bytes for the storage page and `GET /storage`.

- Setup uses `GET /setup`, `POST /setup/verify`, and ordered `POST` actions
  `/setup/account`, `/setup/token`, `/setup/config`, `/setup/security`,
  `/setup/services`, and `/setup/complete`. The setup token is sent only as
  `Authorization: Bearer`; it must not appear in a JSON body. `/setup/account`
  requires `username`, `email`, and either a confirmed password or the
  generated setup password. When email verification and SMTP are enabled, it
  sends a hashed one-use verification link; otherwise the email is verified
  immediately.
- Credential recovery uses `POST /setup/recovery` with the setup Bearer token
  and a password. It is available only while the setup marker has the
  `credentials` recovery scope, and returns the replacement profile token once.
  The browser recovery form posts the setup token, password, and confirmation
  with CSRF protection; it displays the replacement token once after success.
- Setup TOTP enrollment uses `POST /setup/totp/setup`, `/setup/totp/verify`,
  and `/setup/totp/recovery-keys/ack`. Recovery keys are returned once and
  TOTP remains inactive until acknowledgment succeeds. These setup routes use
  the setup Bearer token instead of an admin API token.

- `GET, POST /users`
- `GET /organizations`
- `GET /registries`
- `GET /system/stats`
- `POST /system/cleanup`
- `GET /scheduler` and `/scheduler/{id}` read scheduler tasks; task history is
  available at `/scheduler/{id}/history`.
- `PATCH /scheduler/{id}` updates a task schedule. `POST /scheduler/{id}/run`,
  `/enable`, and `/disable` run a task or change its enabled state.
- `GET /security/tokens` lists the caller's server-admin tokens;
  `DELETE /security/tokens/{id}` revokes one, and
  `POST /security/tokens/{id}/rotate` replaces one and returns its value once.
- `GET, PATCH /{username}/profile` returns or updates only the authenticated
  admin's profile. `PATCH` accepts `username`, `email`, `notification_email`,
  `current_password` when either address changes, and `totp_code` when an
  account email change requires second-factor proof. Email changes remain
  pending until a one-use verification link is used when email verification
  and SMTP are enabled; the previous address stays active until then.
  `POST /{username}/profile/password` verifies the current password, applies
  password policy and history, revokes browser and partial sessions, and
  records an audit event; the Bearer token used for the request remains valid.
- `GET, POST /{username}/profile/token` reads metadata for or rotates the
  bearer token used by the request. Rotation returns the replacement value
  once.
- `GET /{username}/profile/security` reports TOTP status. Its `POST` routes
  `/totp/setup`, `/totp/verify`, `/recovery-keys/ack`, `/totp/disable`, and
  `/totp/recovery-keys` manage enrollment and recovery keys.
- `GET /{admin_username}/profile/security/sessions` lists only the signed-in
  administrator's active sessions, including last activity, IP, user agent,
  and which session is current. `DELETE` on that path with `/{id}` revokes an
  owned session except the current one and records an audit event.
- `GET /moderation/users/{id}` and `POST /moderation/users/{id}` read and
  update moderation state. `POST` routes `/disable`, `/enable`, and
  `/sessions/revoke` control access and revoke sessions.
- `GET /security/reports` lists report metadata with optional `status`, `page`,
  and `per_page` filters; it never returns encrypted report bodies.
- `GET /security/reports/{tracking_id}` decrypts and returns one report body,
  and records a content-free audit event. `PATCH` on that path updates
  `status`, `severity`, `researcher_comment`, and `disclosure_date`.
- `GET, PATCH /ssl` reads or updates SSL and ACME settings. `PATCH` accepts
  `enabled`, `domains`, and the `letsencrypt` fields `enabled`, `email`,
  `challenge`, `dns_provider`, and `staging`. DNS credentials and certificate
  material are never returned or accepted by this API. The CSRF-protected
  `/server/{admin_path}/ssl` form and the write-only credential resource below
  store provider credentials encrypted in `secrets.yml`.
- `GET /ssl/dns-credentials` returns the configured provider, credential
  variable names and set flags, and `validated_at`; it never returns values.
  `PATCH /ssl/dns-credentials` requires `current_password` and accepts a
  `credentials` object, where omitted variables stay unchanged, `null` removes
  one, and `clear: true` removes all. Variable names match
  `^[A-Z][A-Z0-9_]{0,63}$`; values are at most 4096 characters. The response
  contains changed variable names and validation warnings only. Credentials
  are validated by constructing the provider without changing DNS records;
  provider changes or credential updates clear `validated_at`.
- `POST /ssl/renew` requests renewal only for an application-managed
  certificate. It returns `409` when the active certificate is not managed by
  the application and `503` when certificate management is unavailable.
- `GET, PATCH /email` reads or updates SMTP and sender settings. Responses
  never include the SMTP password. `PATCH` accepts only the documented SMTP
  host, port, username, TLS mode, write-only password and sender name/address;
  an omitted or empty password keeps the current secret and `null` clears it.
  SMTP secrets are written only to `secrets.yml`.
- `POST /email/test` accepts an optional `recipient`, falling back to the
  administrator's notification email and then account email. A successfully
  queued message returns `202` with a masked recipient; invalid recipients
  return `422` and queue failures return a sanitized `502` response.
- `GET, PATCH /security/auth` read or update the shared password policy and
  return redacted OIDC, LDAP, and SAML provider summaries. Policy updates are
  partial and retain the configured compliance floors.
  The matching session-authenticated browser form is `POST
  /server/{admin_path}/security/auth`; it is CSRF-protected, accepts
  URL-encoded form fields, and uses the same policy validation.
- `GET, POST /security/auth/{oidc|ldap|saml}/providers` list or create a
  provider. `GET, PATCH, DELETE
  /security/auth/{oidc|ldap|saml}/providers/{provider}` read, update, or remove
  one provider; stored secrets are never returned and an empty secret update
  keeps the current value. `POST .../{provider}/test` runs the provider's
  connection and mapping diagnostics. Deleting a provider revokes its
  source-scoped sessions when configured.
- SAML additionally supports `GET
  /security/auth/saml/providers/{provider}/metadata` and `POST
  /security/auth/saml/providers/{provider}/certificate` to download SP
  metadata or generate/upload a matching PEM certificate and private key.
  Uploaded private keys are encrypted at rest. Sign-in uses the separate
  OIDC, LDAP, and SAML flows under `/server/auth/*` and
  `/api/{version}/server/auth/*`.
- `GET, POST /webhooks`, `PATCH /webhooks/{id}`, and
  `DELETE /webhooks/{id}` manage webhook configuration. Event delivery and
  retries are not implemented, so saved webhooks do not send events.
- `GET, PATCH /updates` reads and partially updates server update settings.
  PATCH accepts the nested form `{ "update": { "branch": "beta" } }` and
  returns the complete settings object. In Cluster Mode, changes are persisted
  to shared database configuration and apply to every node.
- `POST /updates/check` runs a manual release check and stores only successful
  results. `POST /updates/apply` requires `{ "confirm": "UPDATE" }` and stages
  the latest checked release; it returns `409 NOT_ELEVATED` with the manual
  command when the server was not started elevated. `POST /updates/dismiss`
  accepts `{ "version": "…" }` and suppresses that version for the calling
  administrator only. `POST /restart` requires `{ "confirm": "RESTART" }`
  and requests graceful shutdown so the service manager can restart the server.

The routes above describe the currently registered server administration API.

Additional registered routes include:

| Methods | Relative path | Purpose |
|---|---|---|
| GET, PATCH | `/settings`, `/network` | Read or update server and network settings. |
| GET, POST, PATCH, DELETE | `/roles[/{id}]` | Manage server roles. |
| GET, POST | `/replication-rules` | List or create replication rules. |
| PATCH, DELETE | `/replication-rules/{id}` | Update or remove a replication rule. |
| POST | `/global-images/{image}/promotions` | Promote a verified image to the global registry. |
| GET, DELETE | `/admins/invites[/{id}]` | List or revoke admin invitations. |
| POST | `/admins/invite` | Create an admin invitation. |
| GET, POST, DELETE | `/users/invites[/{id}]` | Manage user invitations when user accounts are enabled. |
| DELETE | `/admins/{username}` | Delete an administrator account. |
| POST | `/admins/{username}/disable`, `/admins/{username}/enable` | Change administrator account state. |
| GET | `/nodes`, `/nodes/{node}` | List cluster nodes and read one node. |
| GET, PATCH | `/nodes/settings` | Read or update local cluster identity settings. |
| POST | `/nodes/tokens`, `/nodes/leave` | Create a join token or remove this node after the exact `LEAVE` confirmation. |
| PUT, DELETE | `/nodes/api-key` | Set or remove the local cluster API key. |
| GET, POST | `/backup` | List backups or create one. |
| GET, PATCH | `/backup/settings` | Read or update backup settings. |
| GET, DELETE | `/backup/{id}` | Read or delete one backup. |
| GET | `/backup/{id}/download` | Download one backup. |
| POST | `/backup/test`, `/backup/restore` | Test backup configuration or restore an archive. |
| GET | `/compliance` | Read compliance status. |
| GET, PATCH | `/compliance/standards` | Read or update compliance standards. |
| POST | `/compliance/report` | Generate a compliance report. |
| GET | `/compliance/report/{report_id}`, `/compliance/audit` | Read report status or compliance audit entries; completed snapshots can be downloaded from the authenticated web attachment route. |
| GET, POST | `/compliance/breaches` | List or create a breach record. |
| GET, PATCH | `/compliance/breaches/{breach_id}` | Read or update a breach record. |
| POST | `/compliance/breaches/{breach_id}/{investigate\|contain\|notify\|resolve}` | Apply a breach workflow action. |
| GET | `/compliance/breaches/{breach_id}/{affected\|timeline\|report}` | Read affected accounts, timeline, or generated report. |
| GET, POST | `/webhooks` | List or create server webhook configuration. |
| PATCH, DELETE | `/webhooks/{id}` | Update or delete one server webhook. Delivery is not implemented. |
| GET, PATCH | `/announcements`, `/footer`, `/web`, `/web/robots`, `/web/security`, `/web/well-known` | Read or update public web content and settings. |
| GET | `/web/robots/preview`, `/web/security/preview`, `/web/well-known/preview/{name}` | Preview generated public metadata files. |
| GET | `/email/templates`, `/email/templates/{name}` | Read email template names or one template. |
| PUT | `/email/templates/{name}` | Update one email template. |
| POST | `/email/templates/{name}/reset`, `/email/templates/{name}/preview`, `/email/templates/{name}/test` | Reset, preview, or test a template. |
| GET, PATCH | `/security/settings`, `/security/ratelimit`, `/security/auth` | Read or update server security, rate-limit, and authentication settings. The authentication-provider routes above support provider creation, updates, deletion, connection tests, SAML metadata, and certificate actions. |
| GET, POST, PATCH, DELETE | `/moderation/orgs[/{slug}]`, `/moderation/orgs/invites[/{invite_id}]` | Manage organizations and organization-creation invitations when organizations are enabled. |
| GET, PATCH | `/{username}/preferences` | Read or update the signed-in administrator's display preferences. |

For route discovery, the mounted server administration API is grouped by these
path families. Every path below is relative to
`/api/{version}/server/{admin_path}`; methods and contract details are in the
route descriptions above and in [Administration](admin.md).

| Area | Registered path families |
|---|---|
| Server state | `/info`, `/status`, `/stats`, `/storage`, `/settings`, `/network`, `/url/settings`, `/metrics` |
| Accounts and roles | `/admins[/{username}]`, `/admins/invites[/{id}]`, `/users`, `/users/invites[/{id}]`, `/roles[/{id}]`, `/moderation/users/{id}`, `/moderation/orgs[/{slug}]`, `/moderation/orgs/invites` |
| Cluster and replication | `/nodes`, `/nodes/{node}`, `/nodes/settings`, `/nodes/tokens`, `/nodes/join`, `/nodes/leave`, `/nodes/api-key`, `/replication-rules[/{id}]`, `/global-images/{image}/promotions` |
| Security and identity | `/security/settings`, `/security/ratelimit`, `/security/auth`, `/security/auth/{oidc|ldap|saml}/providers[/{provider}]`, `/security/blocked-ips[/{ip}]`, `/security/allowlist[/{id}]`, `/security/locked-accounts`, `/security/reports[/{tracking_id}]`, `/security/tokens`, `/security/policy` |
| Configuration and public content | `/branding`, `/ssl`, `/ssl/dns-credentials`, `/ssl/renew`, `/network/tor`, `/network/i2p`, `/web`, `/web/robots`, `/web/security`, `/web/well-known`, `/announcements`, `/footer`, `/pages[/{page}]` |
| Operations | `/email`, `/email/templates[/{name}]`, `/scheduler[/{id}]`, `/backup[/{id}]`, `/storage/garbage-collections`, `/compliance`, `/compliance/breaches[/{breach_id}]`, `/logs[/{type}]`, `/webhooks[/{id}]`, `/updates`, `/restart` |
| Administrator self-service | `/{admin_username}/profile`, `/{admin_username}/profile/security`, `/{admin_username}/profile/token`, `/{admin_username}/preferences`, `/{admin_username}/profile/security/sessions` |

User-facing account and support APIs are under `/api/{version}/users` and
`/api/{version}/support`; organization management APIs are under
`/api/{version}/orgs/{slug}`. Those route tables are in their respective
sections rather than under the server administration prefix.

`POST /backup/restore` accepts `backup_file`, `confirm: "RESTORE"`, and
`password` when the archive is encrypted. Encrypted restores also require a
separate `scheduled_backup_password` for future backups. Both passwords are
validated before live files change and are never logged. A verified restore
returns `202` with `{"ok":true,"data":{"status":"restoring"}}`; the server
enters maintenance, stops its scheduler, restores the archive, and restarts.
Remote database restore is not yet available.

Backup, email-template, and external-auth administration APIs are mounted.
Their matching server-rendered pages are available under
`/server/{admin_path}/backup`, `/server/{admin_path}/email/templates`, and
`/server/{admin_path}/security/auth/{oidc|ldap|saml}`. These browser routes use
the admin session and CSRF-protected forms; API routes use Bearer
authentication. Cluster heartbeats are written directly to the shared
database by each node, so there is no heartbeat-ingest HTTP endpoint.

### Network security and cluster routes

These routes require an `adm_` bearer token, except the node join route, which
authenticates with its one-use join token.

| Method | Path | Contract |
|---|---|---|
| GET, HEAD | `/security/blocked-ips` | List active IP and CIDR blocks |
| POST | `/security/blocked-ips` | Create a manual block with `ip`, optional `reason`, and optional bounded `duration` |
| GET, HEAD | `/security/blocked-ips/{ip}` | Read a block; CIDR path values replace `/` with `_` |
| PATCH | `/security/blocked-ips/{ip}` | Extend a block with `extend` or make it permanent with `permanent: true` |
| DELETE | `/security/blocked-ips/{ip}` | Remove one active block |
| POST | `/security/blocked-ips/bulk` | Unblock 1–500 addresses/CIDRs |
| GET | `/security/blocked-ips/export` | Download current blocks as CSV (default) or JSON |
| DELETE | `/security/blocked-ips/expired` | Purge only expired blocks |
| GET, HEAD | `/security/allowlist` | List normalized allowlist entries |
| POST | `/security/allowlist` | Add an IP/CIDR and optional note; duplicate normalized entries return `409` |
| GET, HEAD | `/security/allowlist/check/{ip}` | Check an IP address; returns `allowlisted` and, on a match, its `cidr` and `description` |
| DELETE | `/security/allowlist/{id}` | Remove an entry by its unpadded base64url normalized-CIDR ID |
| GET, HEAD | `/security/locked-accounts` | List locked account kind, ID and lock expiry |
| DELETE | `/security/locked-accounts/{kind}/{id}` | Unlock one `user` or `admin` account |
| GET, HEAD | `/network/blocklists` | Read policy and source summaries |
| PATCH | `/network/blocklists` | Update shared blocklist settings |
| POST | `/network/blocklists/sources` | Add a source with `id`, `type`, `url`, and optional `format` / `enabled` |
| PATCH | `/network/blocklists/sources/{id}` | Update a source; its ID is immutable |
| DELETE | `/network/blocklists/sources/{id}` | Remove a source |
| POST | `/network/blocklists/update` | Refresh all sources; optional JSON `force` boolean |
| POST | `/network/blocklists/update/{name}` | Refresh one source; optional JSON `force` boolean |
| GET, HEAD | `/network/blocklists/stats` | Read rule and blocked-request counts |
| GET, HEAD | `/network/blocklists/check/{ip}` | Check an IP against active blocklists |
| GET, HEAD | `/network/geoip` | Read GeoIP policy and database status |

The server-rendered allowlist page also accepts
`POST /server/{admin_path}/security/allowlist/check` with an `ip` address. It
renders the matching network and description when present, does not change
data, and does not write an audit event. Invalid addresses return `422`.
| PATCH | `/network/geoip` | Update country, Tor, content restriction and preset settings |
| POST | `/network/geoip/update` | Queue the GeoIP update task |
| GET, HEAD | `/nodes` | List nodes without private IP addresses |
| GET, HEAD | `/nodes/{node}` | Read the latest heartbeat details for one node |
| GET, HEAD | `/nodes/settings` | Read local cluster identity settings |
| PATCH | `/nodes/settings` | Update local identity; node ID is mutable only before joining |
| POST | `/nodes/tokens` | Create a hostname-bound, one-use join token; plaintext is returned once |
| POST | `/nodes/join` | Validate a one-use hostname-bound token and return encrypted bootstrap data over HTTPS |
| POST | `/nodes/leave` | Remove this node from the cluster; JSON body `{ "confirm": "LEAVE" }` is required |

The admin web flow applies the encrypted bootstrap response to the joining
node. The Leave API removes only the current node, records its held secret
versions and an audit event, clears its local cluster credentials, and places
it in maintenance until it rejoins. It does not convert the installation to
standalone mode. Heartbeats are written directly to the shared database.

The Logs API provides `GET /logs` metadata, `GET /logs/{type}` with bounded
newest-first entries and opaque pagination cursors, and
`GET /logs/{type}/download`. Entry filters accept a literal `q`, `limit` up to
500, and inclusive/exclusive UTC RFC 3339 `since` and `until` bounds. `DELETE
/logs/{type}` truncates file logs; audit-log deletion returns `403` because
audit records are append-only. These paths are relative to the server
administration API prefix. The matching session-authenticated pages are
`/server/{admin_path}/logs` and `/server/{admin_path}/logs/{type}`.
Audit entries also accept `category`, `severity`, `result`, `actor`, `ip`, and
`date_range=today|last7|last30|custom` filters. Audit views default to `today`;
file log views remain unbounded unless time bounds are supplied. Custom audit
ranges use UTC RFC 3339 `since` and `until` values. Audit downloads support
`format=json|csv` and `range=current|matching|full`; JSON is newline-delimited,
and exports apply the audit masking rules.
The browser dashboard remains a limited server-rendered surface; see
[Administration](admin.md) for the available pages and controls.

Replace `administration` with the configured `server.admin_path` when customized.

## OCI Distribution V2

The server mounts a partial OCI Distribution V2 API under `/v2/`, with
manifest, blob, blob-upload, and tag-list operations. Current route patterns
accept exactly one path segment for `{registry}` and one for `{repository}`;
nested repository names are not handled by these routes. Registry authorization
uses optional authentication, so the effective public/private behavior depends
on registry configuration and handler policy. This implementation is not yet
documented as a complete OCI Distribution conformance implementation.

## Incus and simplestreams

The Incus-compatible routes are mounted at the root path. The `/1.0` server
metadata, image list and detail, image upload, export, alias, delete, and
operation polling routes use the authenticated page/API identity middleware.
Image reads are allowed according to image visibility and grants; writes
require the applicable registry write permission. The versioned management
API also exposes `POST /api/{version}/images/copies` for an authorized Incus
image copy.

| Method | Path | Behavior |
|---|---|---|
| GET, HEAD | `/1.0` | Incus server information envelope |
| GET, HEAD, POST | `/1.0/images` | List images or begin an image upload |
| GET, HEAD, DELETE | `/1.0/images/{fingerprint}` | Read or delete image metadata |
| GET, HEAD | `/1.0/images/{fingerprint}/export` | Export image metadata and rootfs |
| GET, HEAD, POST | `/1.0/images/{fingerprint}/aliases` | List or create aliases |
| DELETE | `/1.0/images/{fingerprint}/aliases/{name}` | Delete an alias |
| GET, HEAD | `/1.0/operations/{uuid}` and `/wait` | Read operation state |
| GET, HEAD | `/streams/v1/index.json`, `/streams/v1/images.json` | Public simplestreams discovery |
| GET, HEAD | `/streams/v1/images/{fingerprint}/{file}` | Download a public image file |
| POST | `/api/{version}/images/copies` | Copy an authorized Incus image between registries |

SimpleStreams discovery and file downloads are public and include public images
only. These routes implement the listed operations; they do not establish full
Incus REST or simplestreams protocol compatibility. See [Integrations](integrations.md)
for related client and storage limitations.
# Account data and consent

Authenticated accounts can request a data export or account deletion through
the versioned API, or request an export from `/users/data/export`. These
operations require a recent password check and a second factor when one is
enrolled. Export requests return `202` with a request ID and status URL;
`/users/data/export/{id}` and the versioned API download are available only to
the account that requested the export and expire seven days after completion.
Repeated requests for the same subject and kind while the request is queued or
processing return the existing request.
Deletion requests have a 24-hour
cooling-off period and can be cancelled while queued. An account that owns an
organization receives `409 ORG_OWNERSHIP_TRANSFER_REQUIRED` with the affected
organization slugs.

Consent history is account-scoped and append-only. `PATCH` accepts optional
`preferences` and `analytics` boolean values; `essential` is always enabled.
The import endpoint records the caller's assertion about the current browser
consent cookie and does not verify when that choice was made.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/{api_version}/users/data/export` | Queue a data export |
| `GET` | `/api/{api_version}/users/data/export/{export_id}` | Download the caller's ready export |
| `GET` | `/api/{api_version}/users/data/requests/{request_id}` | Read the caller's request state |
| `POST` | `/api/{api_version}/users/data/delete` | Queue account deletion (`confirm: true`) |
| `POST` | `/api/{api_version}/users/data/delete/{request_id}/cancel` | Cancel queued deletion |
| `GET`, `HEAD`, `POST` | `/users/data/requests/{request_id}/status` | Render or consume a one-time deletion-status capability; `POST` requires CSRF |
| `GET` | `/api/{api_version}/users/consents` | Read current consent and history |
| `PATCH` | `/api/{api_version}/users/consents` | Append consent decisions |
| `POST` | `/api/{api_version}/users/consents/import` | Import the current browser consent snapshot |
