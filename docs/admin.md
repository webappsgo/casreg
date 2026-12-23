# Administration

The shared `/server/auth/login` page accepts server-admin or, when
multi-user is enabled, regular-user credentials. Regular users can also sign
in with their email address. Successful logins establish HttpOnly browser
sessions; admin sessions redirect to the admin dashboard and user sessions to
`/users`. Accounts with TOTP enabled complete the additional
step at `/server/auth/2fa`, or use a one-time recovery key at
`/server/auth/recovery/use`. The separate operator-token form is available
after first-run setup and creates a session for the primary administrator.
Logout is handled by the CSRF-protected `POST /server/auth/logout` route.
The login page links to `/server/auth/password/forgot` and
`/server/auth/username/forgot`; reset and reminder responses do not reveal
whether an account exists.
Signed-in users can change their password at `/users/security/password`, and
`/.well-known/change-password` redirects to that page or the password-recovery
page according to authentication state.
Active browser sessions can be reviewed and revoked at
`/users/security/sessions`.

Expired or temporary passwords create restricted sessions. Users and server
admins can only log out, refresh CSRF state, or use
`/server/auth/password/change-required` until they choose a password that
meets the configured policy and history requirements.

The default admin page prefix is `/server/administration`; configure
`server.admin_path` to change the final path component.

The Server Info page at `/server/{admin_path}/info` shows the application
version and commit, build date, runtime platform, server mode, and configured
database and storage backends. Its Bearer-authenticated JSON mirror is
`GET /api/{version}/server/{admin_path}/info`.

The `/server/{admin_path}/email` page edits SMTP and sender settings and can
queue a test message to the supplied address or the signed-in administrator's
notification/account email. Its forms require CSRF tokens. The email settings
API exposes redacted values at `GET /api/{version}/server/{admin_path}/email`
and accepts partial updates with `PATCH`; SMTP passwords are write-only and
stored in `secrets.yml`.

Backup administration is available at `/server/{admin_path}/backup`. It
supports archive creation, verification, restoration, retention and import
limits, and encrypted scheduled-backup password management. Restoring requires
the exact `RESTORE` confirmation; encrypted archives also require the archive
password and a separately entered new scheduled-backup password. The accepted
restore form returns a server-rendered page that reloads while the server
enters maintenance and restarts. Remote database restore is not yet available.
Email templates
are listed at `/server/{admin_path}/email/templates`; each editor supports
saving, resetting, previewing unsaved content, and sending a test message.
External identity providers are managed under
`/server/{admin_path}/security/auth/{oidc|ldap|saml}` with provider-specific
forms, diagnostics, typed removal, and SAML metadata and certificate actions.
Mutations use admin-session CSRF-protected forms; their API counterparts use
Bearer authentication.

Authenticated users can export their account data or request account deletion
through the self-service flows described in the [API reference](api.md#account-data-and-consent).
Server administrators can review request state from the Data Requests page;
deletion requests remain cancellable during the 24-hour cooling-off period.

The Updates page at `/server/{admin_path}/updates` edits the release channel,
scheduled install preference, release delay, and minimum CLI/agent versions.
Its JSON mirror supports `GET` and partial `PATCH` at
`/api/{version}/server/{admin_path}/updates`; PATCH nests settings under
`update` (for example, `{ "update": { "branch": "beta" } }`). In Cluster
Mode, update settings are saved to shared database configuration and applied
by every node. Minimum versions must match the selected channel's stable, beta,
or devel format. Manual release checks and
installs are available through `casreg --update check` and `casreg --update`.
The page can check for releases, stage a confirmed update, dismiss a version
for the signed-in administrator, and request a confirmed restart. Dismissals
are stored separately for each administrator. The daily `update_check` task
stores successful checks and sends availability notifications when an update
is found. If `auto_install` is enabled, a root-started server on a supported
non-Windows platform stages the release and requests a supervised restart;
other processes only notify administrators. Startup verifies the staged file
and rolls back if the new version does not pass readiness. Windows service
installs require an elevated `--update yes` process; that process waits up to
90 seconds after the SCM restart for the candidate's ready marker and performs
finalization or rollback itself. The candidate's readiness watchdog is
60 seconds. User-mode installs use the installing user's identity on every
platform, including Windows installs under the user's profile without a
service. Their `--update yes` process supervises a user-service restart for up
to 90 seconds; without a user service manager, the next start consumes a
one-shot attempt marker and runs the watchdog, and a later start rolls back a
candidate that never became ready. These flows never elevate. See
[Configuration](configuration.md#server-update-channel) for channel,
release-delay, and privilege behavior. If Windows rollback fails or the
elevated updater cannot complete recovery, an administrator must recover the
service from an elevated prompt outside the service.

The Logs page at `/server/{admin_path}/logs` lists configured access, server,
error, security, debug, and audit logs. A selected log view supports bounded
newest-first search and UTC RFC 3339 time filters, downloads the log, and
allows typed `CLEAR` truncation for file logs. Its GET filter toolbar keeps
search and Apply visible on phones, places optional fields behind a native
disclosure below 768 px, and lays the fields out directly from 768 px upward.
Submitted filters appear as individual removable links; removing one preserves
the others and resets the paging cursor. Page size is selected in the results
header. Audit entries are read-only and additionally filter by category,
severity, result, actor, IP, and date range. The date range defaults to Today
and offers Last 7 days, Last 30 days, and Custom; custom bounds use UTC.
GET exports provide JSONL or CSV for the current page, matching filters, or
the full file. Audit timestamps display in the server's local timezone while
date filters remain UTC.
Bearer-authenticated API routes under `/api/{version}/server/{admin_path}/logs`
provide log metadata, filtered entries with opaque cursors, downloads, and
truncation for file logs. The runtime currently writes configured server,
error, access, security, and debug files, with credential redaction and
per-kind text, JSON, or protocol format selection. Size and time rotation plus
retention are checked when an event is written and by the daily `log_rotation`
scheduled task, including while files are idle. The configured audit JSONL
file is authoritative: each record has a ULID and SHA-256 chain, is
synchronized before its database mirror is attempted, and is verified at
startup and rotation. The audit viewer and download read that file, so a
missing database mirror does not hide an event. Rotation preserves the chain
anchor even when `keep: none` removes the archived file. A configured valid
system-mode group receives read access through the audit directory; otherwise
the audit file and anchor remain private. Remote log delivery and cross-host
tamper protection are not implemented. File-backed log views show unavailable
when the configured log file does not exist.

The Logs page also provides a no-JavaScript settings form. `GET` and `PATCH`
`/api/{version}/server/{admin_path}/logs/settings` read and partially update
the local log formats, custom access format, compression setting, and syslog
configuration. The form posts to `/server/{admin_path}/logs/settings` and uses
the same validation, configuration persistence, and changed-key audit event.
Settings are returned without secret file paths; syslog TLS file values are
file names resolved inside the configuration SSL directory. Remote syslog
delivery is not yet active, even when its configuration is enabled.

`GET /api/{version}/server/{admin_path}/logs/{type}/export` exports stored
entries with optional UTC `since` and `until` bounds, a case-sensitive `q`
substring, and a `limit` of up to 100,000 entries. Choose `format=text` to
preserve stored lines or `format=json` for NDJSON; `format=cef` is available
only for a security log configured as CEF. Exports are private, streamed as
attachments, limited to 100 MiB, and recorded as `log.exported` audit events.
`POST /api/{version}/server/{admin_path}/logs/test-format` accepts a log kind,
format, and optional access custom format. It validates the choice and returns
one sample containing the documentation address `192.0.2.1`; it does not write
to a log or contact a remote sink. The Logs page provides the matching
CSRF-protected form and renders the result on the same page without JavaScript.

When `log.security.type` is `fail2ban`, `/logs/security/fail2ban` renders the
generated filter and jail rules. The page and the Bearer API route
`GET /api/{version}/server/{admin_path}/logs/security/fail2ban` only generate
text; they never install or change Fail2ban rules or the host firewall. Copy
the rules into the displayed Fail2ban directories and configure the service
yourself. The page links to `/logs/security/fail2ban/download?part=filter` and
`?part=jail`; the API accepts the same `part` values for a plain-text
attachment. These routes return `409` when the security log is not in the
Fail2ban format.

### Database settings

The Database page at `/server/{admin_path}/database` shows the active driver
and lets an administrator select SQLite, libSQL, PostgreSQL, MySQL/MariaDB, or
MSSQL for the next start. URL, token, host, port, name, username, password,
and SSL mode are validated before saving. Password and token inputs are
write-only; leaving them empty preserves the stored value. The Test Connection
button checks the submitted values without saving them. Saving persists
passwords and tokens in `secrets.yml`, records only changed `db.*` key names
in `config.updated`, and requires a restart. Saving never migrates data or
switches the running database. The matching admin API routes are
`PUT /api/{version}/server/{admin_path}/settings/database` and
`POST /api/{version}/server/{admin_path}/settings/database/test`.

## First-run setup

On server startup, casreg initializes a first-run setup token if one is needed.
Open `/server/administration/setup`, submit the one-time token, and complete
the six steps: administrator account, one-time API token, server branding and
configuration, security, optional services, and completion. The setup token
is checked on every form submission. The primary administrator account
requires an account email. When email verification is active and SMTP is
configured, setup sends a one-use verification link; otherwise the email is
verified when saved. If TOTP is enabled, save and acknowledge the recovery
keys before proceeding. The setup token and generated credentials are secrets;
do not publish them or place them in issue reports or logs.

The setup wizard saves server mode, `server.fqdn` for operator reference,
timezone, branding title, and multi-user enablement. It does not set
`server.public_origin`; configure that independently in `server.yml` or on the
URL Detection page. Step 5 can enable HTTPS with automatic certificate
detection, configure a manual certificate and key under the private
`{config_dir}/ssl/` directory, or enable Let's Encrypt with a contact email,
challenge type, and optional staging mode. Manual certificate and key paths
must be supplied together and load as a matching pair. HTTPS listener settings
take effect after restart; Let's Encrypt settings apply at the next issuance or
renewal.

## Dashboard and admin API

The dashboard requires an authenticated server administrator. The API lives
under `/api/v1/server/administration` by default and provides user listing and
creation, moderation actions, organization and registry listings, scheduler
controls, owner-scoped admin token management, system statistics, and cleanup.
See [API](api.md#server-administration-api) for paths.

## Server-rendered page inventory

All administration pages use the configured `server.admin_path` in place of
`administration`. Most require an administrator browser session; first-run
`/setup` is authorized by the setup token before the primary administrator is
created. Administrator page mutations use CSRF-protected forms; the initial
setup-token exchange follows the setup flow. In the table, each listed suffix
is appended to `/server/{admin_path}`; dynamic path segments are shown in
braces.

| Area | Pages |
|---|---|
| Dashboard and setup | Prefix itself (dashboard), `/setup`, `/maintenance`, `/info` |
| Server configuration | `/settings`, `/database`, `/branding`, `/privacy`, `/updates`, `/url`, `/network`, `/network/blocklists`, `/network/geoip` |
| Web content | `/announcements`, `/footer`, `/pages`, `/pages/{about|privacy|contact|help|terms}`, `/web`, `/web/robots`, `/web/security`, `/web/well-known` |
| TLS and overlays | `/ssl`, `/network/tor`, `/network/i2p` |
| Security | `/security`, `/security/firewall`, `/security/settings`, `/security/ratelimit`, `/security/tokens`, `/security/blocked-ips`, `/security/allowlist`, `/security/locked-accounts`, `/security/reports`, `/security/reports/{tracking_id}`, `/security/policy`, `/security/encryption`, `/security/keypair`, `/security/thanks` |
| External identity | `/security/auth`, `/security/auth/{oidc|ldap|saml}`, `/security/auth/{oidc|ldap|saml}/new`, `/security/auth/{oidc|ldap|saml}/{provider}` |
| Accounts and organizations | `/admins`, `/users`, `/users/invites`, `/moderation/users`, `/moderation/users/{id}`, `/moderation/orgs`, `/moderation/orgs/{slug}`, `/moderation/orgs/new`, `/moderation/orgs/invites`, `/orgs`, `/orgs/registries` |
| Administrator self-service | `/{username}/profile`, `/{username}/profile/security`, `/{username}/profile/security/totp/setup`, `/{username}/profile/security/passkey/setup`, `/{username}/preferences`, `/{username}/notifications`, `/{username}/notifications/preferences` |
| Operations | `/email`, `/email/templates`, `/email/templates/{name}`, `/scheduler`, `/scheduler/{id}`, `/backup`, `/storage`, `/nodes`, `/nodes/add`, `/nodes/remove`, `/nodes/settings`, `/nodes/{node}`, `/notifications`, `/compliance`, `/tracking`, `/stats`, `/metrics`, `/logs`, `/logs/{type}`, `/logs/audit`, `/logs/security/fail2ban` |

The listed suffixes are registered in the application page registry. Optional
organization and user pages follow their feature predicates; the server page
registry applies those predicates to the public Help, Preferences, and sitemap
inventories. Some form actions and downloads have their own routes but do not
render a separate page; their contracts are in the [API reference](api.md).

The Metrics page at `/server/{admin_path}/metrics` controls endpoint aliases,
system/runtime collection, and the firewalled unauthenticated escape hatch.
In Cluster Mode, these shared settings are stored in `srv_config` and
propagated to each node; a single instance writes them to its effective config
file. Service tokens remain in `secrets.yml`.

The global operator token can be regenerated from the Configuration page at
`POST /server/{admin_path}/security/token/regenerate`. A password-authenticated
session confirms the current password; an operator-token-authenticated session
confirms the current token. If the administrator has TOTP or passkeys enrolled,
the form also requires one matching second factor. A passkey-only administrator
completes a session-bound WebAuthn reauthentication challenge. The new token is
shown once, saved to `secrets.yml`, and replaces sessions authenticated with
the old operator token; password-authenticated administrator sessions remain
valid.

Administrator profile security is available at
`/server/{admin_path}/{username}/profile/security` and through the matching API.
The page and API expose only the signed-in
administrator's account metadata and support username, account email, and
notification email changes. Email changes require the current password; account
email changes also require TOTP or a recovery key when TOTP is enabled. When
email verification is active, hashed one-use links keep the existing address
active until the new address is verified. Opening a verification link shows a
confirmation form; its CSRF-protected POST applies the change so mail scanners
cannot consume the token. The profile page has CSRF-protected
forms for profile details and password changes. Password changes follow the
configured policy and history, preserve the current browser session, and sign
out other sessions. The same security page lists active admin sessions with
their last activity, IP address, and user agent; a CSRF-protected form revokes
an individual session but never the current one. The Bearer API provides the
same owner-scoped list and revoke operations. New databases use opaque, random,
non-secret session IDs separate from the cookie credential; upgrades retain
the existing session ID key type. The database stores only a unique SHA-256
hash of each cookie credential. The Logs page provides read-only audit viewing
and export.

The storage page at `/server/{admin_path}/storage` shows cataloged image bytes
by registry, user, and organization, plus blobs with a zero reference count.
Its no-JavaScript cleanup form requires a fresh administrator password, the
typed phrase `GARBAGE COLLECT`, and a TOTP code or one-time recovery key when
TOTP is enabled. It queues a durable cleanup operation; the scheduled worker
deletes eligible blobs and records the result for the page and the storage API.

When `server.security.passkeys_enabled` is enabled, the profile security page
supports TOTP setup at `/server/{admin_path}/{username}/profile/security/totp/setup`
and passkey setup at `/server/{admin_path}/{username}/profile/security/passkey/setup`,
registration, recovery-key acknowledgment, renaming, and password-confirmed
revocation. Passkey-only profile actions first request a five-minute,
single-use assertion challenge at
`/api/{api_version}/server/{admin_path}/{username}/profile/security/reauthenticate/passkey/challenge`;
the challenge is bound to the administrator's session or token fingerprint,
origin, and RP ID. A passkey cannot authenticate until its
recovery keys are acknowledged. These actions use CSRF-protected forms and
affect only the signed-in administrator's credentials.

An administrator replacing an active authenticator must enter its current
TOTP code when starting setup. The existing factor remains active until the
replacement is verified and the new recovery keys are acknowledged.

The scheduler page at `/server/{admin_path}/scheduler` lists tasks and their
next and last run state. Each task detail page allows an admin to edit its
schedule, run it immediately, and enable or disable it when the task permits.
Each mutation uses a CSRF-protected form and returns to the task detail page.

The URL Detection page at `/server/{admin_path}/url` edits the trusted-proxy
learning controls and `server.public_origin`. It lists normalized `DOMAIN`
entries and persisted trusted-proxy host observations while learning is
enabled. A proxy host is persisted after it reaches `min_samples` within
`sample_window`; those pending samples reset at restart, while qualified hosts
persist. When `web.cors` is a list, qualified hosts and every `DOMAIN` entry
are added to the allow-list; `remote` names the learned hosts and `fqdn` adds
the resolved request origin. The default `*` remains allow-all and is not
narrowed by either source. Explicit `DOMAIN` entries are not learning samples.
When links resolve to `http` because neither `server.public_origin` nor a
trusted proxy's HTTPS observation is available, the page displays the TLS
termination notice required for operators. URL setting changes create one
`config.updated` audit event containing the changed key names.
In Cluster Mode, these shared settings are written to `srv_config` and
propagated to each node; a single instance writes them to the effective
configuration file.

The Tracking page at `/server/{admin_path}/tracking` configures the analytics
provider, site identifier, and optional self-hosted endpoint. Supported
providers are Google Analytics, Matomo/Piwik, Open Web Analytics, Fathom,
Plausible, Umami, Simple Analytics, and Cloudflare Web Analytics. Provider
scripts render only after the visitor accepts analytics consent and the
analytics cookie category is enabled. Global Privacy Control, configured
`DNT: 1`, and Tor or I2P requests suppress tracking. Provider bootstrap code is
served from `/server/tracking.js`; that endpoint returns `404` without consent
and uses `Cache-Control: no-cache`. The CSP allows only the configured
provider's script and connection origins and never enables inline scripts.
In Cluster Mode, these shared values are stored in `srv_config`; a single
instance writes them to the effective configuration file.

The Server Admin area is server-rendered. Its mounted pages include the
dashboard and first-run wizard; administrator invites and account management;
server settings, branding, privacy, notification policy, updates, compliance,
SSL, email, web content, announcements, and footer; logs, storage, scheduler,
and system statistics; authentication, password
policy, rate limits, administrator tokens, security reports, blocked IPs,
allowlist, and locked accounts; user management and moderation; organizations
and registries; cluster nodes; GeoIP and blocklists; and per-administrator
profile, security, appearance, and notification preferences. User and
organization pages are available when those features are enabled. The I2P
page is mounted; the Tor page is mounted only when the selected runtime
provides Tor administration. Actions that depend on Tor, I2P, or a configured
backend remain conditional on that runtime and configuration. Backup
management, email-template editing, and external-auth provider management
have matching mounted Server Admin pages.

Mounted page paths use `/server/{admin_path}` as their base: the dashboard,
`/setup`, `/admins`, `/admins/invite`, `/users`, `/users/invites`, `/info`,
`/settings`, `/branding`, `/privacy`, `/notifications`, `/updates`, `/url`,
`/compliance`, `/ssl`, `/email`, `/pages` and its `about`, `privacy`,
`contact`, `help`, and `terms` editors, `/web`, `/web/robots`, `/web/security`,
`/web/well-known`, `/footer`, `/announcements`, `/security`,
`/security/settings`, `/security/ratelimit`, `/security/auth`,
`/security/auth/{oidc|ldap|saml}` with each kind's `new` and provider detail,
`/backup`, `/email/templates` and its template editors,
`/security/tokens`, `/security/reports` and report detail, `/security/encryption`, `/security/firewall`, `/security/blocked-ips`,
`/security/allowlist`, `/security/locked-accounts`, `/security/policy`,
`/security/keypair`, `/security/thanks`, `/tracking`, `/logs` and log views,
`/storage`, `/scheduler` and task detail, `/stats`, `/nodes` and its add,
settings, remove, and detail pages, `/network`, `/network/blocklists`, `/network/geoip`,
`/network/i2p`, and `/network/tor` when Tor administration is available.
Per-administrator pages are `/{username}/profile`, `/{username}/profile/security`,
`/{username}/preferences`, `/{username}/notifications`, and
`/{username}/notifications/preferences`. User invitations and organization
pages are mounted only when their features are enabled. During active startup
database recovery, `/maintenance` provides the read-only recovery view.

The Encryption Key page shows the active key version without exposing key
material. Rotation requires the administrator's current password, the typed
confirmation `ROTATE`, and a reason of 10–500 characters. Rotation re-encrypts
dependent data, retains the previous key during the 30-day grace period, and
records the reason in the security audit log.

The Security Keypair page can rotate the cluster-wide installation secret.
The action re-prompts for the administrator password, requires the typed
confirmation `ROTATE` and a reason of 10–500 characters, and records the reason
in the security audit log. It re-encrypts the PGP private key and keeps the
previous secret for seven days so existing security-report links remain valid.

The Network page shows HTTP and HTTPS listener status and lets an administrator
save the bind address, HTTP port, and trusted proxy policy. Address and port
changes require a restart. The form is protected by shared CSRF middleware and
rejects unsupported fields and invalid proxy addresses before persistence.
The Firewall page summarizes configured protections and links to blocked IPs,
the allowlist, and locked accounts. Blocked-IP exports are private CSV or JSON
attachments and are never cached.

The Footer editor writes the HTML body to `branding.content.footer` in
the effective configuration source. Its preview shows the sanitized fragment;
the public footer displays a nonblank fragment above its built-in rows.

When organizations are enabled, `/moderation/orgs` provides the server-admin
organization list and detail pages. Creation is shown only when the configured
creation mode permits it; creation-code management is shown only in invite
mode. Generated codes are displayed once and are not stored or listed in
plaintext. The administrator profile page issues or regenerates the dedicated
`profile` API token after password and, when enabled, second-factor
verification; adopting an existing admin token preserves its value and shows
no secret.

Server-rendered forms are the browser interface for user-facing changes.
Machine-only and protocol-compatibility operations do not have browser forms.
Audit records are read-only in the viewer, and audit exports are supported.
The `/security/auth` page displays
the shared password policy and provides a CSRF-protected, no-JavaScript form
to update it using the authentication API's validation and compliance floors.
Its OIDC, LDAP, and SAML pages manage providers,
connection diagnostics, and SAML service-provider certificates. Configured
sign-in flows are separate from provider administration.

Network administration includes the read-only firewall overview, blocked-IP
and allowlist management, GeoIP country policy and database updates, and
blocklist source/settings management. The blocked-IP list links each active
address or CIDR to a detail page with its block state, related audit events,
and CSRF-protected unblock, extend, and make-permanent forms. Cluster pages list nodes, show node
details, edit local identity settings, generate one-time join tokens, and apply
encrypted bootstrap data when a node joins. Nodes write heartbeats directly to
the shared database, which drives health status and primary election. Leaving
a cluster requires the explicit `LEAVE` confirmation. It removes only the
current node, records the versions of shared application secrets that node
held, audits the removal, clears local cluster credentials, and places the
server in `cluster_join` maintenance until it rejoins. It does not remove
another node or convert the installation to standalone mode.

During startup database recovery, `/server/{admin_path}/maintenance` shows the
current retry state and operator guidance. Health endpoints expose the same
maintenance state for monitoring. The page is available only while database
initialization or migration is unavailable; ordinary Server Admin pages are
separate from this read-only recovery view.

The administrator API-token page at
`/server/{admin_path}/security/tokens` lists only the signed-in admin's safe
token metadata. CSRF-protected HTML forms let the admin revoke or rotate an
active token without JavaScript. Rotation redirects back to the page and
shows the replacement once; the encrypted reveal is consumed from that admin
session. Owner-scoped API routes list, revoke, and rotate admin tokens, with
the rotated plaintext returned only in the rotation response. New named admin
tokens are not created from this page. The profile-token API returns safe
metadata for the administrator's dedicated `profile` token and can create it
or regenerate it in place without changing the Bearer token that authenticated
the request. The profile page can create or regenerate this token after
password verification and, when MFA is enrolled, one applicable second-factor
proof. Passkey-only administrators complete a same-origin WebAuthn assertion;
without JavaScript they can enroll TOTP from the security page first. With no
MFA, password alone is sufficient. The API action enforces the same proof
rules. The token plaintext is revealed once through the authenticated admin
session. An administrator can also adopt
an existing owned `adm_` token as the profile token without changing its
value. Adoption never reveals the token.

## Notification center and online sessions

The admin header shows the signed-in administrator's notification count and
recent items. Its center is
`/server/{admin_path}/{admin_username}/notifications`; the matching API is
`/api/{version}/server/{admin_path}/{admin_username}/notifications`. Each
administrator has separate notification records. Mark-read, mark-all-read,
and clear actions apply only to the signed-in administrator and use
CSRF-protected browser forms or the admin Bearer token.

The header also shows the number and usernames of administrators with an
active, unexpired browser session. It does not expose their IP addresses,
session duration, last activity, or device details. Each administrator can
manage event-level WebUI and email delivery at
`/server/{admin_path}/{admin_username}/notifications/preferences`; security
events are locked on, and email controls are hidden when SMTP is unavailable.
The corresponding Bearer API supports `GET` and partial `PATCH` at
`/api/{version}/server/{admin_path}/{admin_username}/notifications/preferences`.
The browser notification bell uses an owner-scoped WebSocket, reconnects with
backoff, and polls the server-rendered history page while disconnected.
# Privacy request operations

The compliance dashboard includes pending export and deletion requests.
Requests are processed by the `privacy_request_worker` scheduled task; expired
exports and terminal request metadata are removed by `privacy_request_cleanup`.
The worker retains only a stable error code for failed jobs, and export
contents are never written to logs. When multi-user accounts are enabled, the
dashboard also links to `/server/{admin_path}/compliance/breaches`, where
administrators can record and review breach reports, investigate a breach,
advance its lifecycle, review notification totals and its audit timeline, and
download an authority report. Completed compliance snapshots are available as
private no-store attachments at
`/server/{admin_path}/compliance/report/{report_id}`. These pages show aggregate affected-user data;
they never expose account identities. Regular-user role administration is at
`/server/{admin_path}/users/roles`; built-in roles are read-only, while custom
roles can be created, edited, and deleted after administrators are reassigned.
