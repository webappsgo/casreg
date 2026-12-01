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

The default admin page prefix is `/server/administration`; set
`CASREG_ADMIN_PATH` to change the final path component.

## First-run setup

On server startup, casreg initializes a first-run setup token if one is needed.
Open `/server/administration/setup`, submit the one-time token, and complete
the six steps: administrator account, one-time API token, server branding and
configuration, security, optional services, and completion. The setup token
is checked on every form submission. If TOTP is enabled, save and acknowledge
the recovery keys before proceeding. The setup token and generated credentials
are secrets; do not publish them or place them in issue reports or logs.

The setup wizard saves server mode, public origin, timezone, branding title,
and multi-user enablement. Certificate provisioning is not currently available
in the wizard. Use the configuration guide to manage those settings directly.

## Dashboard and admin API

The dashboard requires an authenticated server administrator. The API lives
under `/api/v1/server/administration` by default and provides user listing,
creation, update and deletion; organization and registry listings; system
statistics; and cleanup. See [API](api.md#server-administration-api) for paths.

The current dashboard is a limited server-rendered surface. TOTP profile
security is available at `/server/{admin_path}/{username}/profile/security`
and through the matching API. Several other settings pages, billing, audit,
and full system-management features remain unfinished; see the project
implementation backlog.

The administrator API-token page at
`/server/{admin_path}/security/tokens` lists only the signed-in admin's safe
token metadata. It never renders token hashes or plaintext. Owner-scoped API
routes list, revoke, and rotate admin tokens; rotation returns the replacement
plaintext only once. Named-token creation and no-JavaScript token actions are
not available because AI.md does not currently define their route contracts.
