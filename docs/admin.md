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

The default admin page prefix is `/server/administration`; set
`CASREG_ADMIN_PATH` to change the final path component.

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

The setup wizard saves server mode, public origin, timezone, branding title,
and multi-user enablement. Certificate provisioning is not currently available
in the wizard. Use the configuration guide to manage those settings directly.

## Dashboard and admin API

The dashboard requires an authenticated server administrator. The API lives
under `/api/v1/server/administration` by default and provides user listing and
creation, moderation actions, organization and registry listings, scheduler
controls, owner-scoped admin token management, system statistics, and cleanup.
See [API](api.md#server-administration-api) for paths.

The current dashboard is a limited server-rendered surface. TOTP profile
security is available at `/server/{admin_path}/{username}/profile/security`
and through the matching API. The profile page and API expose only the signed-in
administrator's account metadata and support username, account email, and
notification email changes. Email changes require the current password; account
email changes also require TOTP or a recovery key when TOTP is enabled. When
email verification is active, hashed one-use links keep the existing address
active until the new address is verified. Opening a verification link shows a
confirmation form; its CSRF-protected POST applies the change so mail scanners
cannot consume the token. The profile page has CSRF-protected
forms for profile details and password changes. Password changes follow the
configured policy and history, preserve the current browser session, and sign
out other sessions. Several other settings pages, billing, audit, and full
system-management features remain unfinished.

The scheduler page at `/server/{admin_path}/scheduler` lists tasks and their
next and last run state. Each task detail page allows an admin to edit its
schedule, run it immediately, and enable or disable it when the task permits.
Each mutation uses a CSRF-protected form and returns to the task detail page.

Other implemented administration pages include server settings, SSL/TLS,
administrator security and authentication policy, user accounts and
moderation, organizations, registry listings, system statistics, security
report triage, and the Tor and I2P overlay status pages. The overlay pages are
available only when their corresponding runtime is enabled. Security report
operators can review and update report status, severity, researcher comments,
and disclosure dates; report contents are decrypted only for authorized
review. Tor and I2P controls depend on the runtime and configuration and do
not make either network available by themselves. The current pages cover only
the operations implemented by their corresponding handlers; they are not a
complete interface for every setting or feature described in AI.md. In
particular, broad system configuration, audit, billing, and several advanced
management workflows remain incomplete.

The administrator API-token page at
`/server/{admin_path}/security/tokens` lists only the signed-in admin's safe
token metadata. CSRF-protected HTML forms let the admin revoke or rotate an
active token without JavaScript. Rotation redirects back to the page and
shows the replacement once; the encrypted reveal is consumed from that admin
session. Owner-scoped API routes list, revoke, and rotate admin tokens, with
the rotated plaintext returned only in the rotation response. New named admin
tokens are not created from this page. AI.md also specifies a current-token
issue/regenerate action on the admin profile. The profile token API returns
metadata for the Bearer token used by the caller and can rotate that token
once. The browser profile action that issues a first token is not yet
available; the browser-session regeneration behavior needs clarification
because the page has no current Bearer token.
