# Administration

The server administration interface uses a separate browser session from the
bearer-token API. The default page prefix is `/server/administration`; set
`CASREG_ADMIN_PATH` to change the final path component. The login page is
`/server/auth/login` and logout is handled by `POST /server/auth/logout`.

## First-run setup

On server startup, casreg initializes a first-run setup token if one is needed.
Use the setup page at `/server/administration/setup` to configure the initial
server administrator. Treat the generated token as a secret and follow the
startup output's instructions. Do not publish it or place it in documentation,
issue reports, or logs.

## Dashboard and admin API

The dashboard requires an authenticated server administrator. The API lives
under `/api/v1/server/administration` by default and provides user listing,
creation, update and deletion; organization and registry listings; system
statistics; and cleanup. See [API](api.md#server-administration-api) for paths.

The current dashboard is a limited server-rendered surface. It does not provide
the full user, organization, registry, billing, audit, or system-management
features described in the product roadmap.
