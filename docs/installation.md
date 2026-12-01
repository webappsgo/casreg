# Installation

casreg is not yet published with a verified release artifact or deployment
image. Build and deployment instructions are therefore for development only.

## Build from source

The repository contains a Go module and a Makefile. Use the project Makefile
targets from the repository root; the supported build and test environment is
the project's Docker toolchain, as described in [Development](development.md).
No prebuilt binary download is documented because a release artifact has not
been verified.

## Run the server

The server listens on `0.0.0.0:8080` by default. It initializes its database,
migrations, first-run setup token, application secrets, storage backend, and
scheduler during startup. See [Configuration](configuration.md) for current
environment settings.

The repository has a Dockerfile, but its health check currently targets `/health`
while the server health page is `/server/healthz`. Treat the image as
unverified for deployment until that mismatch and the image build are checked.
There is no checked-in Compose deployment definition.

## First-run administration

Startup initializes a first-run setup token. The setup UI is at
`/server/administration/setup` with the default admin path; the admin path is
configurable. The server also exposes the login page at `/server/auth/login`.
Do not expose an unconfigured instance publicly. See [Administration](admin.md)
and [Security](security.md).
