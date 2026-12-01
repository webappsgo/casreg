# Installation

casreg is not yet published with a verified release artifact or deployment
image. The repository includes build and Compose definitions; inspect their
defaults and review them before exposing an instance to a network.

## Build from source

The repository contains a Go module and a Makefile. Use the project Makefile
targets from the repository root; the supported build and test environment is
the project's Docker toolchain, as described in [Development](development.md).
No prebuilt binary download is documented because a release artifact has not
been verified.

## Run the server

Outside an application container, the server binds to `0.0.0.0` and selects an
available port from `64000` through `64999`; the selected port is persisted in
configuration. In application containers, it listens on port `80`. Set
`PORT` explicitly when a stable port is required. It initializes its database,
migrations, first-run setup token, application secrets, storage backend, and
scheduler during startup. See [Configuration](configuration.md) for current
environment settings.

The standard image health check runs `casreg --status`. Compose definitions are
provided for deployment, development, tests, and the all-in-one image; review
their environment variables and mounted paths before deployment.

## First-run administration

Startup initializes a first-run setup token. The setup UI is at
`/server/administration/setup` with the default admin path; the admin path is
configurable. The server also exposes the login page at `/server/auth/login`.
Do not expose an unconfigured instance publicly. See [Administration](admin.md)
and [Security](security.md).
