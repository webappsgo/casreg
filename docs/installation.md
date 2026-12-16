# Installation

GitHub publishes a rolling Devel prerelease with server and CLI binaries for
the supported platforms, alongside SHA-256 and SHA-512 manifests. GHCR
publishes `ghcr.io/webappsgo/casreg:devel`. There is no stable release yet.
The repository also includes build and Compose definitions; inspect their
defaults and review them before exposing an instance to a network.

## Build from source

The repository contains a Go module and a Makefile. Use the project Makefile
targets from the repository root; the supported build and test environment is
the project's Docker toolchain, as described in [Development](development.md).
To use the Devel prerelease, download the binary and checksum manifests from
the [Devel release](https://github.com/webappsgo/casreg/releases/tag/devel),
then verify the binary against `sha256.txt` or `sha512.txt` before running it.
The prerelease is not a stable release. For a local build, `make build`
produces the server and CLI binaries under the project-scoped temporary build
directory described by the Makefile. Copy the server binary from that
directory to the target host.

## Docker

Build the host-platform image from the checkout with `make docker`. Start the
repository Compose configuration with
`docker compose -f docker/docker-compose.yml up -d --pull never`. The
configuration declares `pull_policy: always`, so `--pull never` makes Compose
use the locally built application image instead of pulling from GHCR. The
configuration uses
port 80 in the application container and persistent mounts for configuration
and data. Review the actual Compose file before exposing the service. The
published Devel image is available as `ghcr.io/webappsgo/casreg:devel`.

## Binary and system service

Run the built server binary directly to start it in the foreground. To install
an operating-system service on a host with systemd or OpenRC, run
`sudo casreg --service --install` as root, or run `casreg --service --install`
as a regular user to install a per-user systemd service when available. The
service command also supports `start`, `stop`, `restart`, `reload`,
`--uninstall`, and `--disable`; use `casreg --service --help` for details.
Service installation is a host operation and is not needed inside the
application container.

### Windows service

Open PowerShell as an administrator, then run the server executable's service
installer:

```powershell
.\casreg.exe --service --install
```

The installer copies the executable into Program Files, creates an automatic
Windows service, and runs it as the Virtual Service Account
`NT SERVICE\casreg`. Configuration, data, cache, logs, and backups are stored
under their ProgramData directories. Service management commands, including
`start`, `stop`, `restart`, `--disable`, and `--uninstall`, also require an
elevated administrator prompt. Uninstall asks for confirmation and removes the
service data while leaving the executable in Program Files; the command prints
its path if you also want to remove it.

## Run the server

Outside an application container, the server binds to `[::]` for dual-stack
IPv4 and IPv6 and selects an available HTTP port from `64000` through `64999`;
the selected port is persisted in configuration. If the host has no IPv6
support, it falls back to `0.0.0.0`. In application containers, it listens on
port `80`. Set
`PORT` to a single port or an `HTTP,HTTPS` pair when fixed listeners are
required. It initializes its database,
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
