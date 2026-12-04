# Command line client

The `casreg-cli` binary provides registry queries, OCI and Incus image transfer, token
management, and an interactive terminal interface. Run `casreg-cli --help` for
the complete syntax supported by the built binary.

## Commands

| Command | Behavior |
| --- | --- |
| `health` | Check `/server/healthz`. |
| `list [registries|repositories|tags]` | List server resources. |
| `search TERMS...` | Search public images by name and platform. |
| `push OCI_LAYOUT IMAGE` | Publish an OCI image layout. |
| `pull IMAGE OCI_LAYOUT` | Download an image into an OCI image layout. |
| `push --type incus METADATA ROOTFS casreg:ALIAS` | Upload Incus metadata and rootfs files, then wait for the server operation. |
| `pull --type incus casreg:ALIAS DIRECTORY` | Download Incus metadata and rootfs files into a directory. |
| `copy SOURCE DESTINATION` | Copy an image between remote references. |
| `tag SOURCE DESTINATION` | Add a remote tag for an image. |
| `rm IMAGE` | Delete an OCI manifest or Incus image after confirmation. |
| `get /api/v1/path` | Send an authenticated GET to an absolute API path. |
| `login [--token TOKEN]` | Save a token to the private client configuration. Without a token, an interactive terminal prompts securely; otherwise the client reads standard input. |
| `logout` | Remove the saved token. |

An unrecognized first argument is treated as a public image search. Use `--`
to search for a term that matches a command name. Search uses the versioned
JSON search API and supports `--type`, `--os`, `--architecture`, and `--limit`.
The `rm` command prompts before deleting; use `--force` in scripts. OCI
references use `registry/repository[:tag]`. Incus references use
`casreg:alias` (or `incus:alias`); `--type incus` selects Incus when local
paths do not identify the image type. Incus push arguments are the metadata
archive, rootfs file, and destination alias, in that order.

With no arguments in a terminal, the interactive TUI starts. On first run it
checks `/api/autodiscover`, optionally validates a bearer token through
`/api/{version}/server/auth/check` using the API version returned by discovery,
and lets you save the connection to the selected profile, the default profile,
both, or neither. The TUI includes registry/repository/tag browsing, account
and health views, login/logout, API reads, and OCI and Incus push/pull/copy/
tag/remove actions.

The full-screen TUI redraws the terminal and is not the screen-reader path.
Run a CLI command directly for plain, line-oriented output that works with
screen readers; `casreg-cli --help` lists the available commands.

## Server and authentication

There is no compiled server URL. Set `server.primary` in the profile or pass
`--server`. Authentication can use `--token`, a private `--token-file`, an
environment-provided token, or the token saved by `login` in the user's
configuration directory (`webappsgo/casreg/token`). Token lookup order is
`--token`, `--token-file`, `CASREG_TOKEN`, the profile's `auth.token`, the
profile's `auth.token_file`, then the default private token file. Tokens
supplied by `--token` or `CASREG_TOKEN` are not saved; use `login` to store a
token. The command-line value can be visible to local process inspection;
prefer a protected token file for automation.

`--config FILE` selects a YAML client profile. Relative profile names resolve
under the client configuration directory. Output can be selected with
`--output json|table|plain`; `--limit`, `--user`, `--type`, `--os`, and
`--architecture` filter supported list/search requests. `--debug`, `--color`,
and `--lang` configure diagnostics and display.

`--color=off` or any falsey value always disables ANSI. On a TTY, only an
explicit CLI `--color=on` or another truthy value overrides `NO_COLOR` or
`TERM=dumb`; configured color cannot override `TERM=dumb`.

The client reads these environment variables, with command-line flags taking
precedence where a flag exists:

| Variable | Setting |
|---|---|
| `CASREG_SERVER_PRIMARY` | `server.primary`; not saved to the profile. |
| `CASREG_SERVER_TIMEOUT` | `server.timeout`. |
| `CASREG_TOKEN` | `auth.token`; never saved to the profile. |
| `CASREG_OUTPUT_FORMAT` | `output.format`. |
| `CASREG_OUTPUT_COLOR` | `output.color`; applies only on a TTY and never overrides non-empty `NO_COLOR`. |
| `CASREG_OUTPUT_EMOJI` | `output.emoji`; applies only on a non-dumb TTY and never overrides `NO_COLOR`. |
| `CASREG_DEBUG` | `debug`. |

Any non-empty `NO_COLOR` disables color and emoji output, with no override.
When `NO_COLOR` is unset, `TERM=dumb` blocks configured color and all emojis;
an explicit CLI truthy `--color` value may override that for ANSI color only.
Piped or redirected stdout never includes ANSI color or emojis.

## Shell integration

The binary generates completion scripts for Bash, Zsh, Fish, and PowerShell.
`--shell completions [SHELL]` prints a script; `--shell init [SHELL]` prints
the command for loading it in the current shell. If omitted, the shell is
detected from `SHELL` and falls back to Bash. For example:

```sh
eval "$(casreg-cli --shell init bash)"
```

`--shell --help` describes the integration flags. The server binary exposes
the same completion and initialization interface. Its value-taking command
flags support both `--shell --help` and `--shell help`; `--service`,
`--maintenance`, and `--update` accept the same help forms before their values
are parsed. Each command prints its own usage text without loading runtime
configuration.

## Server binary

The `casreg` server binary supports `--help`, `--version`, and `--status`,
plus `--mode`, `--config`, `--data`, `--cache`, `--log`, `--backup`, `--pid`,
`--address`, `--port`, and `--baseurl`. Shared output options are `--color`,
`--lang`, and `--debug`; `--daemon` and `--i2p` modify server startup. Use
`casreg --help` for defaults and `casreg --service --help` for the supported
service manager actions.

When a CLI or `--maintenance` command starts as root on a supported Unix host,
it prepares and repairs the system paths, then drops to the `casreg` service
account before loading configuration or accessing the database. `setup-token`
retains the fact that the caller was originally elevated for authorization.
`--maintenance update yes` retains root so it can replace a system-installed
binary.

The server parser accepts several `--maintenance` actions, but only
`setup-token` and `mode` are currently implemented; other maintenance actions,
including secret rotation and backup/restore, return a not-implemented error.
The `--maintenance update` alias is implemented as described below. The
server update command supports `--update check`, `--update yes`, and
`--update branch {stable|beta|devel}`. The no-argument form performs `yes`,
and `--maintenance update [command]` is an alias. `branch` writes the selected
channel to the file that supplies `server.update.branch`; `check` queries
GitHub without installing.
`yes` verifies the release checksum, replaces an eligible binary, and restarts
it. A non-root invocation may update only a regular, non-symlink executable
owned by that user in a writable install directory; system installs require
the appropriate elevated invocation.

The daily `update_check` scheduler task checks the configured channel and
stores the last successful result. With `auto_install: false` (the default),
it notifies server administrators when an update is available. With
`auto_install: true`, a server started as root on a supported non-Windows
platform stages an eligible update and requests a supervised restart; other
server processes notify administrators and leave installation for an
operator. Startup verifies and applies the staged binary, then checks
readiness and rolls back a failed start on a later elevated startup. Windows
scheduled installation is disabled. If a Windows service update fails its
readiness check, recovery must run from an elevated administrator prompt
outside the service. See [Administration](admin.md) for the server update
controls and [Configuration](configuration.md#server-update-channel) for the
policy settings.
