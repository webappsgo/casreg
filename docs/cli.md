# Command line client

The `casreg-cli` binary provides registry queries, OCI and Incus image transfer, token
management, and an interactive terminal interface. Run `casreg-cli --help` for
the complete syntax supported by the built binary.

## Output and exit codes

Commands write requested data, help, version information, healthy status, and
normal progress to standard output. Errors, warnings, usage diagnostics, and
reasons for skipped or unavailable operations go to standard error. When a
command returns an error, it prints one diagnostic explaining the failure.
Machine-readable output contains only its requested document on standard
output, so it can be piped directly to another program.

Explicit `--help` and `--version` requests write to standard output and exit
with `0`. Usage errors print a problem and help hint to standard error and exit
with `2`. A non-empty `NO_COLOR` disables all color and emoji output and cannot
be overridden; output redirected from a terminal contains no ANSI colors or
emojis. `--status` exits only with `0` for healthy or `1` for unhealthy.
The server's `--status` labels and diagnostics use the selected `--lang`, the
configured default language, or the process locale. A failed health check
writes its localized reason to standard error and leaves standard output empty.

| Exit code | Name | Meaning |
| --- | --- | --- |
| `0` | Success | The command did what was asked, including help, version, no update available, healthy status, and graceful shutdown. |
| `1` | General error | A runtime failure not covered by a more specific code, a failed check, unhealthy status, or a recovered panic. |
| `2` | Usage | Invalid flags, missing arguments, or an unknown child command after a recognized parent command. |
| `65` | `EX_DATAERR` | Input data is malformed or fails validation. |
| `66` | `EX_NOINPUT` | A requested input or resource does not exist or cannot be read. |
| `69` | `EX_UNAVAILABLE` | A required service or capability is unavailable. |
| `74` | `EX_IOERR` | A file or device I/O error occurred. |
| `75` | `EX_TEMPFAIL` | A temporary failure may succeed after a retry or restart. |
| `77` | `EX_NOPERM` | Permission was denied or authentication failed. |
| `78` | `EX_CONFIG` | Configuration is invalid or missing. |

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
| `login [--token TOKEN]` | Validate a token with the selected server and save it to the private client configuration when replacement rules allow. Without a token, an interactive terminal prompts securely; otherwise the client reads standard input. |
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

The TUI requires interactive stdin and stdout and a terminal other than
`dumb`. Without those, run a command directly; starting without a command
returns a usage error. The current client is a TUI and command-line program;
it does not provide the native GUI described as a required client mode in
`AI.md` PART 33. The built client's help output is the authoritative list of
commands currently available.

## Client auto-update

The CLI checks the connected server's `/api/autodiscover` response at startup.
An available release prompts on an interactive terminal. In a non-interactive
run, `update.auto` in the private `cli.yml` profile defaults to `false`; set it
to `true` to install available releases silently. `casreg-cli --update check`
reports the discovered release without issuing a server command, and
`casreg-cli --update yes` installs for that run without prompting. The client
follows the channel published by the server and honors `cli_min_version`; a
client below that minimum must update before it can run normal requests.

Downloads require HTTPS and are checked against the SHA-256 digest published
by autodiscovery before the installed binary is replaced and restarted. If the
install path is not writable by the current user, move the binary to a writable
location or ask an administrator to update it. Client update events are stored
in the private `cli.log`; no update telemetry is sent to the server.

When the TUI starts, the client prints its shared responsive startup banner
with the actual executable name, version, selected server, and signed-in user
when one is selected. One-shot commands print only their command result.

The full-screen TUI redraws the terminal and is not the screen-reader path.
Run a CLI command directly for plain, line-oriented output that works with
screen readers; `casreg-cli --help` lists the available commands.

## Server and authentication

Every server candidate is checked with `GET /api/autodiscover`; the response
must identify this project before the client uses the URL. The order is
`--server`, `CASREG_SERVER_PRIMARY`, `DOMAIN` (with `PORT` when set),
`server.primary`, configured cluster nodes, and the embedded `OfficialSite`.
An explicit flag or environment candidate that fails discovery is an error;
invalid configured or default candidates are skipped. Cluster fallback is
silent. If no candidate passes, an interactive command opens the connection
setup flow; a narrow terminal or `TERM=dumb` uses inline prompts. After inline
setup, the requested command resumes. Noninteractive commands show the URLs
tried and setup instructions with usage exit status `2`. The no-argument TUI
also opens its setup flow when no candidate passes. `DOMAIN` and `PORT` are
never written to the profile. An
embedded `OfficialSite` is only a candidate when its discovery response
identifies this project; `--help` shows it as the default only when configured.

Authentication can use `--token`, a private `--token-file`, an
environment-provided token, or the token saved by `login` in the user's
configuration directory (`webappsgo/casreg/token`). Token lookup order is
`--token`, `--token-file`, `CASREG_TOKEN`, generic `TOKEN`, the profile's
`auth.token`, the profile's `auth.token_file`, then the default private token
file. Accepted bearer tokens have exactly the `adm_`, `usr_`, or `org_` prefix
followed by 32 base62 characters (`0-9`, `A-Z`, or `a-z`). `--token-file` and
environment tokens are one-run credentials and are never saved, including
during setup and login.

A supplied `--token` is saved only after the selected server's
`GET /api/{api_version}/server/auth/check` returns exactly `200`. A configured
token may be replaced only when its syntax is invalid or its own check returns
`401`. A valid (`200`) or indeterminate existing-token check preserves the
configured value. Indeterminate checks include timeouts, network failures,
`5xx`, and every other response; the supplied token may still be used for the
current command, but it is not saved. The CLI applies the same syntax and
server check before saving a token through `login` or the interactive setup.
The command-line value can be visible to local process inspection; prefer a
protected token file for one-run automation.

`--config FILE` selects a YAML client profile. Relative profile names resolve
under the client configuration directory. Output can be selected with
`--format json|table|plain`; `--limit`, `--user`, `--type`, `--os`, and
`--architecture` filter supported list/search requests. `--debug` and `--color`
configure diagnostics and display. `--lang` selects the locale sent in the
`Accept-Language` header on API requests, with fallback to `defaults.lang`,
`LC_ALL`, `LANG`, and English. Help headings and screen-reader guidance are
translated; command descriptions, option descriptions, and local diagnostics
are not yet fully translated, so PART 31 output parity remains incomplete.

`--color=off` or any falsey value always disables ANSI. A non-empty `NO_COLOR`
always disables ANSI and emoji output. On a TTY without `NO_COLOR`, only an
explicit CLI `--color=on` or another truthy value can override `TERM=dumb` for
ANSI color; configured color cannot override `TERM=dumb`, and color overrides
never enable emoji output.

The client reads these environment variables, with command-line flags taking
precedence where a flag exists:

| Variable | Setting |
|---|---|
| `CASREG_SERVER_PRIMARY` | `server.primary`; not saved to the profile. |
| `DOMAIN` | First normalized hostname when `CASREG_SERVER_PRIMARY` is unset; any input scheme is dropped, then the candidate is checked with `/api/autodiscover` and never saved. |
| `PORT` | Port appended to a host supplied through `DOMAIN`; `80` uses HTTP, other ports use HTTPS. |
| `CASREG_SERVER_TIMEOUT` | `server.timeout`. |
| `CASREG_TOKEN` | `auth.token`; never saved to the profile. |
| `TOKEN` | Generic token fallback when `CASREG_TOKEN` is unset; never saved. |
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
`--lang`, and `--debug`; `--daemon` modifies server startup. `--mode` accepts
`production`, `prod`, `development`, `dev`, `devel`, or `debug`; the shortcuts
normalize to `production` or `development`. I2P is configured through
`i2p.enabled`. Use
`casreg --help` for defaults and `casreg --service --help` for the supported
service manager actions.

When a CLI or `--maintenance` command starts as root on a supported Unix host,
it prepares and repairs the system paths, then drops to the `casreg` service
account before loading configuration or accessing the database. `setup-token`
retains the fact that the caller was originally elevated for authorization.
`--maintenance update yes` retains root so it can replace a system-installed
binary.

The server parser accepts the documented `--maintenance` actions. Implemented
commands include `setup-token`, `mode`, `config show`, masked `token` display,
and read-only `scheduler list`, `scheduler show <id>`, and
`scheduler history <id>`. The config command prints effective settings with
their source layer and masks secret values. Backup create/test and restore are
available through `--maintenance backup [filename]`,
`--maintenance backup test [file]`, and `--maintenance restore [file]`.
Restore selects the newest dated full archive when no file is named and asks
for the exact `RESTORE` confirmation. A service-user restore requires admin
credentials unless the database is empty; root restore is permitted. Encrypted
archives use `CASREG_BACKUP_PASSWORD` or a hidden interactive prompt, and
require a separately entered new scheduled-backup password through
`CASREG_BACKUP_PASSWORD_NEW` or a hidden prompt with confirmation. Remote
database restore is not yet available. Setup recovery, secret rotation,
security export, PGP, and additional token actions are not yet implemented.
The `--maintenance update` alias is implemented as described below. The
server update command supports `--update check`, `--update yes`, and
`--update branch {stable|beta|devel}`. The no-argument form performs `yes`,
and `--maintenance update [command]` is an alias. `branch` writes the selected
channel to the file that supplies `server.update.branch`; `check` queries
GitHub without installing.
`yes` verifies the release checksum, replaces an eligible binary, and restarts
it. A non-root invocation may update only a regular, non-symlink executable
owned by that user in a writable install directory; system installs require
the appropriate elevated invocation. An update remains pending until the new
server binds its configured listeners and passes local readiness within 60
seconds. A failed candidate is rolled back on recovery; an ordinary failure
after the first successful readiness does not roll back the version.

The daily `update_check` scheduler task checks the configured channel and
stores the last successful result. With `auto_install: false` (the default),
it notifies server administrators when an update is available. With
`auto_install: true`, a server started as root on a supported non-Windows
platform stages an eligible update and requests a supervised restart; other
server processes notify administrators and leave installation for an
operator. Startup verifies and applies the staged binary, then checks
readiness and rolls back a failed start on a later elevated startup. Windows
scheduled installation is disabled. A Windows service update is performed by
an elevated `--update yes` process, which waits up to 90 seconds after the SCM
restart for readiness and finalizes or restores the previous binary itself.
If a Windows service update fails readiness, recovery must run from an
elevated administrator prompt outside the service. A per-user install on any
platform, including Windows without a service, uses the installing user's
identity and never elevates. Its `--update yes` process supervises a user
service restart for up to 90 seconds; without a user service manager it writes
a one-shot attempt marker, and the next start by that user consumes the marker
and runs the readiness watchdog. If that start fails before readiness, a later
start restores the previous binary. Windows service rollback records
`update.rollback_started` followed by `update.rollback_completed` or
`update.rollback_failed` in `audit.log`; the restarted service sends the
`update_failed` notification once. See [Administration](admin.md) for the
server update controls and
[Configuration](configuration.md#server-update-channel) for policy settings.
