# Command line client

The `casreg-cli` binary provides registry queries, OCI image transfer, token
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
| `copy SOURCE DESTINATION` | Copy an image between remote references. |
| `tag SOURCE DESTINATION` | Add a remote tag for an image. |
| `rm IMAGE` | Delete an image manifest by tag. |
| `get /api/v1/path` | Send an authenticated GET to an absolute API path. |
| `login [--token TOKEN]` | Save a token to the private client configuration. Without a token, the client prompts securely. |
| `logout` | Remove the saved token. |

An unrecognized first argument is treated as a public image search. Use `--`
to search for a term that matches a command name. Search uses the versioned
JSON search API and supports `--type`, `--os`, `--architecture`, and `--limit`.
The `rm` command prompts before deleting; use `--force` in scripts.

With no arguments in a terminal, the interactive TUI starts. On first run it
checks `/api/autodiscover`, optionally validates a bearer token through
`/api/{version}/server/auth/check` using the API version returned by discovery,
and lets you save the connection to the selected profile, the default profile,
both, or neither. The TUI includes registry/repository/tag browsing, account
and health views, login/logout, API reads, and OCI push/pull/copy/tag/remove
actions. Incus REST image transfer remains unavailable in the client.

## Server and authentication

There is no compiled server URL. Set `server.primary` in the profile,
`CASREG_SERVER_PRIMARY`, or pass `--server`. Authentication can use `--token`, a private
`--token-file`, `CASREG_TOKEN`, or the token saved by `login` in the user's
configuration directory (`webappsgo/casreg/token`). The command line token
option is convenient for automation but can be visible to local process
inspection; prefer a protected token file or environment injection where
appropriate.

`--config FILE` selects a YAML client profile. Output can be selected with
`--output json|table|plain`; `--limit`, `--user`, `--type`, `--os`, and
`--architecture` filter supported list/search requests. `--debug`, `--color`,
and `--lang` configure diagnostics and display.

## Shell integration

The binary generates completion scripts for Bash, Zsh, Fish, and PowerShell.
`--shell completions [SHELL]` prints a script; `--shell init [SHELL]` prints
the command for loading it in the current shell. If omitted, the shell is
detected from `SHELL` and falls back to Bash. For example:

```sh
eval "$(casreg-cli --shell init bash)"
```

`--shell --help` describes the integration flags. The server binary exposes
the same completion and initialization interface.
