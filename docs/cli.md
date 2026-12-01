# Command line client

The current CLI is a small HTTP client, not the planned full registry and
Incus client. It currently supports `health` and `get` operations.

Run `casreg --help` for the flags supported by the built binary. The server
defaults to `http://localhost:8080`; requests can use a bearer token or a token
file. The `get` command performs an HTTP GET against the configured server.

The server accepts `--config`, `--data`, `--cache`, `--log`, `--backup`, and
`--pid` filesystem overrides. These flags take precedence over their matching
environment variables.

Login, OCI image push/pull, local image management, Incus integration, and the
interactive terminal interface are not implemented in the current CLI.
