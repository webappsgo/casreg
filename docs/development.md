# Development

## Repository and prerequisites

casreg is a Go project. Use the repository's Docker toolchain for Go builds and
tests; do not run host Go build or test commands. The project Makefile defines
the intended targets and should be reviewed before using them. The primary
maintainer runs and reports the required validation gates.

## Code layout

- `src/main.go`: process startup and HTTP route registration.
- `src/config/`: YAML configuration, secrets, environment seeding, and reload.
- `src/handler/`: HTTP handlers and server-rendered pages.
- `src/route/`: route registry and page/API classification.
- `src/server/template/`: embedded Go HTML templates for public, account, and
  admin pages.
- `src/server/static/`: embedded stylesheets, scripts, and image assets.
- `src/middleware/`: authentication, request, and security middleware.
- `src/model/`: database models, initialization, and migrations.
- `src/storage/`: storage backends.
- `src/scheduler/`: background scheduling.
- `src/cli/`: command-line HTTP client.

## Contribution expectations

Read `AI.md`, `IDEA.md`, and `SPEC.md` before changing behavior. AI.md is the
implementation source of truth; IDEA.md defines the product; SPEC.md records
activated optional parts and project context. Keep server pages, API docs,
README, and this documentation aligned with shipped behavior. Do not claim a
feature based only on a configuration field or roadmap entry.

Run `make test` for static checks, vulnerability scanning, Go tests, coverage,
binary checks, and the basic Docker tier. Set `E2E=1` to include the headless
browser suite, and `INCUS=1` to include full Incus lifecycle checks when Incus
is available. Both options can be enabled together.
Set `DOCS=1` to build the MkDocs site in the project-scoped temporary
directory with strict warnings enabled.

The model migration suite always checks SQLite year-2038 timestamp round trips.
To run the remote migration cases, provide dedicated disposable database
services through `CASREG_TEST_POSTGRES_DSN`, `CASREG_TEST_MYSQL_DSN`, and
`CASREG_TEST_SQLSERVER_DSN`. The test creates a uniquely named table, writes
and reads 2040 and year-9999 epoch/timestamp values, then drops only that table.
Use test databases without production data; the DSNs are used only by the
test process and are not written to logs.

Server pages use the common base shell described in
[Server-rendered pages](templates.md). Keep the public, account, and admin
layouts, page content, and shell partials aligned with the corresponding
contracts in `AI.md`.

Run `make build` for debug binaries across the supported platforms. Outputs
are placed in the project-scoped temporary directory outside the repository.

Before proposing a change, describe its behavior and include focused tests for
new behavior. The primary maintainer runs builds, tests, lint, and commit gates
inside the prescribed toolchain.
