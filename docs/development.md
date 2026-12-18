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
binary checks, and the basic Docker tier. Browser and full-system checks are
standalone, developer-initiated tiers:

```bash
./tests/e2e.sh
./tests/incus.sh
```

To narrow browser E2E runs while investigating a failure, set
`E2E_RUN` to a Go test-name regular expression, for example:

```bash
E2E_RUN='TestE2ESuite/tier3_full-browser_crawl' ./tests/e2e.sh
```

Leave it unset to run the full browser suite. `make test` never starts either
suite. ReadTheDocs builds the MkDocs site from the repository's `mkdocs.yml`
configuration.

The full browser suite has a two-hour Go test timeout and a three-hour outer
container timeout to allow the registered-page accessibility and responsive
matrices to finish. Set `E2E_GO_TIMEOUT` or `E2E_TIMEOUT` to override either
limit when investigating a focused run.

Set `E2E_VERBOSE=1` to stream Go test names and diagnostic checkpoints while a
focused run is in progress. Each run writes Go test output to
`artifacts/e2e.stdout.log` and `artifacts/e2e.stderr.log`, with both streams
combined in `artifacts/e2e.log` under its project-scoped temporary run
directory. The script removes that directory after success and retains it
after failure.

The full-browser crawl can be split into `page-crawl`, `auth-review`,
`signed-in-crawl`, `security-review`, `settings-review`, `owner-pages`,
`admin-pages`, `forced-password`, and `remaining` phases by setting
`E2E_BROWSER_PHASE`. Each phase runs the same
browser test setup while limiting tier-three checks to the selected group;
leave it unset for the complete tier-three browser run.

To inspect one registered administrator route, set `E2E_BROWSER_PAGE` to its
exact path while using `E2E_BROWSER_PHASE=admin-pages`, for example
`/server/administration/security/thanks`. The path must match exactly one
registered route. This diagnostic filter does not replace the complete
administrator page matrix.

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
