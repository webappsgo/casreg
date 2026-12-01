# Development

## Repository and prerequisites

casreg is a Go project. Use the repository's Docker toolchain for Go builds and
tests; do not run host Go build or test commands. The project Makefile defines
the intended targets and should be reviewed before using them. The primary
maintainer runs and reports the required validation gates.

## Code layout

- `src/main.go`: process startup and HTTP route registration.
- `src/config/`: environment-based configuration.
- `src/handler/`: HTTP handlers and server-rendered pages.
- `src/middleware/`: authentication, request, and security middleware.
- `src/model/`: database models, initialization, and migrations.
- `src/storage/`: storage backends.
- `src/scheduler/`: background scheduling.
- `src/cli/`: command-line HTTP client.

## Contribution expectations

Read `AI.md`, `IDEA.md`, and `SPEC.md` before changing behavior. AI.md is the
implementation rule source; IDEA.md defines the product; SPEC.md provides
project-specific overrides. Keep server pages, API docs, README, and this
documentation aligned with shipped behavior. Do not claim a feature based only
on a configuration field or roadmap entry.

Before proposing a change, describe its behavior and include focused tests for
new behavior. The primary maintainer runs builds, tests, lint, and commit gates
inside the prescribed toolchain.
