# Contributing to casreg

casreg is under active development. Read [AI.md](../AI.md), [IDEA.md](../IDEA.md),
and [SPEC.md](../SPEC.md) before changing behavior. AI.md defines implementation
requirements, IDEA.md defines the product, and SPEC.md contains project rules.

## Local setup and checks

Use Docker, Make, and the maintained `casjaysdev/go:latest` toolchain image. Do
not run Go builds or tests directly on the host.

```sh
make help
make build
make test
```

To build the documentation, install the checked-in documentation dependencies
and run MkDocs:

```sh
python3 -m pip install -r docs/requirements.txt
python3 -m mkdocs build --strict
```

Build artifacts are written to the project-scoped temporary directory. Do not
commit generated binaries, local configuration, credentials, or runtime data.

## Changes and pull requests

- Keep implementation, tests, server pages, API documentation, README, and
  project documentation aligned with the current specifications.
- Add or update focused tests for behavior changes and provide the actual test
  evidence in the pull request.
- Update configuration and documentation when their behavior or instructions
  change.
- Open pull requests against `main`. Include a clear summary, motivation,
  compatibility impact, and any security or privacy implications.
- Do not include credentials or private user data in source, fixtures, logs, or
  screenshots.

## Vulnerability reports

Do not report vulnerabilities in a public issue. Use
[GitHub private vulnerability reporting](https://github.com/webappsgo/casreg/security/advisories/new).
See [Security](SECURITY.md) for the disclosure process. For a deployed casreg
instance, its `/server/security` page and `/.well-known/security.txt` describe
the instance's reporting channels.
