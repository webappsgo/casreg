# casreg Implementation Backlog

All implementation items below are derived from `AI.md` and the product scope in
`IDEA.md`. Complete them in dependency order and remove each item when finished.

## Critical (P0)

- [ ] Replace the placeholder HTTP handlers and server startup with implemented,
  validated, authenticated server behavior; remove every `501` placeholder.
- [ ] Implement the required API, OCI Registry V2, Incus, and simplestreams
  behaviors from `IDEA.md`, with authorization, content validation, and tests.
- [ ] Define `### API routes` in `IDEA.md` with every project-defined route,
  method, auth rule, purpose, and request/response summary before implementing
  project-specific API contracts.
- [ ] Implement the server-rendered public and admin pages and pair each
  user-facing page with its API and each user-facing API with a page.
- [ ] Replace bcrypt-based credentials and the generated default admin password
  flow with the exact credential and first-run setup behavior in `AI.md`.
- [ ] Replace environment-only configuration and unsafe defaults with the
  documented `server.yml`, area files, secrets, path resolution, validation,
  and CLI/environment/file precedence.
- [ ] Apply the database, token, session, authorization, audit, privacy, CSRF,
  XSS, request-validation, logging, and API error contracts from `AI.md`.
- [ ] Remove all false claims and unsafe credentials from user documentation.

## High (P1)

- [ ] Complete all mandatory binaries and features: server, required client,
  health/versioning, TLS, scheduler, GeoIP, internal metrics, backup/restore,
  updates, privilege/service management, email/notifications, overlays,
  internationalization, accessibility, and required admin configuration.
- [ ] Implement support, registry, organization, scan, storage, replication,
  proxy-cache, and supply-chain features specified in `IDEA.md` and `SPEC.md`.
- [ ] Complete the required source layout, static asset embedding, themes, and
  all server-rendered pages using the relevant `AI.md` PARTs.
- [ ] Correct module identity, runtime path handling, all eight platform builds,
  Docker image and compose files, and the complete local-only Makefile targets.
- [ ] Add unit, integration, API-contract, route-parity, security, and browser
  checks required by `AI.md`; keep outputs and caches in the project temp root.
- [ ] Add required multi-provider CI/CD, security scanning, dependency updates,
  release validation, and public repository governance.

## Medium (P2)

- [ ] Add MkDocs/ReadTheDocs documentation for installation, configuration,
  administration, API, security, integrations, development, and translations.
- [ ] Rewrite README, LICENSE, examples, and embedded help content to match the
  implemented product and the exact `AI.md` templates.
- [ ] Add the required project AI loader, mirrored `AGENTS.md`, generated rule
  files, and project memory index without duplicating the specification.
- [ ] Keep `IDEA.md`, `SPEC.md`, API/page inventories, examples, and all docs in
  sync with the completed implementation.

## Low (P3)

- [ ] Run the full prescribed verification matrix, fix every failure, verify
  provider CI after push, and remove this backlog when no implementation work
  remains.
