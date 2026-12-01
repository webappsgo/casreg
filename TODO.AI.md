# casreg Implementation Backlog

Only unfinished work is listed here. `AI.md` defines implementation rules;
`IDEA.md` defines product behavior. Remove an item when its implementation and
required verification are complete.

## Critical (P0)

- [ ] Complete PART 8 server CLI parsing and behavior: all documented shared
  and server flags, command-help pre-scan, exit codes, color/NO_COLOR, language,
  config precedence, directory handling, daemon and service commands.
- [ ] Complete PART 5 configuration schema and precedence, private-path mode
  enforcement, platform-specific paths, reload/watch behavior, config-test,
  secrets migration, and command-line overrides.
- [ ] Replace the single `./casreg.db` database with the required server/users
  database split under the configured data directory; implement the supported
  cluster and mixed database modes and migrations.
- [ ] Complete setup's six-step first-run flow, password/TOTP/API-token setup,
  validation, and its required API and page pairings. The current setup token
  page does not implement the full wizard.
- [ ] Complete user, organization, registry, repository, and OCI authorization:
  ownership, role permissions, additive grants, IDOR protection, lifecycle,
  invitations, quotas, moderation, and route-level contracts.
- [ ] Implement S3 and NFS storage or reject those configurations before
  startup; current adapters return runtime errors for every operation.
- [ ] Replace fabricated health checks, feature values, mode, and request
  counters with live measurements and configured/runtime state.
- [ ] Implement the full mandatory public and admin web/API surfaces in PARTS
  16–17, including profile/security, settings, SSL, network, branding/pages,
  email, scheduler, backups, logs/audit, agents, moderation, and updates.
- [ ] Implement IDEA's OCI, Incus REST, simplestreams, discovery, pull-through,
  push/pull/copy, scanning, signatures/SBOM/provenance, replication, SSO,
  analytics, webhooks, and supply-chain behavior.

## High (P1)

- [ ] Implement scheduler built-ins, distributed ownership/leases, timezone,
  catch-up/retry behavior, and checked persistence/history operations.
- [ ] Complete required client TUI and commands, including auth/config, OCI and
  Incus operations, search, push/pull/copy, and documented output modes.
- [ ] Complete server TLS, GeoIP, metrics, backup/restore, update, privilege
  drop, service management, overlays, I18N, accessibility, and email/notification
  integrations required by AI.md.
- [ ] Complete Docker, Compose, AIO, Incus, and browser E2E behavior. The
  current integration scripts cover only a subset of the required contracts.
- [ ] Complete required route parity, API contract, auth/security, browser,
  platform build, and coverage tests; preserve the 60% minimum gate.
- [ ] Complete all eight platform builds for server and client, production
  release artifacts, checksums, local image checks, and the prescribed gates.
- [ ] Complete provider CI/CD and governance requirements, then fix any CI
  failures after the required push. External provider credentials/runners may
  need configuration before their workflows can pass.

## Medium (P2)

- [ ] Complete remaining MkDocs pages, installation and operator guidance,
  translation guidance, and docs coverage for implemented APIs and pages.
- [ ] Keep README, SPEC, API/page inventories, examples, support content, and
  all operator documentation synchronized with shipped behavior.
- [ ] Add the required project AI loader, mirrored instructions, generated
  rule files, and project memory index only after checking AI.md file rules.
- [ ] Add the complete theme system and apply admin font-size/reduced-motion
  preferences; implement the required preference API.

## Low (P3)

- [ ] Reconcile `AUDIT.AI.md` with implementation, run the complete local and
  container verification matrix, commit using the required gitcommit workflow,
  push from `main`, and resolve every provider CI failure.
