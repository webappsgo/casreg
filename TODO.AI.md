# casreg Implementation Backlog

Only unfinished work is listed here. `AI.md` defines implementation rules;
`IDEA.md` defines product behavior. Remove an item when its implementation and
required verification are complete.

## Critical (P0)

- [ ] Complete PART 8 server CLI parsing and behavior: all documented shared
  and server flags, command-help pre-scan, exit codes, color/NO_COLOR, language,
  daemon and service commands. Public autodiscovery and bearer token-check
  routes now exist, and their safe metadata contracts are tested. The server
  and client now provide built-in
  bash/zsh/fish/PowerShell completions and init commands; filesystem flags
  resolve and override path settings, but daemon/service/maintenance/updater
  behavior and the full shared-flag contract remain incomplete.
- [ ] Implement the PART 8 per-request URL resolver: trusted-proxy gating,
  DOMAIN allow-list fallback, Tor/I2P host handling, forwarded proto/port/prefix
  precedence, and unresolved-origin behavior. Current public URL helpers can
  accept an unvalidated Host and can invent localhost; DPO privacy URLs need
  this shared resolver to satisfy the absolute URL contract.
- [ ] Complete PART 5 configuration schema and precedence, private-path mode
  enforcement, reload/watch behavior, config-test, secrets migration, and
  command-line overrides. Platform paths and DATA/CACHE/DATABASE/LOG/BACKUP/PID
  overrides now resolve; some consumers and security/reload contracts remain.
- [ ] Split the current `{DATABASE_DIR}/server.db` into the required `server.db`
  and `users.db` ownership model; implement remote table prefixes, supported
  cluster/mixed database modes, and migrations. The current single SQLite file
  has moved out of the working directory but still contains every model.
- [ ] Finish setup step 5 and full setup route parity: certificate configuration
  remains unavailable, and the wizard/API contracts need complete paired route
  coverage. The six-step server-rendered flow, generated/custom admin password,
  one-time API token acknowledgment, branding/config persistence, encrypted
  backup password, opt-in multi-user setting, setup Bearer API, TOTP enrollment,
  one-time recovery-key acknowledgment, and two-step browser/API TOTP and
  recovery-key login with one-time five-minute partial sessions are implemented;
  browser E2E and setup API tests cover the flow.
- [ ] Complete user, organization, registry, repository, and OCI authorization:
  ownership, role permissions, additive grants, IDOR protection, lifecycle,
  invitations, quotas, moderation, and route-level contracts. User,
  organization, registry, and repository names now use the NFKC-normalized
  reserved-name policy; organization-owned
  registries can be listed/created with member reads and owner/admin writes;
  private repositories remain hidden even under public registries. Other
  lifecycle, invite, quota, moderation, and OCI authorization contracts remain
  incomplete.
- [ ] Finish the account lifecycle: public registration and email verification,
  role-to-permission mapping, API activity for every supported auth method,
  retention cleanup and 30-day scheduled deletion purge, and user security
  factors. Direct admin activation now requires a configured public origin or
  valid `DOMAIN` entry, ignores request `Host`, and expires after 24 hours;
  the server-rendered registration page, canonical API route, open/private
  mode, masked moderation details, session revocation, disable/enable, and
  deletion scheduling are implemented. Registration email verification now
  uses hashed one-shot tokens, pending account state, expiry, and API/rendered
  confirmation routes. Shared web login now supports user/admin credentials,
  operator-token authentication, user browser sessions, and the `usr_`/`adm_`
  API login token contract with 2FA continuation. User profile and TOTP security
  pages now use authenticated browser sessions. The user active-session page
  and owner-scoped list/revoke API are implemented. User API tokens now have an
  authenticated browser management page and owner-scoped list/detail/create/
  rotate/revoke API routes; raw tokens are shown once and hashes stay private.
  Server-admin token list/revoke/rotate APIs now enforce per-admin ownership,
  return indistinguishable 404 responses for missing and foreign IDs, and
  enforce token scopes, and reveal replacement plaintext only once. The server-admin token page now
  lists safe metadata; named-token issuance and no-JavaScript mutation actions
  remain incomplete because their contracts are absent from AI.md's route
  inventories.
  Email verification, generic
  password reset, username reminders, reset-token expiry and session/token
  invalidation are implemented. The authenticated password-change page, API
  route, and `/.well-known/change-password` redirect are implemented. Password
  Profile GET/PATCH APIs, account settings pages, and separate privacy,
  appearance, and notification pages now persist profile, privacy, appearance,
  and declared notification-event preferences. User raster-avatar upload,
  variant storage, visibility-protected serving, and Gravatar reset are
  implemented. Public filtered user profile API and server-rendered profile
  pages now hide private profiles from non-owners, honor email opt-in, list
  public user-owned registries, and show their most-pulled public repositories.
  Root-level user and organization vanity routes resolve the shared namespace
  after explicit routes and reject reserved names before lookup. Registry and
  repository creation uses the same NFKC-normalized reserved-name policy.
  Public organization profile pages/API and member lists
  now return filtered data, including only public profiles or private usernames
  explicitly visible to organizations. Organization website/location settings,
  owner/admin avatar upload, generated variants, and visibility-aware serving
  are also implemented. Profile email-change verification remains incomplete. Password
  policy enforcement, password history, expiry/forced-change behavior,
  password-change notification/audit coverage, email-change verification,
  complete auth activity coverage, passkeys, and the other listed lifecycle
  paths remain incomplete.
- [ ] Complete and verify storage backends required by IDEA. S3-compatible
  content-addressed operations, rooted local filesystem access with symlink
  escape protection, and Linux validation of pre-mounted NFS exports are
  implemented. Add a real S3 integration tier, support NFS mount verification
  on required non-Linux platforms, and exercise failure/recovery behavior
  before closing this item.
- [ ] Complete PART 13 health reporting: cache and scheduler checks must use
  cached live probes, disk must check free space, optional feature/check states
  must come from their managers. `src/app` now wires a cached provider, primes
  it before serving, and refreshes it every 30 seconds. It probes the database,
  configured Redis, disk write/free space, and scheduler heartbeat; database
  and disk failures are unhealthy, while cache and scheduler failures are
  degraded. GeoIP reports the required `active` value and user/organization
  flags follow `Users.Enabled`. The runtime still has no cache fallback
  telemetry, cluster/config-restart/maintenance managers, Tor or I2P providers,
  or dynamic dataset/dependency-check registry, so those states are defaults
  rather than live manager results. Request counts persist in the database
  with 30-second and shutdown flushes, restore on startup, retain rolling
  hourly buckets, exclude health/metrics scrapes, count in-flight requests,
  and report configured mode.
- [ ] Implement the full mandatory public and admin web/API surfaces in PARTS
  16–17, including profile/security, settings, SSL, network, branding/pages,
  email, scheduler, backups, logs/audit, agents, moderation, and updates. About,
  privacy, terms, and help pages now have server-rendered routes and versioned
  JSON pairs, and preferences sync and its API routes exist. User token
  management is available at `/users/tokens`; the server-admin token API is
  implemented, and its read-only metadata page is mounted; its issuance and
  no-JavaScript mutation contracts remain incomplete. The shared login now establishes browser sessions for
  users, server admins, and post-setup operator-token authentication. The user
  profile and both user/admin TOTP security pages are implemented. User token
  issuance/reveal/rotation/revocation now has a page and API. Other profile/security
  actions (including password policy/history enforcement), full configurable
  privacy/terms content, the required contact page, and shared
  page-shell/header conformance remain incomplete. The GraphQL API is now
  mounted at its versioned and unversioned aliases, and the GraphiQL page uses
  the shared public shell with local licensed assets and a no-JavaScript query
  form. The public schema now includes filtered image search and safe repository
  metadata/tag reads. A code-generated SDL snapshot is compared by build/test
  targets, oversized POST bodies return 413, and GraphiQL maps its palette for
  dark, light, and automatic themes. Translated descriptions, every REST read's
  resolver remain incomplete. Snapshot checks run from Make, Docker image
  builds, and Go jobs across GitHub, Gitea, Forgejo, GitLab, and Jenkins; real
  provider CI still needs a post-push run. The
  MCP help page and JSON route are now mounted. Server-admin token
  issuance/actions and passkeys remain incomplete; user token and active-session
  management are available.
- [ ] Implement IDEA's OCI, Incus REST, simplestreams, discovery, pull-through,
  push/pull/copy, scanning, signatures/SBOM/provenance, replication, SSO,
  analytics, webhooks, and supply-chain behavior. OCI manifest deletion now
  applies blob reference decrements and metadata deletion transactionally with
  storage cleanup, and local storage deletion is idempotent to preserve retries.

## High (P1)

- [ ] Complete the support system defined in IDEA.md and SPEC.md. Ticket
  records now persist tags, bot metadata, resolution, work time, reopen history,
  comment edit metadata, and attachment references. The ticket API now supports
  editing before assignment, staff assignment, owner-scoped reopening,
  resolution/closure, five-minute author edits, and administrator deletion;
  status transitions cover awaiting-user and awaiting-agent. Remaining work
  includes attachment storage/limits, guest email-verified tickets, drafts,
  bot pre-screening, knowledge-base APIs and pages, live chat, canned
  responses, agent availability, SLA escalation, support notifications/audit,
  support-mode UI, knowledge-base article search/category pages, and support
  article authoring. Authenticated server-rendered ticket list/create/detail,
  owner-scoped conversation, support queue, public/internal replies, resolve,
  and reopen flows now use CSRF-protected no-JavaScript forms. Server-rendered
  support documentation is available at `/support/docs`.
- [ ] Implement scheduler built-ins, distributed ownership/leases, timezone,
  catch-up/retry behavior, and runtime health. Task completion history and state
  now persist atomically, and persistence failures are logged. Startup registers
  transactional cleanup jobs for expired user/admin sessions and tokens; their
  tests pass. Startup now preserves each task's stored enabled state. The other
  required built-ins, schedule configuration and admin controls, and
  restart/catch-up behavior remain incomplete.
- [ ] Complete required client TUI and commands, including auth/config, OCI and
  Incus operations, search, push/pull/copy, and documented output modes. The TUI
  now has a tested first-run discovery/token validation flow and profile-save
  choices, and the multi-command parser now uses Cobra with regression coverage
  for shared flags, flags after subcommands, bare search terms, and validation.
  Its menu still lacks screens for the full command tree and Incus operations.
- [ ] Complete server TLS, GeoIP, metrics, backup/restore, update, privilege
  drop, service management, overlays, I18N, accessibility, and email/notification
  integrations required by AI.md. Metrics routes now use independent bearer
  tokens persisted in `secrets.yml`, with Prometheus HTTP/runtime/database
  query, latency, error, and connection-pool observations, scheduler execution
  and rate-limit decision metrics, corresponding Grafana panels, sanitized
  disabled Loki status, active-session gauge, system CPU/memory/disk metrics,
  and user/active-user/active-token business gauges. SQLite busy/write-wait,
  optional cache metrics, full Grafana metric coverage, and the Loki delivery
  manager remain unfinished. The in-memory per-client limiter now caps state
  at 10,000 buckets, evicts least-recently-used entries, and expires buckets
  after their configured window. Linux systemd and OpenRC install/control paths
  now pass isolated install, lifecycle, reboot, disable, and confirmed-uninstall
  checks; other operating systems and init managers remain unsupported.
- [ ] Complete Docker, Compose, AIO, Incus, and browser E2E behavior. The
  standard, development, AIO, image-scan, and provider CI builds now check
  final-image packages. Tor bootstrap health remains unimplemented and the
  current integration scripts cover only a subset of the required contracts.
  Browser E2E passes the SSR, setup, no-JavaScript search, full-browser crawl,
  theme, responsive layout, and asset checks. It caught and fixed a registration
  link shown while registration was disabled. The Incus systemd and OpenRC lifecycle suites
  also pass and remain opt-in with `INCUS=1`; they still cover only a subset of
  the required contracts.
- [ ] Complete required route parity, API contract, auth/security, browser,
  platform build, and coverage tests; preserve the 60% minimum gate.
- [ ] Run the remaining full verification matrix, including Incus, then resolve
  failures from real provider CI after push. The wrapped test gate's lint,
  vulnerability, unit, 60% coverage, binary, and basic Docker checks pass.
  Browser E2E and strict MkDocs pass. Eight-platform debug and release builds,
  SHA-256/SHA-512 checksum checks, standard Docker image package checks, and
  both Incus init systems pass. Provider CI remains unverified until push.
- [ ] Complete provider CI/CD and governance requirements, then fix any CI
  failures after the required push. External provider credentials/runners may
  need configuration before their workflows can pass.

## Medium (P2)

- [ ] Complete remaining MkDocs pages, installation and operator guidance,
  translation guidance, and docs coverage for implemented APIs and pages.
- [ ] Keep README, SPEC, API/page inventories, examples, support content, and
  all operator documentation synchronized with shipped behavior.
- [ ] Complete the shared preference system: theme controls and cookie/DB
  resolution on every page, language settings, the preference API, and all
  account/admin preference controls. Public HTML now renders a configured,
  CSRF-protected consent banner and persists accept/decline/save choices in a
  server-readable cookie; category controls honor their enabled configuration.
  Admin theme, font-size, and reduced-motion settings now affect server-rendered
  admin pages; user token management lives on `/users/tokens`, and shared
  browser login sessions are implemented. Server-admin token controls and
  remaining preference conformance are incomplete.

## Low (P3)

- [ ] Reconcile `AUDIT.AI.md` with implementation, run the complete local and
  container verification matrix, commit using the required gitcommit workflow,
  push from `main`, and resolve every provider CI failure.
