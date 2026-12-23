# Project Audit

Started: 2026-11-30

Open findings from the current AI.md alignment pass. Keep this file until all
findings are fixed and committed.

## Pass 1: Security

- [x] Clearnet IP blocks and breach detection treated Tor's shared loopback
  address as a client IP. A Tor login could trigger an automatic block that
  affected clearnet loopback traffic, and a pre-existing block could reject
  onion requests. IP security, breach detection, and blocklist middleware now
  skip Tor requests while account-level authentication controls remain active.
  Regression tests cover block bypass and breach-counter suppression. Keep
  until commit.
- [x] Workflow validation accepted multiline `OFFICIAL_SITE` values because
  the URL character check read one line at a time, allowing extra assignments
  through the environment-file write. GitHub, GitLab, Gitea, Forgejo, and
  Jenkins now reject CR and LF before writing the value. A shell check accepts
  a single URL and rejects LF/CR values; workflow YAML parsing and GitHub
  `act --list` checks pass. Keep until commit.
- [ ] Multi-user access: PART 34/35 require user and organization ownership,
  scoped visibility, and additive registry/repository grants. User and
  administrator Bearer-token scopes now constrain methods and route families;
  authorization and lifecycle coverage remains incomplete across management
  and OCI routes.

## Pass 2: Code Quality

- [ ] Storage providers: S3-compatible operations now use content-addressed
  objects and bounded requests. Local storage uses rooted filesystem APIs to
  block symlink escapes. NFS requires a pre-mounted export and verifies its
  source on Linux; non-Linux verification and real S3/NFS integration coverage
  remain incomplete.
- [ ] Scheduler: the runtime registers health refresh and transactional
  expired-session/token cleanup tasks, storage garbage collection, GeoIP and
  blocklist updates, and other maintenance work. Required scheduled behavior
  is still incomplete: daily Spotlight recalculation, CVE/Trivy data update,
  cookie-key rotation, configured backup jobs, replication, and simplestreams
  index rebuild are not wired. Task schedule/enable controls also remain
  incomplete.

## Pass 3: Logic

- [ ] Health: app startup primes and serves a cached provider refreshed every
  30 seconds. It probes the database, configured Redis, disk write/free space,
  and scheduler heartbeat, and maps core failure status. Tor/I2P health comes
  from their runtime managers, I2P has a separate SAM probe, and public overlay
  hostnames are gated by their respective `expose` settings. HTML feature/check
  rows and JSON core fields/checks/features now use the PART 13 order. Cluster
  status is derived from the cluster configuration and live node state;
  registered GeoIP/blocklist datasets, pending restart reasons, and maintenance
  state are connected. Support attachment scanner health is registered, but
  PART 13's `cve_nvd` and optional `trivy_db` checks remain absent: no NVD/Trivy
  dataset runtime owner exposes loaded/stale/error state for health to register.
  Redis fallback reporting and HTML/text/JSON status precedence still need
  reconciliation against the active limiter path and PART 13. Organization
  health and route availability now use the
  independent `server.orgs.enabled` setting together with multi-user state.
  Disabled organizations are omitted from page/API routes, OpenAPI, and
  GraphQL. JSON/text/HTML status
  precedence and full rendering conformance still need verification against
  PART 13. Request totals persist, rolling buckets are retained, in-flight
  requests are counted, configured mode is reported, and shutdown flushes
  counters.
- [ ] Scheduler: cluster-safe ownership, missed-run catch-up, retry policy,
  and configured timezone behavior remain incomplete.

## Pass 4: Documentation

- [ ] Documentation now describes MCP help, consent, and the password policy
  and forced-change flows. The public API/page inventories still need a full
  route-by-route reconciliation. `/server/contact` and its versioned API are
  mounted with type-specific forms, CAPTCHA, and a two-step review, but the
  security-report storage/encryption/operator workflow and required antispam
  layers remain incomplete. Admin API/page documentation covers only a subset
  of the required surfaces. Health documentation now includes the implemented
  cluster state, Tor/I2P state, pending-restart reasons, and in-memory Redis
  fallback behavior. Keep unavailable behavior explicit and sync docs as each
  route is implemented.

## Pass 5: Spec Compliance

- [x] Trusted-proxy URL resolution treated arbitrary truthy values such as
  `X-Forwarded-Proto: on` and `X-Url-Scheme: 1` as HTTPS, although PART 8
  accepts only `http`/`https` for those headers and `on` for
  `X-Forwarded-Ssl`. The resolver now follows those exact value contracts, and
  a table-driven regression covers accepted and rejected values. Keep until
  commit.
- [x] HTML permission refusal: PART 16 lines 31740–31758 requires themed
  error pages for 403 responses, but regular-user permission middleware returned
  plain text on browser routes. The router now passes its themed 403 page to the
  middleware; API requests retain the canonical JSON envelope, with a focused
  regression test. Keep this completed entry until committed.
- [x] Permission inventory: IDEA.md's API route inventory lacked the required
  `Permission` column. Added the column to every inventory row, using `-` for
  method-mapped routes and explicit self-service overrides for the three
  notification routes covered by the account baseline. Keep this completed
  entry until the changes are committed.
- [x] Forbidden project file: `.env.example` violated AI.md lines 46083–46096;
  the primary agent removed it after confirming the user's alignment
  authorization. Keep the completed entry until the changes are committed.
- [ ] Route and page contract: PART 14 lines 29361–29397 now has a
  `RouteRegistry` used by the chi router and an API operation registry derived
  from its declarations. `APIOperationRegistry` now maps explicit request and
  response models to OpenAPI/MCP schemas, but production operations still
  receive generic schemas unless a route has an explicit contract. `Registrar.Get`
  left API `Auth` empty when no explicit auth scope was applied, unlike
  `Registrar.mount`, which defaulted API operations to `none`; OpenAPI therefore
  inherited global bearer security for those GETs. GET registration now records
  the same explicit public default, and a focused route test covers public and
  bearer-scoped GET metadata. The registry
  carries primary/message/binary metadata, but no application route declares
  it. `PageRegistry.ValidatePageRoutes` checks declared page completeness,
  unique paths/orders, enable predicates, and mounted GET handlers. Every
  active GET `/server/` page route now requires a metadata declaration, but
  the registry still cannot identify unregistered non-server-rendered routes.
  The AI.md/IDEA.md drift checker now compares API, page, HTML-action, and
  PageRegistry inventories. The latest primary `make test` gate passes; the
  full route-by-route inventory and mounted-route reconciliation remains open.
  Optional well-known route detection was narrowed so SSO client
  federation does not imply server-side federation or OIDC-provider support.
  The `/debug/components` state/size/theme/direction gallery is implemented
  server-side and protected by the operator token. PART 6 requires it only
  while debug is enabled; both custom debug routes are now mounted conditionally
  on the resolved debug setting. Browser visual review remains to be completed.
- [ ] Password lifecycle: PART 11 lines 19158-19184 requires configurable
  policy/history, expiry, temporary passwords, and restricted forced-change
  sessions. Configured policy and history checks, expiry handling, restricted
  browser/API change routes, activation/reset enforcement, and session
  rotation are implemented. The server-admin password API writes an audit
  event, but password-change notifications, audit coverage for the remaining
  password paths, admin invite/reset flows, and complete auth-activity coverage
  remain incomplete.
- [ ] Database ownership: `InitDatabases` and the model ownership registry
  now describe separate SQLite `server.db`/`users.db` stores and remote table
  prefixes, but production startup still calls `InitDatabase` directly. The
  split routing and ownership-specific migrations are therefore not active in
  runtime. The project database layout is documented but not yet implemented
  end to end.
- [ ] Admin panel: dashboard, setup, general settings, profile/security,
  scheduler, user management/moderation, organization and registry listings,
  statistics, appearance preferences, admin security, and server-admin token
  metadata are mounted. General settings, branding, privacy, update settings,
  SSL, email, and overlay pages are also mounted. AI.md's required
  page/action inventory remains only partly mounted: update check/apply/
  dismiss actions, network settings, web/content pages, backup, agent and other
  management surfaces still need implementation and route parity. The logs
  page and Bearer API now support filtered bounded entries, downloads, file-log
  truncation, immutable audit entries, and page metadata. The logging runtime
  now writes configured server/error/access/security/debug streams with
  credential redaction, event-triggered rotation/retention, and scheduled
  rotation of idle files. Audit JSONL is authoritative with ULID IDs, masked
  fields, fsynced appends, hash-chain verification, rotation anchors, and
  file-based viewer/download, category/severity/result/actor/IP filters, and
  JSONL/CSV export by current page, matching filters, or full file. Broad event
  coverage, best-effort mirror failure handling, rotation edge cases, remote
  sinks, and route-inventory parity remain incomplete.
  Owner-scoped
  server-admin token list/revoke/rotate APIs and
  no-JavaScript token mutations exist. The admin profile API returns safe
  account metadata and changes the password with policy/history checks and an
  audit event. The admin profile token API returns and rotates the
  authenticated Bearer token, but first-token
  issuance from the browser profile remains incomplete because the spec does
  not define how that session receives the one-time secret. Moderation actions
  and API/page parity remain incomplete. No app-level test compares mounted
  routes with the AI.md
  inventories. Every server page template now references the shared public or
  admin layout. Page conformance covers shared-shell markup, CSS class
  coverage, header/drawer selectors, bare chrome-element selectors, and exact
  ordered Help/Preferences hub lists with help JSON parity. The browser crawl
  checks same-origin link responses, install wording, hub breadcrumb
  destinations, and horizontal overflow at 320px. The latest unfiltered
  `tests/e2e.sh` run completed the full browser route crawl and passed after a
  race in the notification WebSocket unread-count assertion was fixed.
  The registered-user login action now has a 30-second bound and a focused
  registration/login browser phase, isolated registered-page crawl, and latest
  complete browser suite pass.
  The page-template test still iterates template filenames rather than
  exercising every registered page route and asserting a 200 HTML response.
  Disabled-feature 404s, authenticated/session variants, and the full viewport
  matrix remain open (AI.md:33583, 33606, 33619). Guest public
  navigation now links to Login and
  conditionally Register; the preferences-sync page is a `.tmpl` with language
  and RTL support, and support draft/API explorer initializers are consolidated
  into `static/js/app.js`. Guest preferences, second-factor verification,
  activation-link, and consent-banner templates now live in the embedded
  `.tmpl` bundle; the second-factor page carries the selected language and RTL
  direction. User and admin notification history pages, owner-scoped actions,
  separate notification storage, header summaries, admin online-session
  usernames, per-account preference APIs/pages, and owner-scoped notification
  WebSockets are implemented; the latest full Go test gate passed. Focused
  browser checks cover notification refresh and reconnect behavior; the latest
  full integrated `tests/e2e.sh` run passes. Notification event producer policy
  integration and broad translation coverage remain open.
  The shared i18n package now embeds six locale catalogs, validates
  key/placeholder/plural parity and non-empty strings, resolves request
  language and supplies template helpers; translated browser strings are
  rendered by the server, with no locale JSON route. Shared public
  and admin shells now localize their navigation and accessibility labels, and
  JSON errors use translated status messages. This is foundational only: the
  English message catalog is not complete, CLI/agent and most page/API/email/
  schema output still bypass it, and application-wide translated rendering
  remains unverified. User and organization profile pages now use the shared
  public shell and translated profile labels/member counts; the other page
  families remain open.
- [ ] Preferences: administrator font-size and reduced-motion choices apply
  on admin pages, public consent choices use a CSRF-protected banner and
  compliance audit event, and user token create, reveal, rotate, and revoke actions now
  exist at `/users/tokens`. SERVER projects do not register the API/HYBRID-only
  owner-token preference page. Shared preference registry/conformance
  requirements remain incomplete.
- [ ] Public help/pages: about, privacy, terms, and help pages have
  server-rendered pages and versioned JSON pairs, and MCP help HTML/JSON routes
  are mounted. `/server/contact` has a server-rendered chooser and forms, a
  versioned form descriptor, two-step review, and configurable CAPTCHA; the
  security-report pipeline and complete antispam behavior remain incomplete.
  Content sourcing from required IDEA/config fields, preferences, and full
  shared public-shell/page-registry conformance remain incomplete.
- [ ] Theme behavior: user theme defaults to dark and administrator
  theme/font-size/reduced-motion preferences render on server pages;
  authenticated public pages and guest cookies select the server-rendered
  theme, and the public shell provides a theme toggle. Theme controls and
  conformance across admin, error, and every registered page remain incomplete.
- [ ] PART 34/35 are activated by SPEC.md. Admin user moderation pages and
  account enable/disable, session revocation, and scheduled deletion flows now
  exist; user/org invitations, scoped visibility, and complete
  organization/registry authorization remain incomplete.
- [ ] PART 8/23/24: Linux systemd and OpenRC install/control flows have
  passed the available lifecycle checks. Server command-help requests now
  pre-scan `--shell`, `--service`, `--maintenance`, and `--update` before flag
  parsing, with both required help forms covered by tests and compiled-binary
  checks. Required maintenance and updater behavior, daemonization, and
  directory handling across the remaining supported platforms and managers
  are still incomplete.
- [ ] PART 21 monitoring has per-service bearer-token routes and initial
  Prometheus, Grafana, and Loki responses, including HTTP/database
  query/latency/error metrics, scheduler execution, rate-limit decisions,
  system CPU/memory/disk metrics, and user/token gauges. SQLite busy/write
  wait, cache metrics, complete dashboard panels, and Loki delivery status
  integration remain incomplete. In-memory rate-limit state is bounded by a
  10,000-entry LRU and expires after its configured window. Authentication
  attempt counters and an active-session gauge are present.
- [ ] IDEA.md's mandatory OCI, Incus, simplestreams, discovery, scanning,
  replication, SSO, analytics, Tor/I2P, and related product behavior is
  incomplete.
- [ ] PART 16 PWA implementation now includes `/manifest.json`, `/sw.js`,
  install metadata, and public-only offline response/cache behavior. Browser
  coverage verifies installation, handover messaging, offline navigation,
  quota trimming, stale-entry expiry, and build-stamp behavior. A real updated
  worker install/handover and full server-restart backoff behavior still need
  browser verification.
- [x] Own-origin wildcard inference could count the same host twice when a
  configured domain also appeared in learned origins, violating AI.md line
  15860's requirement for at least two hostnames. Wildcard candidate names are
  now deduplicated before counting, with a regression test. Keep until commit.
- [x] Learned CORS origins were admitted by the allow-list for every explicit
  policy, but only received credential permission when `remote` was named.
  Credential checks now include the full additive learned-origin set, with a
  regression test for an explicit-origin policy. Keep until commit.
- [x] OIDC discovery and remote JWKS GETs bypassed the shared bounded retry
  policy. The OIDC HTTP transport now uses the shared helper while retaining
  the 10-second request deadline; a regression covers transient `503` retry.
  The primary Docker `make test` gate passes. Keep until commit.
- [x] Invalid high-priority trusted forwarded-prefix headers stopped URL
  resolution instead of falling through to the next usable header or
  configured `server.baseurl`. Prefix candidates are now validated in order;
  regressions cover header fallback and an explicit root prefix. Keep until
  commit.
- [x] The previous-release admin-session fixture exposed a populated SQLite
  table migration failure: legacy `last_active` was added as NOT NULL without
  a default. The legacy schema now provides an epoch default before the
  existing `created_at` backfill. The Docker `make test` gate passes with the
  two-run upgrade fixture. Keep until commit.
- [x] Client shell completions omitted the shared `--lang` flag required by
  PART 8. The client completion word list now includes it, and tests assert its
  presence in bash, zsh, fish, and PowerShell output. The Docker `make test`
  gate passes. Keep until commit.
- [x] The client exposed `--output`, although PART 8 reserves that name for
  server maintenance export files and defines `--format` as the canonical
  client output flag. Parsing, help, completions, docs, and client tests now
  use `--format`; a regression rejects `--output`. The Docker `make test` gate
  passes. Keep until commit.

## Pass 6: Code Flow Trace

- [x] The PART 13 runtime refreshed registered dataset and dependency checks
  every 30 seconds, although the spec caps those probes at once per 60 seconds
  and requires immediate refresh after dataset reload. The registry now caches
  each check for one minute and invalidates it when the callback is replaced.
  Serialized snapshots prevent duplicate concurrent probes, and invalid check
  results are cached too. Regressions cover cache expiry, reload, and concurrent
  invalid results. The primary Docker `make test` gate passes. Keep until commit.
- [ ] Health now uses cached database, Redis, disk, scheduler, cluster,
  GeoIP/blocklist, Tor, and I2P runtime checks; it also carries pending-restart
  and maintenance state. Reconcile the emitted HTML, text, and JSON contract
  and status precedence against PART 13, and verify Redis fallback reporting
  against the actual limiter path.
