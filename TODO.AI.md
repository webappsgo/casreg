# casreg Implementation Backlog

Only unfinished work is listed here. `AI.md` defines implementation rules;
`IDEA.md` defines product behavior. Remove an item when its implementation and
required verification are complete.

## Critical (P0)

- [ ] Complete PART 8 server CLI parsing and behavior: all documented shared
  and server flags, exit codes, color/NO_COLOR, language, daemon and maintenance
  commands. Value-taking command-help pre-scan now handles both help forms for
  shell, service, maintenance, and update without loading runtime config.
  Server `--help` now includes the documented version, description, shared
  flags, full server flag inventory, command-help hints, and runtime exit
  statuses. Maintenance help lists setup-token and its permission exit status.
  Server flag parse and validation failures now return one usage diagnostic
  with a `--help` hint instead of Go flag-parser duplicate output.
  Help/version requests now return before privilege detection or service-path
  preparation; focused tests cover top-level, nested, and disabled help forms.
  Public autodiscovery and bearer token-check
  routes now exist, and their safe metadata contracts are tested. CLI server
  candidates now follow flag, prefixed environment, DOMAIN/PORT, config,
  cluster, and embedded-site order and validate each with `/api/autodiscover`;
  the client TUI receives only a validated candidate. Candidate ordering,
  project identity rejection, and cluster fallback have focused tests.
  Interactive recovery from a failed command invocation, wizard save rules,
  agent parity, and exact setup/error UX remain unfinished. The server
  and client now provide built-in
  bash/zsh/fish/PowerShell completions and init commands; path resolution
  applies config-file directory values, environment values and flags in the
  documented order before root startup provisioning. Focused precedence tests
  cover config, environment and flag sources. Manual update check/install and branch
  selection now use the channel-aware release selector, HTTPS download,
  checksum verification, protected replacement, and re-exec. The pending
  first-run setup token can now be rotated only by an elevated operator on an
  interactive TTY; its owner-only hash is atomically replaced, the config
  directory is secured, and plaintext is disclosed once. Startup removes the
  token hash when a primary administrator already exists, recovering the crash
  window between the committed admin row and token deletion. The staged
  automatic updater, readiness/watchdog and rollback lifecycle, most
  maintenance commands, daemon behavior, full status/output/exit-code rules,
  and the shared-flag contract remain incomplete. Unix host PID files now use
  the current executable identity, remove stale entries without deleting a
  replacement, enforce directory modes, and are removed only by their owner;
  lifecycle/status and directory-mode tests pass. A stale or missing Unix PID
  remains informational and cannot change a healthy endpoint's exit code;
  Windows status includes SCM state or a sanitized failure class. Focused tests
  cover both behaviors, and the Windows app test binary cross-compiles. The
  early PID peek/order, service-account PID-directory ownership, and full status
  output/exit-code contract remain incomplete. Windows VSA service hosting,
  installation, and SCM control now exist. Elevated manual
  service updates now write the Administrator-owned pending record and
  service-owned one-shot attempt marker, restart through SCM, wait for the
  service readiness marker, and finalize or roll back with best-effort audit
  and notification. Unix system-mode startup now provisions a fixed service
  identity and its owned directories, binds configured listeners before the
  privilege drop, verifies the UID/GID transition, and probes backup
  writability as the service user. Unix root startup now recovers pending
  updates and applies staged updates before root-phase provisioning; lifecycle
  audit records are queued in a root-owned outbox beside the installed binary,
  durably handed off to a service-owned mode-0600 outbox before privilege drop,
  written to the authoritative audit file after logging initialization, and
  mirrored to the database with notifications after database recovery. Focused
  tests cover the protected handoff. Startup now applies step 7b and the Unix
  root phase before loading full configuration, initializes the database after
  the privilege drop, and pre-binds configured privileged sockets from the
  early settings peek. Per-user startup update recovery remains incomplete.
  Root/user startup ordering,
  audit-log group permissions, complete path ownership, and verification
  remain incomplete.
- [ ] Implement the PART 8 per-request URL resolver: trusted-proxy gating,
  DOMAIN allow-list fallback, Tor/I2P host handling, forwarded host/proto/port/
  prefix precedence, hostname/IP fallback, and unresolved-origin behavior.
  Public page BuildURL now rejects unresolved origins instead of inventing
  localhost, applies configured `server.baseurl`, and resolves forwarded
  host/proto/port and prefix headers only from trusted peers. Trusted proxy
  hostnames are constrained to `DOMAIN` entries and their inferred wildcard.
  Discovery, DPO, account activation, email verification, and password-reset
  URLs now use the shared page builder. Some API helpers still construct
  origins independently. Cluster node identity now builds its default from the
  startup URL resolver, requires HTTPS, strips any base path, and never uses
  the reference-only `server.fqdn`; OIDC, LDAP handoff, and SAML callback URLs
  now use the request-aware builder, with SAML cache entries keyed by origin.
  Email-template preview URLs also use the shared builder. A single `DOMAIN`
  no longer authorizes an inferred
  wildcard before trusted learning. Discovery falls back through `DOMAIN`,
  `os.Hostname()`, `$HOSTNAME`, and cached public addresses discovered through
  ordered external IPv4/IPv6 lookup services, with local global IPv6 only as
  fallback. Tor and I2P
  requests now resolve their own HTTP origin and autodiscovery suppresses
  clearnet URLs for overlay requests. MCP origin validation uses the shared
  resolver, and requests beneath the configured `server.baseurl` are routed to
  the existing handlers. CSRF, contact, MCP, and WebSocket own-origin checks no
  longer trust request `Host`; they use configured, learned, overlay, or local
  node identities, and wildcard CORS never establishes own-origin trust.
  Learned-origin storage now persists the trusted-proxy scheme and uses it for
  CORS and startup URL resolution after restart. Learned-origin storage,
  trusted-proxy CORS loading, daily retention, and admin display are implemented;
  wildcard inference uses the configured sample window and minimum. The startup
  path emits one warning when no safe origin resolves. DOMAIN hostname
  validation now applies production public-suffix rules and development-only
  exceptions to URL, CORS, redirect, TLS/ACME, contact, and client discovery
  consumers; IP and overlay addresses are rejected as DOMAIN entries.
  `server.public_origin` now uses the same mode-aware hostname rules while
  allowing private and loopback IP literals, and its setting, admin-save, and
  URL-resolution paths share that validation. Configuration docs and focused
  tests cover the production, development, clearnet, overlay, and local cases.
  Atomic
  refresh from effective configuration and discovery across all configured and
  learned origins remain incomplete. Passkey registration/authentication
  now obtain the origin from `PublicPages.BuildOrigin`; activation-origin
  validation uses the shared trusted-proxy resolver and still builds its link
  path separately. Independent origins in some API helpers also remain.
  The URL Detection defaults, YAML loading, validation, and effective-source
  writer are implemented; atomic refresh is not. The `/server/{admin_path}/url`
  editor is mounted and saves the settings; AI.md inventories it in the
  required admin-page registry. The latest AI.md removes `PUBLIC_ORIGIN` as an
  environment input; config loading now ignores it. DOMAIN entries now share
  one normalizer across config, URL resolution, TLS/ACME, redirects, contact
  checks, and client autodiscovery; focused normalization and removed-env
  regression coverage is in place. Remaining work includes atomic resolver
  refresh, discovery across all configured and learned origins, required URL
  helper APIs, and independent origins in API helpers.
- [ ] Complete PART 5 configuration schema and precedence, private-path mode
  enforcement, reload/watch behavior, secrets migration, and command-line
  overrides. Platform paths and DATA/CACHE/DATABASE/LOG/BACKUP/PID
  overrides now resolve; `server.port`, `PORT`, and `--port`
  accept the documented HTTP,HTTPS pair. The startup legacy-key migration now
  preserves canonical values, backs up `server.yml`, and covers selected
  logging, database, HTTPS-port, security, branding/content, SEO, web, and
  deprecated-key transforms. SSL DNS provider aliases now preserve conflicting
  legacy values, retain a server config backup, and report degraded
  configuration health; encrypted legacy DNS credentials migrate into the
  encrypted secrets store atomically with collision and invalid-payload
  preservation. Legacy installation-secret and encryption
  rotation rows now import idempotently into `app_secrets` after database
  migrations and are removed from their config source only after the database
  transaction succeeds; legacy expiry fields map to `_previous_until`, and
  source values are backed up before removal. Startup no longer splits
  ordinary values out of `server.yml` or creates area files; the loader uses
  `server.yml` as the base and existing `server.d/` files as ordered overrides.
  Configuration writes now target the effective source file, default values
  go to `server.yml`, and credentials go to `secrets.yml`. First-run `DB_*`
  and `CACHE_*` inputs now seed separate connection fields and keep passwords
  in `secrets.yml`. Unix `CACHE_HOST` sockets now persist as
  `server.cache.host`, retain separate ACL/password/database settings, and
  ignore the port; focused first-run and resolver tests pass. Database socket
  handling, complete native-string inputs, and broader precedence coverage
  remain unfinished. Cluster-file writes and full shared-key database routing
  remain unfinished. Cluster `srv_secrets` storage now encrypts, versions and
  audits rows; startup seeds an empty table, join loads the shared snapshot, and
  a five-second poll plus secrets-file watcher propagates edits with atomic
  comment-preserving writes. Active in-process secret reload and manual key
  rotation remain unfinished. The loader secures or
  refuses unsafe source files and private directories, preserves the last
  good secrets snapshot when malformed YAML is reloaded, and logs ordered
  drop-ins plus winning
  filenames without values. Explicit `${NAME}` and `${NAME:-default}` references
  now resolve on every load without writing expanded values to disk, and
  `DATABASE_URL` / `DATABASE_DRIVER` seed persisted first-run settings instead
  of overriding saved values later; `CACHE_URL` now does the same and its
  credential-bearing URL configures the Redis/Valkey client from `secrets.yml`.
  The shared `config.ParseBool`, `ParseBoolOrDefault`, `IsTruthy`, and `IsFalsy`
  helpers now implement the PART 5 value set, and direct `strconv.ParseBool`
  calls have been removed. Server configuration flags and YAML, JSON boolean
  request fields, forms, query parameters, CLI boolean flags, and confirmation
  prompts now use the shared parser; invalid request values follow each route's
  documented error or preferences exception. This parsing work is implemented,
  while the broader configuration schema, reload, migration, and precedence
  requirements below remain open.
  Startup now preserves unreadable `secrets.yml`, leaves its credentials
  unavailable, and marks health degraded; invalid operator tokens are preserved,
  fail closed, and no longer stop config loading. Invalid database URLs are
  recorded as a maintenance condition instead of aborting config loading.
  Maintenance state and HTTP response handling are implemented, and
  `server.maintenance.self_healing.retry_interval` / `max_attempts` load from
  configuration sources. Listener startup during database failures,
  connection/migration retries, retry limits, and switching to normal service
  after successful recovery are now implemented, pending verification. Hot
  reload of repaired secrets/database URLs, retry exhaustion persistent audit
  and notification, and maintenance retries for later startup initialization
  failures remain unfinished.
  Read-only symlinked drop-ins are now read without changing target contents or
  permissions; writes to supplied settings and legacy migrations are refused
  or kept in memory. Remaining config gaps include required section ordering,
  reload watchers with last-good file retention, and broader precedence
  coverage for conflicting or partially read-only area files.
  Remaining path consumers and security/reload contracts also need completion.
  Logging configuration validation now rejects path-bearing filenames,
  unsupported per-kind formats or levels, missing custom format strings, and
  malformed rotation/retention policies before startup; documented policies
  and unsafe-input cases are covered by focused tests. Sensitive-field log
  redaction now uses explicit replacement groups so recovery keys and other
  configured secret assignments are actually masked, verified with direct
  regression tests for recovery keys, private-key blocks, and payment cards.
  SQLite database locations now resolve from paths or `file:` URLs to one
  absolute path, reject query/fragment options, and have tests proving file-URL
  and path inputs open the same database. Root-started Unix CLI and maintenance
  commands now prepare service-owned paths and drop privileges before config or
  database access; the system binary updater retains root for replacement as
  required by its specific privilege contract.
- [ ] Split the current `{DATABASE_DIR}/server.db` into the required `server.db`
  and `users.db` ownership model; implement remote table prefixes, supported
  cluster/mixed database modes, and migrations. The current single SQLite file
  has moved out of the working directory but still contains every model.
  PostgreSQL/MySQL/SQL Server URL schemes now select their configured drivers,
  and MySQL/MariaDB URLs are converted to the driver DSN; libSQL, split
  ownership, table prefixes, cluster modes, and full end-to-end remote database
  verification remain incomplete. The migration regression now round-trips
  2040 and year-9999 epoch/timestamp values on SQLite, PostgreSQL, MySQL, and
  SQL Server; libSQL migration verification remains open. The ownership audit
  also found table-name mismatches against PART 10 (`server_admins` vs
  `admins`, `audit_logs` vs `audit_log`, `backup_records` vs `backups`,
  `password_histories` vs `password_history`, and a separate admin-token table
  instead of the unified `tokens` table). Registry and Incus image models mix
  server-owned built-in catalog rows with user/org-owned rows; `PullStat`
  placement also needs to distinguish per-resource ownership from global
  ranking aggregates. Resolve these boundaries and names in the data-preserving
  schema migration. Implementation order: (1) classify every
  model by the AI.md server/user tables and SPEC.md row ownership; (2) define
  separate server/user handles and remote `srv_`/`usr_` naming; (3) route
  migrations, initialization, metrics, secrets, handlers and shutdown through
  the correct handle; (4) implement restartable verified migration of existing
  SQLite user-owned rows while preserving the source; (5) update queries and
  enforce cross-store relationships in application logic; (6) cover fresh,
  upgraded, failure/restart, remote-prefix, auth/session and backup behavior;
  (7) update operator and developer documentation.
  The callsite inventory found auth joins between server sessions and user
  identities, token reveal/rotation transactions spanning sessions and tokens,
  moderation transactions spanning user records and server audit logs, and
  mixed-owner registry reads for user registries versus the server-owned
  `library` catalog; these flows need explicit cross-store designs.
- [ ] Complete PART 34 cluster node operations. The node list/detail/settings/
  add/remove pages and one-time token disclosure are mounted. Token-bound
  joins now validate release and hostname, encrypt bootstrap fields with
  token-derived AEAD, apply shared config/secrets/assets/TLS files, and
  register the joining node atomically with token attribution. The join page
  validates the primary URL and local identity before applying the bootstrap,
  then enters maintenance and restarts. Self-removal now validates the typed
  confirmation, records held app-secret versions and an audit event in the
  shared database, deletes only the local node row, clears local cluster
  credentials, and enters maintenance until rejoin; the API and web action are
  covered by focused tests. Safe standalone database/cache reconfiguration
  and fresh local databases are not implemented. Existing-node token
  consumption currently occurs after bootstrap payload construction, and
  complete handling of consumed-token retries, join-failure recovery,
  first-node remote migration, automated-join prerequisites, and the full
  cluster contract verification remain unfinished.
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
  confirmation routes. Activation, verification, and password-reset pages
  return generic no-store 404 responses for invalid one-shot links, set
  no-referrer, and do not echo reset or activation tokens. Shared web login now
  supports user/admin credentials,
  operator-token authentication, user browser sessions, and the `usr_`/`adm_`
  API login token contract with 2FA continuation. User profile and TOTP security
  pages now use authenticated browser sessions. The user active-session page
  and owner-scoped list/revoke API are implemented; the page uses the shared
  public shell, localized session times, and CSRF-protected no-JavaScript
  revocation forms. User API tokens now have an
  authenticated browser management page and owner-scoped list/detail/create/
  rotate/revoke API routes; raw tokens are shown once and hashes stay private.
  Server-admin token list/revoke/rotate APIs now enforce per-admin ownership,
  return indistinguishable 404 responses for missing and foreign IDs, and
  enforce token scopes, and reveal replacement plaintext only once. The server-admin token page now
  lists safe metadata and provides CSRF-protected no-JavaScript revoke/rotate
  actions; a rotated token is encrypted in the authenticated admin session and
  consumed atomically after the redirect. The admin profile token API now reads
  safe metadata for the authenticated Bearer token and rotates it with a
  one-time response. The browser profile action that issues a first token
  remains incomplete because AI.md does not define how a browser session
  receives the one-time plaintext token. This is an unspecified behavior, not
  an internal AI.md contradiction.
  The admin profile API's safe GET and password-change action are also
  implemented. Admin profile GET/PATCH and browser actions now support
  username, account email, notification email, one-use verification, and
  password changes.
  Email verification, generic
  password reset, username reminders, reset-token expiry and session/token
  invalidation are implemented. The authenticated password-change page, API
  route, and `/.well-known/change-password` redirect are implemented. User
  profile GET/PATCH APIs, account settings pages, and separate privacy,
  appearance, and notification pages now persist profile, privacy, appearance,
  and declared notification-event preferences. Profile and account settings
  pages no longer expose a language selector; UI language changes only on
  `/server/preferences`. User profile and account-settings APIs no longer
  expose or accept an account language field; remove the legacy database
  column through a verified migration that preserves a recoverable backup.
  User raster-avatar upload,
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
  are also implemented. User and admin email settings now support account and
  notification addresses, password/second-factor checks, hashed one-use
  verification, and pending-address preservation.
  Configurable password policy, Argon2id history, expiry checks, restricted
  forced-change sessions, reset and activation policy checks are implemented
  for user accounts; setup validates and generates policy-compliant admin
  passwords. The server-admin profile API now reads safe own-account metadata
  and changes passwords with policy/history checks, revokes browser and partial
  sessions, preserves the authenticating API token, and records an audit event.
  The server-rendered admin profile now also has a CSRF-protected password form
  that preserves the current browser session and revokes other browser sessions.
  Password-change notifications, profile-token
  browser issuance, complete auth activity coverage, passkeys, and the other
  listed lifecycle paths remain incomplete. AI.md's server/user invite APIs,
  administration pages, and acceptance pages are implemented and mounted.
  OIDC, LDAP, SAML, and external-username browser/native-client flows now have
  provider-gated routes, transaction validation, identity mapping, MFA
  handoff, and SAML single logout; provider route conditions and protocol
  security still require focused verification. User data-export request and
  status pages, owner-scoped export downloads, and consent history/update
  pages/actions are mounted; export handler tests pass, while complete route,
  localization, retention and integration verification remains open. The
  `privacy_subjects` mapping now has an idempotent legacy backfill, is shared
  across new request types, and is removed in the deletion transaction; focused
  model tests cover these cases. A model ownership inventory now classifies
  subject tables by store, owner column, cleanup action, or written exemption;
  the deletion worker consumes it for registered direct-row cleanup, and a
  schema test checks tables with `user_id` columns. Avatar cleanup now uses a
  durable deletion outbox, keeps the request processing until the action
  succeeds, and drains no more than 32 rows per worker invocation. It now writes
  one outbox action per unique avatar digest, with focused coverage proving
  duplicate variants do not duplicate file cleanup; malformed metadata or a
  missing digest stays retryable instead of being silently skipped. Missing
  storage also retries the claimed action instead of silently skipping it. The
  registry deletion dispatcher applies user-type, personal-response, and
  direct ownership filters with a fresh query per table; focused tests cover
  polymorphic-admin preservation, shared canned-response preservation, and the
  complete model deletion path. Avatar and support-ticket attachment files now
  use durable, retryable outbox actions; attachment metadata is removed in the
  users.db transaction and the request remains processing until storage cleanup
  succeeds. Focused regressions cover attachment retry/completion, unavailable
  cleanup and the batch bound. Cross-database identity and external-provider
  outbox execution remain incomplete. The request model now uses AI.md's
  canonical `privacy_requests` columns with Unix-second timestamps and nullable
  status hashes; active keys become request-specific after queued/processing,
  including when an export becomes ready. An idempotent, transactional
  migration preserves legacy requests and removes `privacy_data_requests`.
  Focused model and export-handler tests cover the schema, legacy data, retention metadata,
  capability use, new requests after ready exports, and cancellation.
  The registry is not yet complete for every declared owner foreign key, and
  cross-database and external-provider outbox actions remain incomplete.
  The admin chrome now shows the count and usernames of currently logged-in
  administrators from active, unexpired sessions; it excludes IP, session
  duration, last activity, and device details. Verification remains open.
  User/admin history pages, owner-scoped list/read/read-all/clear routes,
  authenticated header summaries, per-user and per-admin notification
  preference APIs/pages, and authenticated owner-scoped WebSocket channels are
  implemented. Focused admin notification API and server-page tests now verify
  owner reads, cross-admin denial, partial updates, immutable required events,
  method handling, rendered form controls, and form persistence. Broader route
  and integration verification remains open. Preference policy delivery,
  integration of each event producer with its declared event/channel choice,
  email delivery coverage, and complete event coverage remain incomplete.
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
  degraded. Tor and I2P status now comes from their runtime managers; I2P uses
  a separate cached SAM probe and restarts after repeated probe failures. Public
  Tor and I2P hostnames are each suppressed unless their respective `expose`
  setting is enabled, and both HTML copy controls are covered by tests. Health
  HTML now presents the documented feature/check sections and stable core-row
  order; JSON emits ordered core fields, checks, and features. GeoIP reports the
  required `active` value. Organization configuration now has an independent
  `server.orgs.enabled` flag and creation mode; health reports organizations
  enabled only when both organization and multi-user settings are enabled.
  Disabling either setting now omits organization pages, API routes, OpenAPI
  operations, and GraphQL fields; the shared vanity route also stops resolving
  organizations.
  Remaining gaps include observing whether local rate
  limit counters actually serve during an external cache outage, cluster and
  config-restart/maintenance managers, and the dynamic dataset/dependency-check
  registry. Request counts persist in the database with 30-second and shutdown
  flushes, restore on startup, retain rolling hourly buckets, exclude health/
  metrics scrapes, count in-flight requests, and report configured mode. The
  health statistics collector now provides ordered, validated project-counter
  registration; health HTML, text, JSON, the admin overview, and admin
  statistics render the fixed core followed by the same cached counters.
  Registries and repositories are refreshed every 60 seconds; user and
  organization counters are registered only when their features are enabled,
  and support-ticket counts only when support is enabled. Counter labels are
  translated in all six locales. Broader dataset/dependency checks and
  additional feature counters still remain open.
- [ ] Implement the full mandatory public and admin web/API surfaces in PARTS
  16–17, including profile/security, settings, SSL, network, branding/pages,
  email, scheduler, backups, logs/audit, agents, moderation, and updates. The
  Admin Email page now provides CSRF-protected SMTP settings and test-message
  forms through the shared admin layout, with translated page content in all
  six locales; its Bearer API supports redacted reads, validated partial
  updates, write-only password persistence, and queued test delivery. The
  admin email-template list/read/update/reset/preview/test APIs and
  no-JavaScript list/editor/save/preview/reset/test pages now use the complete
  embedded inventory, including `maintenance_recovered`. Custom overrides are
  read from `{config_dir}/template/email/` on every request, so edits take
  effect without a process restart. API coverage exercises redacted list data,
  custom writes, preview without persistence, reset, validation, disabled SMTP,
  and successful test delivery through a local SMTP fixture with audit
  verification. Server notification settings now have a localized page,
  CSRF-protected form, and Bearer GET/PATCH
  API; only SSL renewal failure currently consumes its policy toggle. Backup,
  SSL-expiry, security-alert, update-email delivery, SMTP detection, and
  reachability checks remain unimplemented.
  User account settings now expose only the five AI.md account fields; privacy
  and appearance have separate flat GET/PATCH resources, with focused contract
  tests and API docs. Branding assets now migrate from the legacy config path
  into `{data_dir}/assets/`, cluster bootstrap/seed use the data path, and
  backup collection includes those files. Branding editor/API parity, complete
  image serving/reload behavior, and the remaining PART 16–17 contracts are
  still unfinished.
  Server Info page and its server-admin Bearer API mirror now expose sanitized
  build, runtime, platform, database, and storage identifiers. About, privacy,
  terms, and help pages now have server-rendered routes and versioned
  JSON pairs, and preferences sync and its API routes exist. User token
  management is available at `/users/tokens`; the server-admin token API is
  implemented, and its metadata page includes CSRF-protected no-JavaScript
  revoke/rotate actions. The admin profile token API reads and creates or
  regenerates the dedicated `profile` token without changing the Bearer token
  used to authenticate the request. The browser profile supports create,
  regenerate, one-time encrypted reveal, and adoption of an existing owned
  token after password and optional second-factor verification. The shared
  login now establishes browser sessions for users,
  server admins, and post-setup operator-token authentication. Its page uses
  the shared public shell, translated fields/errors, active login navigation,
  and CSRF-protected no-JavaScript forms. The user
  profile and both user/admin TOTP security pages are implemented. User token
  issuance/reveal/rotation/revocation now has a page and API; the token page
  uses the shared public shell, translated content and locale-aware timestamps
  in the account timezone (UTC on Tor). Admin invite/reset
  flows and other admin profile/security actions remain incomplete.
  Full configurable privacy/terms content remains incomplete. Admin
  Overview, Email, Info, SSL/TLS, Scheduler, Users, Organizations, Registries,
  Statistics, URL Detection, security disclosure policy, and account preferences
  now use the shared admin layout with breadcrumbs inside the page header;
  their visible labels and page status/error messages are translated across all
  six catalogs. Spanish URL Detection and French security-policy render tests
  pass. The public homepage search now sits in the lead component with the
  required no-card markup, and discovery sections use the shared homepage
  structure. The E2E assertion checks the lead search control instead of the
  removed heading. Other server page families and their full AI.md contracts
  remain unfinished.
  Login and user token management use the shared public layout. The central public
  template, user profiles, and organization profiles use
  `layout/public.tmpl` with the required head, scripts, and public
  header/nav/footer partials. Every page template now references the shared
  public or admin layout. `TestRegisteredPageTemplatesConformToSharedShell`
  directly parses and renders every shared-shell page template and passes.
  Signed-out multi-user public navigation
  now exposes Login and, only in open-registration mode, Register. The
  preferences-sync page moved from inline Go HTML into a `.tmpl` file and now
  renders the selected language and RTL direction. Support draft autosave was
  consolidated into the required `static/js/app.js`; the separate draft and
  API explorer initializer files and their references were removed. The
  public guest-preferences, second-factor, activation-link, and consent-banner
  templates have also moved into the embedded `.tmpl` bundle; external username
  and LDAP login now use the public shell, translated messages, and CSRF forms;
  the second-factor page now renders language and RTL metadata. Page-family translation coverage
  remains open. A shared `src/common/i18n`
  registry, six embedded locale catalogs, placeholder/plural/key validation,
  request language resolution, and template translation helpers now exist.
  Browser strings are rendered into HTML or the corresponding `data-*`
  attributes; locale catalogs are not exposed over HTTP. Locale-specific date,
  time, datetime, AM/PM, and
  digit patterns are present for all six locales; token-page timestamps use
  those patterns with the account timezone and Tor's UTC rule. Project-wide
  timestamp/number formatting remains incomplete. Shared public/admin shells
  translate their navigation and accessibility labels, display the active language link, and
  use catalog-backed error messages in JSON responses. The preference and
  second-factor/activation/consent templates use the catalog, and the guest
  language selector can return to automatic detection. The English catalog is
  not complete, and application-wide translation, CLI/agent integration, all
  page/API/email/OpenAPI/GraphQL strings, detailed error messages, and locale
  rendering coverage remain unfinished. Public user and organization profiles
  now render through the shared public layout and translate their navigation,
  profile labels, member counts, and language metadata; other standalone page
  families remain open.
  A live-router test now asserts `200 text/html` plus visible page markers for
  unauthenticated administrator login and passkey pages, the homepage, Search,
  About, Privacy, Terms, Help, Security, Security Policy, Contact, GraphQL, and
  Swagger, using an in-memory database. Dynamic, authenticated, and
  feature-gated page route assertions still remain open.
  The browser crawl now
  applies shared HTML structure, skip-link, inline-code,
  image-alt, form-label/CSRF, table, same-origin link response, install-wording,
  and 320px overflow checks to linked public and authenticated admin pages with
  JavaScript disabled; it also checks breadcrumb destinations. Handler tests
  verify CSS class selectors, chrome selectors, and ordered Help/Preferences
  hub links with help JSON parity. Every registered page route still needs a
  direct 200 HTML assertion, and authenticated/disabled-feature variants,
  accessibility/contrast, and the full responsive viewport matrix remain open.
  The contact page now renders a chooser and type-specific forms,
  exposes a versioned GET descriptor, supports the two-step API/HTML review,
  simple/provider CAPTCHA verification, and derives security IDs and links from
  the installation secret. Security report body and contact data are now
  encrypted at rest with AES-256-GCM, a researcher status token is issued,
  status pages enforce one read per UTC day, and the public acknowledgments
  page/API are implemented. Authenticated HTML and Bearer API report triage,
  detail decryption, monotonic status updates, non-content access/update audit entries, and
  researcher-visible status notification are implemented. PGP-backed encryption
  and notifications, report thanks management, retention, complete status lifecycle,
  full antispam content/link/strike behavior, and contact API error descriptor
  parity remain incomplete. The shared admin disclosure policy editor, public
  Markdown rendering, config persistence, audit event, and admin API are now
  mounted; acknowledgments and keypair admin pages/actions remain incomplete.
  Administrator appearance
  preferences now have a PageRegistry entry and IDEA.md route rows. The GraphQL API is now
  mounted at its versioned and unversioned aliases, and the GraphiQL page uses
  the shared public shell with local licensed assets and a no-JavaScript query
  form. The public schema now includes filtered image search and safe repository
  metadata/tag reads. A code-generated SDL snapshot is compared by build/test
  targets, oversized POST bodies return 413, GraphiQL maps its palette for
  dark, light, and automatic themes, and REST-backed GraphQL failures preserve
  the REST error code and HTTP status in `extensions`. Translated descriptions,
  every REST read's resolver and typed result remain incomplete. Snapshot checks
  run from Make, Docker image builds, and Go jobs across GitHub, Gitea, Forgejo,
  GitLab, and Jenkins; real provider CI still needs a post-push run. The
  MCP help page and JSON route are now mounted. Server-admin token first-issue
  browser flow and passkeys remain incomplete; user token and active-session
  management are available. The admin logs page and Bearer API now list
  supported logs, render bounded newest-first filtered entries with opaque
  cursors, redact sensitive values, download logs, and protect file-log
  truncation with CSRF and typed confirmation; audit logs are immutable. The
  PART 19 now has typed per-kind settings, mode-based level defaults,
  credential-redacted server/error/access/security/debug files, access
  formatters, time/size rotation, retention, and the daily task that rotates
  idle files. Audit JSONL is authoritative, with ULID IDs, masked fields,
  fsynced appends, hash-chain verification, a rotation anchor, and file-based
  viewer/download. The database remains a mirror. Remaining logging gaps
  include broad event coverage, best-effort database-mirror failure handling,
  production lifecycle and rotation edge-case verification, remote Loki/syslog
  delivery, and the other pages and actions listed above.
- [ ] Implement IDEA's OCI, Incus REST, simplestreams, discovery, pull-through,
  push/pull/copy, scanning, signatures/SBOM/provenance, replication, SSO,
  analytics, webhooks, and supply-chain behavior. OCI manifest deletion now
  applies blob reference decrements and metadata deletion transactionally with
  storage cleanup, and local storage deletion is idempotent to preserve retries.
  Incus image/alias/operation models, protocol handlers, simplestreams catalogs,
  namespace copies, and client transfer commands now exist; registries carry an
  OCI/Incus type. Global OCI/Incus registries are seeded idempotently, admin
  Incus pushes default to the global Incus namespace, image pulls stream into
  private files, and operation polling reads the task state. The homepage now
  renders configured branding, global search filters, and stable linked
  Spotlight/Newest/Most Pulled sections using shared components. Most Pulled
  excludes images pushed within seven days. The homepage data now declares its
  search section first as the IDEA-named functional component. Spotlight still lacks the
  configured pull threshold, pinned overrides, critical-CVE filtering, and
  daily ranking; IDEA.md does not define the threshold setting or default.
  Route, seeding, transfer, and lifecycle changes still require full
  verification. Upload operation processing is synchronous, and OCI/Incus
  scans and supply-chain integrations, pull-through, replication, SSO, analytics,
  and webhooks remain incomplete. IDEA.md also lists replication rules and global-image promotion
  APIs, but does not define rule execution/filter grammar, remote credentials,
  promotion source-to-target mapping, tag handling, or whether promotion covers
  OCI and Incus content. Implement these after the source of truth supplies
  those semantics; do not add placeholder routes.

## High (P1)

- [ ] Complete PART 16 submit behavior across rendered forms. The shared
  server middleware now coalesces identical in-flight POST requests, waits for
  the first result, and replays that response for five seconds; focused tests
  cover concurrent and late duplicates, identity/body separation, and credential
  privacy. `app.js` now blocks repeat submits, preserves button width, shows
  busy state and action text, restores on retryable passkey/draft errors, and
  resets on BFCache restoration. CSS supplies the spinner and reduced-motion
  treatment. Input submit controls retain their submitted `value` while a
  wrapper supplies accessible loading text and a visible spinner without
  changing their width; browser assertions cover both the submitted value and
  the busy/reset states. The latest full `make test E2E=1` gate passes. The
  no-JavaScript login/logout test waits for the login form after redirects
  instead of racing the previous page's heading. Explicit translated loading
  text on all 249 rendered template submit controls now uses the translated
  `common.loading_submit` key in all six locales, and an embedded-asset test
  enforces it. No-JavaScript retry feedback remains unfinished.

- [ ] Finish PART 16's installable/offline PWA contract. Added a generated
  manifest and build-stamped worker, platform icons and splash screens,
  install/update controls, translated offline fallback text, public-page
  variant checks, and operator docs. The Help page now owns the only install
  card, with translated static browser-family steps and one initially hidden
  `beforeinstallprompt`-gated action; browser detection, iOS dialogs, and global
  install controls are removed. Focused tests cover localization and placement.
  Browser E2E now verifies secure-context
  worker installation, manifest requirements, service-worker control and an
  offline navigation fallback, offline/reconnected indicators, 50 MiB quota
  trimming and stale-entry expiry; build-stamp cookies are tested for clearnet,
  Tor, and I2P semantics. A browser regression now verifies the accepted-update
  `SKIP_WAITING` message and `controllerchange` reload path. A real
  updated worker install/handover and full server-restart backoff behavior still
  need browser verification.

- [ ] Complete the support system defined in IDEA.md and SPEC.md. Ticket
  records persist tags, bot metadata, resolution, work time, reopen history,
  guest contact email, comment edit metadata, and attachment references. The
  ticket API supports editing before assignment, staff assignment,
  owner-scoped reopening, resolution/closure, five-minute author edits,
  administrator deletion, and draft save/submit endpoints. Guest tickets are
  held as drafts until their email verification link is used. Support APIs now
  include deterministic keyword prescreening, attachment storage/download,
  searchable public/internal article CRUD and server-rendered article search
  and authoring, live chat session/message polling and transfer/end actions,
  canned response CRUD, agent presence/mode, and basic queue metrics. Support
  pages now expose a mode banner and separate personal tickets from the queue;
  scheduled SLA warning, escalation, and auto-close processing is registered.
  Deterministic model tests now cover near-deadline SLA warnings, overdue
  priority escalation, resolved-ticket auto-close, duplicate suppression,
  inactive-chat warnings and ending, participant notifications, and the
  minimum timeout clamp.
  Email notifications, configurable attachment limits and fail-closed malware
  scanning, guest ticket reply/verification pages, rendered Markdown, browser
  draft autosave, and a WebSocket chat with typing/read events are implemented.
  Guest verification GET is read-only and browser confirmation/replies use a
  CSRF-protected POST; API clients use the one-time guest token as a bearer
  capability. WebSocket messages now revalidate session state and participant
  assignment before saving. Remaining work includes complete support audit
  coverage, article review/approval, durable distributed rate limits, and full
  verification of the support flows. Ticket state transitions cover
  awaiting-user and awaiting-agent. Authenticated ticket list/detail and
  conversation flows use CSRF-protected no-JavaScript forms.
- [ ] Implement scheduler built-ins, distributed ownership/leases, timezone,
  catch-up/retry behavior, and runtime health. Task completion history and state
  now persist atomically, and persistence failures are logged. Startup registers
  transactional cleanup jobs for expired user/admin sessions and tokens; their
  tests pass. Startup now preserves each task's stored enabled state. Cron,
  timezone, catch-up/retry, shutdown, task locality, history, notification,
  and security-retention cleanup behavior have implementations, but are not
  yet verified together. Required task callbacks for scheduled backups,
  keyserver retry, CVE refresh, and cluster heartbeat remain incomplete, as do
  admin controls and restart/catch-up verification. `public_ip_refresh` now
  refreshes cached public addresses at startup and every 12 hours using the
  required external lookup order; integration verification remains open.
  The required five-minute `healthcheck_self` task is also registered; its
  bounded
  local request verifies the prefixed health API over the configured listener;
  focused app and handler tests pass.
- [ ] Complete required client TUI and commands, including auth/config, OCI and
  Incus operations, search, push/pull/copy, and documented output modes. The
  TUI now includes health, login/logout, list/search, push/pull/copy/tag/remove,
  token-expiry re-login with private pending-action drafts, and OCI/Incus
  selection. Nested repository paths are supported with traversal checks, and
  unsupported OCI/Incus `--user` context is rejected pending a route contract.
  Remaining command-tree/API parity, output-mode contracts, and verification
  are incomplete.
- [ ] Complete server TLS, GeoIP, metrics, backup/restore, update, privilege
  drop, service management, overlays, I18N, accessibility, and email/notification
  integrations required by AI.md. Single/dual HTTP and HTTPS listeners now use
  validated certificates from the documented system/config lookup order. The
  dual-port HTTP listener now redirects with 308 to a validated HTTPS hostname
  and serves ACME, loopback, Tor, and I2P exceptions over HTTP; it still needs
  full integration and overlay verification. ACME
  HTTP-01, TLS-ALPN-01 and DNS-01 issuance, encrypted provider configuration,
  certificate storage, and scheduled renewal are implemented. The SSL admin page
  and redacted settings/renewal APIs now exist with all lego providers and
  encrypted credential input. ACME account registration loading now rejects
  dangling symlinks before treating them as an absent account; regression tests
  cover challenge cleanup, account/certificate permissions, malformed account
  state, credential redaction and validation, and issuance status. Persistent renewal attempt/error status,
  scheduler-failure event delivery, DNS credential rotation integration, and
  full issuance/renewal lifecycle coverage remain.
  The admin metrics dashboard now edits the enable, root-alias, system,
  runtime, and unauthenticated-access controls through a CSRF-protected form;
  its Bearer GET/PATCH API supports partial updates and persists settings in the
  observability drop-in. The form labels and notices are translated in all six
  locale catalogs, and focused handler tests cover persistence and partial
  updates. Metrics routes now use independent bearer tokens persisted in
  `secrets.yml`, with Prometheus HTTP/runtime/database
  query, latency, error, and connection-pool observations, scheduler execution
  and rate-limit decision metrics, corresponding Grafana panels, sanitized
  disabled Loki status, active-session gauge, system CPU/memory/disk metrics,
  and user/active-user/active-token business gauges. A Grafana 12 importable
  dashboard now includes datasource templating and HTTP/database/cache/
  scheduler/system/business panels. Cache hit/miss/eviction/size metrics cover
  in-memory rate-limit buckets; Redis rate-limit size/evictions and any other
  application cache remain uninstrumented. SQLite busy/write-wait metrics and
  the Loki delivery manager remain unfinished. The in-memory per-client limiter now caps state
  at 10,000 buckets, evicts least-recently-used entries, and expires buckets
  after their configured window. Linux systemd and OpenRC install/control paths
  now pass isolated install, lifecycle, reboot, disable, and confirmed-uninstall
  checks; other operating systems and init managers remain unsupported.
- [ ] Complete Docker, Compose, AIO, Incus, and browser E2E behavior. The
  standard, development, AIO, image-scan, and provider CI builds now check
  final-image packages. The standard image upgrades Alpine packages during
  build, and Trivy reports zero OS or Go binary findings. The image package
  probe now validates Tor health/bootstrap status when outbound networking is
  available and supports an explicit `REQUIRE_OVERLAY=1` release check. Standard,
  development, and AIO images now make `/config` traversable by the dropped service
  account while retaining private modes under `/config/casreg`. AIO now uses
  the documented `/data/log/casreg` and `/data/backups/casreg` paths; its
  PostgreSQL migrations use portable binary column types and no longer create
  invalid foreign keys for polymorphic registry ownership. Standard and AIO
  image package probes both pass locally. The devel image now creates `/config`
  with mode `0755`, fixing Tor and I2P startup after privilege drop. The remaining
  container integration scripts still cover
  only a subset of the required contracts.
  The browser E2E suite now passes its SSR/setup, no-JavaScript search and
  login, full-browser crawl, theme, responsive layout, and asset checks. The
  full `make test E2E=1` gate passes, including containerized lint, vulnerability,
  coverage, binary, and browser checks. Remaining container integration scripts
  and broader Incus lifecycle coverage are still incomplete. A registration link shown
  while registration was disabled was fixed. Incus systemd and OpenRC
  lifecycle checks remain opt-in with `INCUS=1` and cover only a subset of the
  required contracts.
- [ ] Complete required route parity, API contract, auth/security, browser,
  platform build, and coverage tests; preserve the 60% minimum gate. `src/app`
  now registers routes through a declarative adapter and derives active API
  operations from those declarations; Help and Preferences child page registries
  compose into the global page registry used by hub links and sitemap entries.
  Registered pages carry `title_key`, `desc_key`, order and enable conditions;
  Help HTML and JSON consume the same registered page list. The operation
  registry retains an in-memory OpenAPI superset with `x-mounted-when` and
  filters the served document using the same condition map. Page registry
  metadata validation now checks registered-page completeness, unique paths
  and orders, configured predicates, and mounted GET handlers. It still cannot
  identify unregistered non-server rendered routes. Every active GET `/server/`
  page route now requires a metadata declaration. API GETs now explicitly
  default to public auth metadata unless a scoped auth class is declared; broad
  request/response schema coverage and an embedded build-time OpenAPI artifact
  remain incomplete. The AI.md/IDEA.md route drift checker compares API,
  page, action, and PageRegistry inventories and passed after the metrics routes
  were mounted. Route unit tests now verify that every GET route, including
  APIs and internal routes, receives a bodyless HEAD registration; the IDEA and
  template inventory parsers expand API GET rows to HEAD, preserve well-known
  and `/server` routes, and exclude explicit POST-only actions. Focused route,
  Swagger drift, and app suites pass, and the executable route drift check
  passes. Live HEAD status/header/state parity across every endpoint remains
  unverified. AI.md's PART 34 `/nodes/remove` page is still omitted from its
  authoritative `## Web Routes` list; the template omission is recorded in
  `~/Projects/github/webappsgo/TODO.SERVER.md`. Optional well-known detection no longer treats SSO
  client federation as server-side federation or OIDC-provider support. The debug-only,
  operator-authenticated `/debug/components` route is mounted behind the debug
  flag and operator token. Its server-rendered gallery includes the shared
  component state/size matrix in dark/light and LTR/RTL frames, and page
  conformance tests render those frames; browser visual/layout review remains.
- [ ] After the remaining implementation, rerun the full local verification
  matrix, push from `main`, and fix every real provider CI failure. The latest
  `make test E2E=1 DOCKER_MEM=8g DOCKER_TIMEOUT=3600
  CASREG_E2E_TIMEOUT=3600` passed through the test/lint gate: route drift, API
  snapshot, `go vet`, `staticcheck`, `golangci-lint`, `govulncheck`, ShellCheck,
  `shfmt`, all package tests, the aggregate 60% coverage threshold, server and
  CLI binary checks, health content negotiation, and all browser E2E tiers.
  A separate `make test DOCS=1 DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate also
  passes and builds the MkDocs site with `--strict`. `make build` and
  `make release DOCKER_MEM=8g DOCKER_TIMEOUT=3600` also pass: debug and
  optimized server/CLI binaries built for all eight supported OS/architecture
  targets, and the release archive plus SHA-256/SHA-512 manifests were
  generated. Provider CI and remaining route/endpoint coverage work remain.
- [ ] Complete provider CI/CD and governance requirements, then fix any CI
  failures after the required push. External provider credentials/runners may
  need configuration before their workflows can pass.

## Medium (P2)

- [ ] Complete the PART 16/17 frontend conformance contract across all pages.
  The authored CSS is now limited to the shared, public, and admin files;
  layout tokens and page-grid/form-grid primitives are present, and the
  button base follows the canonical five-variant rules. Remaining work
  includes the full CSS/template/JavaScript/translation lint gate, class and
  token inventory cleanup, page-kind sizing and container alignment, filter
  toolbars, panel and toggle adoption, text/accessibility checks, and the
  1280/1440/1920 layout matrix.
- [ ] Complete remaining MkDocs pages, installation and operator guidance,
  translation guidance, and docs coverage for implemented APIs and pages. The
  Configuration page now has its required heading, and both MkDocs theme
  stylesheets include the PART 30 dark/light declarations; comprehensive
  route-to-doc coverage and the remaining operator/translation guidance are
  still unfinished.
- [ ] Keep README, SPEC, API/page inventories, examples, support content, and
  all operator documentation synchronized with shipped behavior.
- [ ] Complete the shared preference system: theme controls and cookie/DB
  resolution on every page, language settings, and all account/admin
  preference controls. User notification preferences now have dedicated
  GET/PATCH API routes; admin notification preferences have a dedicated
  session page and Bearer API. Non-support server pages now render resolved
  language and direction metadata; preference persistence and other
  conformance remain. Public HTML now renders a configured,
  CSRF-protected consent banner and persists accept/decline/save choices in a
  server-readable cookie; category controls honor their enabled configuration.
  CCPA opt-out now downgrades the consent cookie to essential-only, and
  `Sec-GPC: 1` overrides stored consent in request-time consent checks. GPC
  requests now receive a compliance audit event, the preferences page displays
  the signal, consent writes are forced to essential-only, and
  `/.well-known/gpc.json` is mounted. A response middleware now suppresses
  theme, language, preference, build-stamp, announcement-dismissal, and flash
  and unknown cookies on every Sec-GPC response while preserving essential
  cookies and deletion headers. The configured `DNT: 1` opt-in path
  (`web.headers.honor_dnt`) now applies a request privacy opt-out, records a
  distinct audit event with explicit signal metadata, and displays its own
  preferences notice without affecting CCPA status. GPC and opted-in DNT
  requests now use the configured default language and dark theme instead of
  stored personalization. Tracking scripts and providers remain unfinished.
  Admin theme, font-size, and reduced-motion settings now affect server-rendered
  admin pages; user token management lives on `/users/tokens`, and shared
  browser login sessions are implemented. Server-admin token controls and
  remaining preference conformance are incomplete.

## Low (P3)

- [ ] Reconcile `AUDIT.AI.md` with implementation, run the complete local and
  container verification matrix, commit using the required gitcommit workflow,
  push from `main`, and resolve every provider CI failure.
