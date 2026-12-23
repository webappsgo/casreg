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
  statuses. It lists each documented exit code above 2; the server parser rejects
  bare positional subcommands and the undocumented `--i2p` flag while preserving
  the config-based `i2p.enabled` setting. Maintenance help lists setup-token and
  its permission exit status. The `--mode` flag now accepts `prod`, `dev`, and
  `devel`, normalizes each to the canonical configuration value, and documents
  the aliases in server help and the CLI guide.
  Server flag parse and validation failures now return one usage diagnostic
  with a `--help` hint instead of Go flag-parser duplicate output.
  Help/version requests now return before privilege detection or service-path
  preparation; focused tests cover top-level, nested, and disabled help forms.
  Client help, version, and shell-command help now bypass pending-update
  finalization, so informational output remains available if an update marker
  is invalid; a regression test covers these requests and confirms normal
  commands still finalize pending updates.
  Top-level server, maintenance, service, and update help also place their
  applicable Exit Codes block last, with regression coverage for block order.
  Client top-level help now includes the documented Exit Codes block last and
  tests verify the listed codes and final-block position.
  Public autodiscovery and bearer token-check
  routes now exist, and their safe metadata contracts are tested. CLI binary
  downloads now verify the provisioned digest, and autodiscovery publishes only
  verified local CLI artifacts with the configured minimum version. Focused
  tests cover valid and tampered artifacts and the successful-download audit
  event. CLI channel-aware version/minimum checks, the default `update.auto: false`
  setting, and autodiscovery on configured command/TUI startup are implemented;
  tests cover cross-channel config validation and refusal before API requests.
  Explicit `--update check` now reports the discovered release without issuing
  an API command. Explicit `--update yes`, interactive prompting,
  non-interactive opt-in auto installation, HTTPS download, SHA-256 validation,
  platform replacement and restart, pending-update completion, and CLI audit
  events are implemented. Broader client parity remains open.
  CLI server
  candidates now follow flag, prefixed environment, DOMAIN/PORT, config,
  cluster, and embedded-site order and validate each with `/api/autodiscover`;
  the client TUI receives only a validated candidate. Candidate ordering,
  project identity rejection, and cluster fallback have focused tests.
  With no resolved candidate, an interactive command now clears an unusable
  configured primary and opens the TUI setup flow; headless commands return a
  setup-guided usage error, while invalid explicit sources still fail. Focused
  tests cover the noninteractive and explicit-source paths. The inline wizard
  for narrow or dumb terminals now collects server URL, hidden optional token,
  both persistence choices, then validates the connection before saving; tests
  cover terminal-mode selection, discovery, token validation and config
  permissions. Named-profile setup has regression coverage proving that “Set
  as default server” writes both the profile and default config, including the
  token. Full-screen TUI setup now resumes the pending CLI command after
  connection; a blank optional token skips cached-token fallback so stale
  credentials cannot block anonymous setup or its resumed command, and stale
  credentials are cleared when the operator saves the new server. Regression
  tests pass; broader client parity remains open. The optional PART 33
  agent is
  not part of this project's product scope. The server
  and client now provide built-in
  bash/zsh/fish/PowerShell completions and init commands; path resolution
  applies config-file directory values, environment values and flags in the
  documented order before root startup provisioning. Client completions now
  include the shared `--lang` flag, and regression checks cover all four
  generated shell formats. The client now uses the canonical `--format` flag
  in parser registration, help, completions and CLI documentation; tests cover
  both accepted spellings and reject `--output`. Focused precedence tests
  cover config, environment and flag sources, including `--address` overriding
  both `LISTEN` and `server.address`. Manual update check/install and branch
  selection now use the channel-aware release selector, HTTPS download,
  checksum verification, protected replacement, and re-exec. Release checks,
  binary downloads, checksum fetches, and startup update verification now use
  the versioned `casreg/{version}` server User-Agent; focused update tests pass.
  The pending
  first-run setup token can now be rotated only by an elevated operator on an
  interactive TTY; its owner-only hash is atomically replaced, the config
  directory is secured, and plaintext is disclosed once. Startup removes the
  token hash when a primary administrator already exists, recovering the crash
  window between the committed admin row and token deletion. The staged
  automatic updater, readiness/watchdog and rollback lifecycle, maintenance CLI
  coverage (token display, read-only scheduler list/show/history, config show,
  mode, setup-token, update, and basic backup create/test are dispatched;
  full-backup collection now captures app secrets and referenced TLS, snapshots
  local SQLite files even with a remote driver, supports requested SSL/data
  content, follows app-path and nested-file symlinks, verifies stored archive
  bytes and SQLite extraction integrity, and uses owner-only project-scoped
  temporary runs; backup-directory probes include path, owner, mode and user.
  Backup scheduling, incremental generation, retention, service ownership,
  root-operated setup recovery and additional token actions remain incomplete.
  Recovery markers now retain restore/credentials scope across startup and token
  rotation; restore verification and credentials-scope web/API recovery are
  mounted, and focused coverage exercises password policy, session revocation,
  audit events, and one-time profile-token disclosure. The router still passes
  the legacy single database handle to both stores, and the command does not yet
  create or replace recovery markers with the required root/TTY confirmation.
  Restore now has configured archive limits, verified full and
  incremental merging, offline CLI authorization and prompts, transactional
  file staging/rollback, scheduled-password validation, target operator-token
  preservation, API and server-rendered restore actions, maintenance entry,
  scheduler stop, and restart handling. Remaining PART 22 gaps: implement
  remote database behavior: keep `app_secrets` on the configured remote
  primary with its encrypted, read-only SQLite mirror refreshed by sync, import
  archive secrets only when the remote table is empty, and seed SQLite data
  only into an empty remote application database; preserve and disclose
  a one-time setup token for primary-admin reauthentication on a new server;
  implement version compatibility warnings and required schema migration;
  HTTP and startup-listener handlers are now tracked, and restore aborts on a
  bounded drain timeout; scheduler and tracked startup writers also stop with
  bounded waits. Make rollback/cleanup failures recoverable; complete restore
  docs and tests against all supported database
  and archive cases. Keep these restore tasks ordered: (1) finish the PART 10
  database ownership split and offline adoption migration; (2) complete remote
  and local database semantics plus app-secret rules; (3) implement new-server
  reauthentication; (4) complete writer drain, rollback, and compatibility
  behavior; (5) align docs and server pages; (6) run all required gates. PGP,
  security, secret, and additional token actions remain incomplete),
  daemon end-to-end verification and the shared-flag contract remain incomplete.
  Unix daemon
  launch reports its child PID and recognizes systemd, OpenRC, SysV, rc.d,
  launchd, runit and s6 supervisors before detaching; container defaults give
  supervised hosts precedence over application-container markers. Manual
  Windows daemon mode warns and stays foreground. Unit tests cover the PID,
  warning and runit/s6 contracts; cross-platform build and end-to-end daemon
  verification remain open. A subprocess test now exercises the Unix daemon
  re-exec marker, child PID report, and parent-reported PID match. Unix host
  PID files now use
  the current executable identity, remove stale entries without deleting a
  replacement, enforce directory modes, and are removed only by their owner;
  lifecycle/status and directory-mode tests pass. A stale or missing Unix PID
  remains informational and cannot change a healthy endpoint's exit code;
  Windows status includes SCM state or a sanitized failure class. Focused tests
  cover both behaviors, and the Windows app test binary cross-compiles. The
  early `server.pid` peek and startup PID check/write ordering now follow the
  pre-load startup flow; focused configuration tests cover the merged PID
  setting. Unix system startup creates and repairs the PID directory at mode
  `0755` under the service UID/GID; focused coverage checks its owner and mode.
  Status health failures return exit `1` without stdout diagnostics; a healthy
  endpoint remains exit `0` when PID inspection fails or Windows SCM reports an
  unknown state. Focused tests cover these cases. Localized `--status` labels,
  update results, and health diagnostics now follow `--lang`, configured language,
  and process locale; regression coverage passes. `--status` now also reports a failed latest
  `update_check` attempt when no successful result has ever been persisted,
  while keeping the displayed result `unknown`; focused coverage passes. Unix
  startup now handles SIGQUIT
  and Linux SIGRTMIN+3 as graceful shutdown signals and ignores SIGHUP for
  automatic config reload; Windows handles os.Interrupt. SIGUSR1 now reopens
  rotated ordinary and audit logs while preserving the audit hash chain, and
  SIGUSR2 writes process status metrics to the log. Health now reports
  `shutting_down` with HTTP 503 before server listeners drain. HTTP shutdown
  now waits up to 30 seconds, force-closes servers if the drain deadline
  expires, and continues cleanup; focused tests cover graceful drain and forced
  close. Metrics and database cleanup are bounded to 5 seconds, log closure to
  2 seconds, and PID removal follows the log phase. Focused tests cover phase
  deadlines; full shutdown sequencing, child-process phase conformance, and
  runtime verification remain incomplete. Windows
  VSA service hosting,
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
  early settings peek. Per-user Windows recovery now finalizes a healthy
  one-shot start and checks the preserved executable's owner without replacing
  its original ACL; regression coverage verifies finalization cleanup and the
  Windows rollback fixture preserves the production ACL shape. Windows service
  rollback now appends the specified completion/failure audit events, writes a
  service-owned result before restart, and sends the update failure notification
  from the restored service. Windows per-user rollback results now persist
  stable audit and notification IDs, and the lifecycle outbox de-duplicates
  retries with matching IDs. Full native Windows readiness, restart, ACL, and
  rollback lifecycle verification remains open.
  Windows service startup now protects config and data private paths with
  service/SYSTEM/Administrators-only ACLs before reading server.yml, and
  repairs existing descendants without following nested symlinks. Descriptor
  and pre-read path-resolution tests are present; native Windows ACL integration
  verification remains open. Root/user startup ordering, audit-log group
  permissions, complete path ownership, and verification remain incomplete.
- [ ] Implement the PART 8 per-request URL resolver: trusted-proxy gating,
  DOMAIN allow-list fallback, Tor/I2P host handling, forwarded host/proto/port/
  prefix precedence, hostname/IP fallback, and unresolved-origin behavior.
  Public page BuildURL now falls back to the spec-required bare request path
  when no origin resolves, without adding `server.baseurl`; with a resolved
  origin it applies the configured base path and resolves forwarded
  host/proto/port and prefix headers only from trusted peers. `/server` now
  redirects through the same request-aware builder, preserving a configured or
  trusted forwarded base path. The standalone
  maintenance renderer now loads the shared theme-icon partial required by
  the public header. Trusted proxy
  hostnames are constrained to `DOMAIN` entries and their inferred wildcard.
  Trusted-proxy scheme headers now accept only `http`/`https` for the proto
  and URL-scheme headers and only `on` for `X-Forwarded-Ssl`, matching PART 8;
  unsupported truthy values cannot force an HTTPS public origin.
  The `/server` and API-root redirects now use the shared builder. Admin-auth
  and password-change gates, trailing-slash normalization, and storage GC
  completion redirects preserve the resolved base path after route dispatch
  strips a configured prefix. Discovery, DPO, account activation, email
  verification, and password-reset URLs now use the shared page builder.
  Cluster node identity now builds its default from the
  startup URL resolver, requires HTTPS, strips any base path, and never uses
  the reference-only `server.fqdn`; OIDC, LDAP handoff, and SAML callback URLs
  now require the request-aware absolute URL builder, with SAML cache entries
  keyed by origin and OAuth unavailable when no safe origin resolves.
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
  Preferences and consent redirects now compare absolute Referer origins with
  the shared resolver, so an untrusted request Host cannot validate itself.
  Public consent forms now include a validated same-site return path, so
  accepting or declining consent returns to the page that displayed the form;
  external, absolute, and traversal paths fall back safely. The auth-review and
  focused browser checks pass with this flow, and the isolated registered-page
  crawl passes. An earlier unfiltered browser E2E run completed on 2026-12-22
  in 1205 seconds. A later full run completed its route and admin-page crawl
  in about 20 minutes, then exposed a race in the WebSocket unread-count
  assertion: the async history refresh could overwrite the live count before
  it was sampled. The assertion now captures the count immediately after the
  WebSocket update. The focused `remaining` phase and the subsequent complete
  browser E2E suite pass. Remaining URL resolver gaps are documented below.
  Forwarded base-path resolution skips malformed trusted headers and tries
  the next header before configured `server.baseurl`; a valid `/` still
  overrides the configured path. Regression coverage checks both fallbacks.
  Contact-form link and Reported URL host validation now uses the shared
  request-aware origin resolver plus configured DOMAIN and served overlay hosts;
  attacker-controlled Host headers cannot authorize links. Focused regression
  tests cover the allow-list and untrusted-host cases. Abuse and DMCA Reported
  URLs now also require a matching active GET route; public image routes check
  that the referenced registry and repository exist and are public before
  accepting the report location.
  Learned-origin storage now persists trusted-proxy schemes for reuse by
  startup URL resolution after restart; learned hosts remain request-time only.
  Startup URL resolution now uses `DOMAIN` or the machine hostname/address
  fallback, and the URL Detection page warns while links use HTTP without a
  configured public origin or trusted HTTPS observation. Both the server-rendered
  form and API now write one `config.updated` audit event with changed key names.
  Learned-origin persistence, trusted-proxy CORS loading, daily retention, and
  admin display are implemented.
  Trusted-proxy observations now use bounded process-local per-host samples and
  are persisted after `min_samples` within `sample_window`; qualified hosts
  reload after restart and join the CORS allow-list only for explicit origin or
  `fqdn`/`remote` policies (`*` remains allow-all). A nullable
  `qualified_at` marker leaves older one-observation rows stored but untrusted
  until they meet the threshold in the current process. The startup
  path emits one warning when no safe origin resolves. DOMAIN hostname
  validation now applies production public-suffix rules and development-only
  exceptions to URL, CORS, redirect, TLS/ACME, contact, and client discovery
  consumers; IP and overlay addresses are rejected as DOMAIN entries.
  `server.public_origin` now uses the same mode-aware hostname rules while
  allowing private and loopback IP literals, and its setting, admin-save, and
  URL-resolution paths share that validation. Trusted proxy resolution also
  honors `Front-End-Https` and `X-Real-Port`, with tests for trusted and
  untrusted peers. Configuration docs and focused
  tests cover the production, development, clearnet, overlay, and local cases.
  URL settings refresh atomically after admin saves and accepted configuration
  reloads. The Cluster Mode URL Detection form and API now persist shared keys
  through revision-checked `srv_config` writes; generated snapshots feed the
  validated reload path. A two-node shared-configuration regression now proves
  that revision-checked public-origin and URL-learning updates reach both
  nodes' generated configs and refresh both URL resolver snapshots. This test
  uses a shared SQLite test database; live remote-database cluster coverage
  remains open.
  Autodiscovery publishes configured
  and qualified learned origins. Passkey registration/authentication now
  obtain the origin from `PublicPages.BuildOrigin`. Registration verification,
  organization invites, organization email verification, password resets,
  and guest-ticket verification now require `PublicPages.BuildAbsoluteURL` and
  use the resolved request origin and base path; focused SMTP-backed tests
  cover registration, organization invites, and organization email
  verification. User and admin profile email changes plus setup verification
  also use the absolute-URL helper; user invites no longer pass a relative URL
  to mail delivery. `NewPublicPages` supports URL-only use without template
  assets. Page URL building no longer falls back to
  `server.public_origin`, which is reserved for links such as direct-admin
  account activation that must not depend on the request. Dual-port HTTP to
  HTTPS redirects now use the shared host resolver, preserving ACME, loopback,
  and overlay exceptions. Untrusted request `Host` values now resolve only
  when they belong to the own-origin set; node self-identity is accepted only
  while both `DOMAIN` and `server.public_origin` are empty. The PWA manifest
  applies the trusted forwarded base path. Own-origin checks now include hosts
  covered by an inferred wildcard from configured and qualified learned
  domains. Cluster bootstrap defaults its node URL to `https://{fqdn}` from
  the startup resolver and does not use `server.public_origin` or the
  reference-only `server.fqdn` as the host. Automated cluster join now uses
  the shared startup URL resolver for its hostname instead of the reference-only
  `server.fqdn`; a regression test covers a stale configured FQDN. Contact API
  `security_url` now uses the request-aware page URL builder. A broader source
  scan classified remaining URL construction in the app, handler, and
  middleware packages: autodiscovery, contact, security, DPO, MCP-help, and
  invite helpers use the shared resolver; redirects use its resolved host while
  forcing HTTPS; local health probes, overlay links, and cluster/node health
  checks follow their separate contracts. CORS's `fqdn` keyword now uses the
  shared `BuildOrigin` resolver in the app and MCP paths, so it follows the
  same trusted-proxy scheme, host, port, and overlay rules as public URLs.
  Middleware tests verify that the resolved origin controls the allow-list and
  credentials. Learned origins now receive credential permission under every
  explicit CORS list, even when `remote` is omitted, matching the additive
  allow-list contract. Security report acknowledgment URLs now require an
  absolute resolved origin; SMTP acknowledgments are skipped and one warning
  is logged when no safe origin is available.
  The URL Detection defaults, YAML loading, validation, and effective-source
  writer are implemented. A config-directory keyed atomic URL settings snapshot
  is initialized at application startup, shared by handlers and middleware,
  and refreshed by both URL Detection save paths. The
  `/server/{admin_path}/url` editor is mounted and saves the settings; AI.md inventories it in the
  required admin-page registry. The latest AI.md removes `PUBLIC_ORIGIN` as an
  environment input; config loading now ignores it. DOMAIN entries now share
  one normalizer across config, URL resolution, TLS/ACME, redirects, contact
  checks, and client autodiscovery; focused normalization and removed-env
  regression coverage is in place. `PublicPages.BuildAbsoluteURL` now implements
  the no-origin failure contract and is used for password-reset and guest-ticket
  verification emails; activation and verification mail helpers reject
  non-absolute or unsupported-scheme links. Focused tests cover unresolved
  origins, configured-host fallback, and allowed HTTP(S) links. MCP help now
  returns root-relative endpoint and alias URLs when no absolute origin
  resolves. Autodiscovery
  lists the request origin, every configured `DOMAIN`, and qualified learned proxy hosts
  in that order with duplicates removed; Tor and I2P requests still omit
  public URLs. Focused response coverage and API/integration documentation
  describe this contract. URL resolver refresh on accepted configuration
  reload is implemented; the external-auth password-policy API now routes
  cluster writes through `srv_config` and refuses local-file fallback.
  External-auth provider updates now persist non-secret metadata in `srv_config`
  and credentials in encrypted `srv_secrets`; focused coverage verifies both
  stores and the no-secret-in-config invariant. Multi-node provider propagation
  integration coverage remains unfinished.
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
  ignore the port; focused first-run and resolver tests pass. PostgreSQL and
  MySQL/MariaDB database-field sockets now use driver-specific Unix transports,
  with focused DSN and malformed-path tests. Complete native-string inputs and
  broader precedence coverage remain unfinished. Password-bearing PostgreSQL
  libpq and SQL Server ADO.NET strings are now recognized as credentials and
  redacted with quoted, spaced, or braced values; focused tests pass. Native
  PostgreSQL and SQL Server strings now parse into their database fields while
  preserving the source string; SQL Server braced values use the driver's ODBC
  parser and its Server host/port form is normalized only for the driver.
  Focused parser, driver, malformed-input, first-load, and secret-persistence
  tests pass, and the configuration guide documents these forms. Broader
  precedence coverage remains unfinished.
  Recognized credential paths, including `server.token`, now bypass the generic
  config-key warning walk without changing the secret loader's values;
  regression coverage passes.
  Cluster startup now seeds an empty shared-config table,
  writes database snapshots to `server.d/cluster.yml`, applies the active
  database snapshot before runtime initialization, polls the shared version
  every five seconds, and reconciles the generated file every five minutes.
  If the shared database is unavailable at startup, the node keeps its last
  generated snapshot and retries initialization in the background instead of
  aborting startup.
  Asset snapshots now write validated `assets.*` content privately and apply
  tombstones. First-node seeding now uses the effective merged runtime
  configuration, excludes node-local settings and provider credentials, and
  keeps an existing database snapshot unchanged; focused coverage passes.
  PostgreSQL, MySQL, and MSSQL first-node initialization now use driver-specific
  advisory locks; SQLite retains its single-instance path. Live-database lock
  integration coverage remains unfinished. The cluster config model now
  accepts atomic multi-key writes with row-revision preconditions, rejects
  node-local and credential values, and increments the global version for
  every successful row. Notification policy API and form writes now use that
  path in Cluster Mode. Canonical `notify.email.*` policy keys now back the
  notification page/API and SMTP page; SMTP passwords use `secrets.yml` or
  encrypted `srv_secrets`. URL Detection, Metrics, compliance-standard, and
  Tracking admin settings now use revision-checked shared-config writes in
  Cluster Mode. External-auth password policy and provider CRUD now write
  revision-checked shared settings; provider credentials are separated into
  encrypted cluster secrets, including SAML key material sealed for its
  secrets-file representation. Backup password form writes now use encrypted
  `srv_secrets` in Cluster Mode; the app restore path and backup
  retention/scheduler settings still need cluster-aware shared-secret/config
  handling. Footer form saves and Help page reset now use the revision-checked
  shared configuration path in Cluster Mode; page reset clears the config
  override and legacy row for privacy and terms. SSL DNS credential API and
  form writes now update encrypted `srv_secrets` as well as local `secrets.yml`.
  Other admin/CLI/API shared-setting
  routes, atomic multi-file asset rollback, and multi-node integration coverage
  remain unfinished. Each node's source reconciler validates a regenerated
  `server.d/cluster.yml` through the reload candidate and publishes accepted
  settings through the router generation.
  Cluster
  `srv_secrets` storage now encrypts, versions and
  audits rows; startup seeds an empty table, join loads the shared snapshot, and
  a five-second poll plus secrets-file watcher propagates edits with atomic
  comment-preserving writes. Admin operator-token rotation now updates the
  node's `secrets.yml` and encrypted `srv_secrets` row in Cluster Mode. Active
  in-process secret reload and other manual key rotations remain unfinished.
  The loader secures or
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
  requirements below remain open. A reload-source preflight now repairs private
  modes when possible, rejects unsafe read-only drop-in targets, malformed YAML
  and wrong mapping/list container types in `server.yml`, `server.d/`, or
  `secrets.yml` without changing configuration contents; invalid scalar values
  remain eligible for lower-layer fallback. A five-second watcher now reconciles
  config files, drop-in changes, secrets and data assets. Accepted snapshots
  switch the HTTP router atomically, refresh the URL resolver and restart only
  changed Tor/I2P child services; rejected parse/container/permission changes
  retain the active router and create a value-free `config.reload_rejected`
  audit event. Reload snapshots retain startup CLI arguments and reapply configuration flags after file
  and environment layers and before validation; focused coverage checks
  `--baseurl` and `--port` precedence. Candidate classification now keeps the
  listener, `server.mode`, database, directory, daemon/PID, and audit-file settings pending
  for restart while retaining reloadable settings such as branding and ACME
  staging; health output reports pending restart keys. The reload path skips
  startup-only directory enforcement, legacy migrations, first-run seeding,
  encryption setup and configuration writes, with regression coverage. Reload
  snapshots and owning-file settings writes now share a per-config-
  directory lock, including setup updates across multiple source files and
  database URL cleanup; a focused regression verifies the reload and writer
  both wait for the same boundary and the final merged snapshot contains the
  updated values. Runtime reconfiguration for logging, notifications,
  scheduler tasks, TLS renewal settings, and cluster-shared configuration/
  secrets remains unfinished.
  Before expanding its runtime hooks, retain the split between reload-safe
  snapshot loading and `LoadFromDir`'s
  startup-only path/security enforcement, legacy migrations, first-run
  seeding, encryption setup, and configuration-file writes; those side effects
  must not recur during a five-second reload poll.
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
  Canonical privacy cookie keys now load, persist, render in admin settings, and
  migrate the prior nested representation with canonical values winning; docs
  and compliance evidence use the current `privacy.*` paths. The generic YAML
  node rewrite still marshals the full document and can drop comments attached
  to removed keys, so it does not yet guarantee byte-for-byte preservation of
  untouched text. Read-only app-secret and DNS credential fallbacks now preserve
  their source files while keeping the database or encrypted in-memory value
  authoritative. Common `server.{section}` migrations and canonical root
  mappings for `log`, `metrics`, `notify`, `page`, `proxy`, `tor`, and `i2p` are
  implemented, and generated metrics tokens now use canonical `mtr_` values and
  `secrets.yml` paths. The full legacy-key table is still incomplete: several
  specialized transforms, alias conflict cases, secret moves, and canonical
  runtime schema paths need coverage; TLS settings and DNS credentials use the
  top-level `ssl.*` paths with startup migration from legacy `server.ssl.*`
  inputs. Unknown scheduler keys must remain in place and produce one warning;
  a config regression now checks preservation and exactly one warning.
  Read-only symlinked drop-ins are now read without changing target contents or
  permissions; writes to supplied settings and legacy migrations are refused
  or kept in memory. Remaining config gaps include required section ordering,
  reload watchers with last-good file retention, and broader precedence
  coverage for conflicting or partially read-only area files.
  Remaining path consumers and security/reload contracts also need completion.
  Logging configuration validation now rejects path-bearing filenames,
  unsupported per-kind formats or levels, missing custom format strings, and
  malformed rotation/retention policies before startup; documented policies
  and unsafe-input cases are covered by focused tests. Custom access logging
  now prefers `log.access.custom`, falls back to `log.custom`, and resolves an
  empty pair to Apache with one configuration warning. Sensitive-field log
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
  SQL Server; libSQL migration verification remains open. `RunMigrations` still
  uses combined `AutoMigrate` passes and interleaved data migrations instead of
  the required create-tables, add-columns, data-migrations, then indexes/views/
  triggers phases. Representative previous-release `users` and
  `server_admins` fixtures now run through current migrations twice and check
  preserved credentials and external identities, plus current columns; the user
  fixture also checks role assignment and its index. The migration carries
  provider sources from legacy `identity_source` columns into current `source`
  fields before enforcing uniqueness. The server-admin fixture also checks
  idempotent admin-session migration, retained session data, and `last_active`
  backfill from `created_at`; `last_active` uses a temporary epoch default for
  populated legacy SQLite tables. The full Docker `make test` gate passes with
  these fixtures. The broader per-table fixtures and
  empty-installation/upgrade startup-order tests remain necessary
  before changing migration order. Permitted SQLite/libSQL table rebuilds also need verified
  pre-migration snapshots: local SQLite `VACUUM INTO` files with seven-day
  cleanup, and libSQL copies named with a UTC timestamp and exact-suffix
  seven-day cleanup. Existing code has no rebuild snapshot or retention path.
  The ownership audit
  also found table-name mismatches against PART 10 (`server_admins` vs
  `admins`, `audit_logs` vs `audit_log`, `backup_records` vs `backups`, a
  separate admin-token table instead of the unified `tokens` table, and
  `ip_allowlist` instead of `security_allowlist`). The allowlist table must
  move during the data-preserving offline adoption.
  AI.md defines `nodes`, `cluster_join_tokens`, and `cluster_state` as shared
  remote-only tables named `srv_nodes`, `srv_cluster_join_tokens`, and
  `srv_cluster_state`. The ownership registry now routes them as remote-only,
  their GORM names use the canonical remote names, and standalone startup skips
  their migrations. Production routing through separate SQLite stores, remote
  table prefixes for all models, and database-mode integration remain open.
  `PasswordHistory` already uses the canonical `password_history` name. A
  duplicate `ExternalAuthTransaction` migration registration has been removed.
  The new ownership inventory assigns `BreachNotification`,
  `SupportAgentProfile`, `GuestSupportTicket`, and `CaptchaChallenge` to their
  spec-defined stores, and fails closed for mixed or unresolved models. A
  canonical local/remote table-name resolver now uses that inventory and
  rejects remote-only SQLite tables and unresolved ownership;
  `DatabaseHandles.ForModel` now selects the registered server/user store and
  applies that canonical table name, with focused tests for local/remote names
  and mixed-owner rejection. Store-scoped transaction entry points now bind
  model and partition transactions to their owning handle; regression tests
  cover local server/user routing, commit, rollback, and the personal/system
  canned-response partitions. Startup, migrations and existing queries do not
  generally use these helpers yet, and no cross-store transaction contract is
  implemented. The production request-statistics collector now resolves its
  server-owned table through the helper; remote startup creates
  srv_request_counters, adopts maximum values from the legacy table, and the
  collector reconciles and dual-writes both names during rolling upgrades.
  Fresh remote migration and collector paths create/use only
  `srv_request_counters`; only an existing legacy `request_counters` table is
  max-merged and dual-read/written during the rolling table migration.
  Regression coverage was added for fresh remote schema and legacy coexistence;
  the focused `src/model` and `src/server/metrics` test packages pass through
  the required gate. The full `make test` gate passed on 2026-12-22, including
  API snapshot and drift checks, lint, vulnerability scan, coverage tests,
  binary builds, and health checks;
  live remote-database and multi-node cluster integration verification remains
  open.
  `InitDatabases` now opens isolated default
  `server.db` and `users.db` handles for SQLite and returns one shared handle
  for a remote backend; it closes partial opens and resolves a configured
  SQLite server URL with `users.db` as its sibling, as AI.md requires; it
  rejects a server URL resolving to the reserved `users.db` filename so the
  two local stores cannot silently share one file. A
  separate SQLite store primitive
  now opens independent WAL writer and query-only reader pools, verifies WAL,
  uses immediate transactions with bounded typed busy retries, recovers after
  callback and commit failures, and checkpoints before closing. The required
  20-reader/20-writer concurrency test and transaction-recovery tests pass.
  Startup still uses the legacy single-handle initializer, the SQLite store is
  not yet wired into production, general runtime table routing and per-store
  migrations are not implemented, and write-wait metrics are not exported.
  SAML assertion replay records now follow the server-wide ownership rule;
  `IncusOperation` is placed in users storage because it is keyed by `user_id`
  and is registered as user-owned privacy data;
  external identities remain in server storage with their explicit privacy
  outbox cleanup, while authored support articles follow their user owner;
  cluster lock and secret-revocation tables have explicit server placements,
  and the separate admin and organization token models record their canonical
  `tokens` adoption destination while remaining unroutable. Current SPEC.md
  places user/org registries and their repositories, tags, manifests, layers,
  blobs, uploads, quotas, and attached scan/signature records in `users.db`,
  while the built-in `library` catalog, global catalog rows, pull-through
  cache, replication, and global ranking aggregates belong in `server.db`.
  `Registry`, `IncusImage`, and `IncusAlias` now have explicit `global` and
  `owned` partitions; `DatabaseHandles.ForRegistryModel` resolves each to the
  server or users handle and the matching `srv_`/`usr_` remote table.
  Repositories, tags, manifests, layers, blobs, uploads, quotas, scan results,
  vulnerabilities, and signature verifications are classified in users
  storage; production migrations and queries still do not use these routes,
  and adoption copies are not implemented.
  `SupportCannedResponse` has scope-based ownership routes: personal rows map
  to `users.db`/`usr_support_canned_responses`, and system rows map to
  `server.db`/`srv_support_canned_responses`. `DatabaseHandles` now resolves
  those partitions explicitly, but production queries and migrations do not
  use the helper yet. `PullStat` is classified in `server.db`/`srv_pull_stats`: SPEC.md
  places global ranking aggregates in the server store and IDEA.md defines
  daily per-resource statistics as their time-series input. Production query
  routing and migration placement remain unfinished. These table splits require adoption
  copies and code/query updates, not only inventory changes. The legacy
  `SAMLServiceProviderKey` database model must be moved to the
  secrets/config sources required by AI.md. Resolve these boundaries and names
  in the data-preserving schema migration. Implementation order: (1) classify every
  model by the AI.md server/user tables and SPEC.md row ownership; (2) define
  separate server/user handles and remote `srv_`/`usr_` naming; (3) route
  migrations, initialization, metrics, secrets, handlers and shutdown through
  the correct handle; (4) implement the one-time, manually run offline adoption
  migration before the first start of the new binary; verify the copy and
  retain the old layout until a later release before removing it; (5) update
  queries and enforce cross-store relationships in application logic; (6) cover
  fresh, upgraded, failure/restart, remote-prefix, auth/session and backup behavior;
  (7) update operator and developer documentation.
  The callsite inventory found auth joins between server sessions and user
  identities, token reveal/rotation transactions spanning sessions and tokens,
  moderation transactions spanning user records and server audit logs, and
  mixed-owner registry reads for user registries versus the server-owned
  `library` catalog; these flows need explicit cross-store designs.
  Concrete production boundaries include `src/handler/identity.go` (identity
  lookup and admin-session creation), `src/handler/admin_tokens.go` (token
  rotation with session-state updates), `src/handler/public_organization_profile.go`
  (organization membership joined to user profiles),
  `src/handler/registry_handlers.go` (registry and organization membership
  reads), and `src/app/app.go` (single-handle startup and handler registration).
  Startup and recovery both pass through `src/app/startup_maintenance.go`, while
  `src/model/migrations.go` still applies the broad migration inventory to one
  handle. These are required integration points for the listed ownership and
  cross-store phases, not evidence that the split is complete.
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
  and fresh local databases are not implemented. Existing-node join tokens are
  now consumed atomically before bootstrap payload construction, as prescribed
  by PART 34; a regression verifies consumption even when payload construction
  fails, and the filtered admin-node join suite passes. Recovery for a consumed
  token after a lost or failed join response,
  first-node remote migration, and the full cluster contract verification
  remain unfinished. Automated join detection and membership checks now avoid
  querying remote-only cluster tables on an unjoined SQLite node; self-
  initialization still requires a shared cluster database.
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
  confirmation routes; registration and invite flows explicitly persist
  inactive state until verification. When verification remains required but no
  origin resolves, registration and user-invite acceptance now return `503`
  before creating an account or consuming an invite and emit the required
  warning; focused coverage verifies the registration and invite contracts.
  Server-admin user 2FA disable now requires fresh password and any
  enrolled second factor, typed username, reason, out-of-band channel and
  support reference, and records the complete reason in its audit event;
  focused coverage exercises denied authentication and successful revocation.
  Activation, verification, and password-reset pages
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
  safe metadata and creates or rotates the dedicated profile token with a
  one-time response. Web and API mutations verify the current password and
  require an enrolled TOTP code or passkey assertion; password alone is
  accepted only when no MFA factor is enrolled. Passkey challenges bind to the
  admin and the session or Bearer-token fingerprint.
  The admin profile API's safe GET and password-change action are also
  implemented; successful API and browser password changes send the configured
  `password_changed` email to the verified account address. Admin profile
  GET/PATCH and browser actions now support username, account email,
  notification email, one-use verification, and password changes.
  Email verification, generic
  password reset, username reminders, reset-token expiry and session/token
  invalidation are implemented. The authenticated password-change page, API
  route, and `/.well-known/change-password` redirect are implemented. Password
  changes and reset responses now honor
  `web.headers.clear_site_data_on_logout` while preserving password changes
  and session/token revocation when the header is disabled. User
  profile GET/PATCH APIs, account settings pages, and separate privacy,
  appearance, and notification pages now persist profile, privacy, appearance,
  and declared notification-event preferences. The `/users` PATCH alias now
  accepts exactly the five account settings fields, returns the same flat
  five-field resource as `/users/settings`, maps unknown fields to `400`,
  invalid values to `422`, and email changes to the required `422` proof-flow
  response; regression coverage verifies each contract. Profile and account settings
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
  listed lifecycle paths remain incomplete. User invite role and configured
  expiration now persist through the admin API/web form and account-creation
  transaction; browser creation redirects before showing the one-time code.
  The full handler package suite passed in Docker on 2026-12-21 with 59.7%
  package coverage; broader route and lifecycle verification remains open.
  External Server Admin first
  login now requires and stores a policy-validated local fallback password,
  while preserving the pre-auth transaction on validation errors; focused
  regression coverage passes. The full handler package suite passed in Docker
  on 2026-12-21 with 59.7% package coverage; broader route and lifecycle
  verification remains open.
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
  it before serving, and refreshes it every 30 seconds. Registered dataset and
  dependency probes are individually cached for up to one minute, serialized
  across concurrent snapshots, and invalidated on callback replacement;
  regressions cover expiry, reload, and concurrent invalid results. It probes
  the database,
  configured Redis, disk write/free space, and scheduler heartbeat; database
  health now probes logical write and read GORM handles separately, each under
  its own two-second deadline. App startup still supplies the same GORM handle
  for both roles, so distinct read/write database ownership is not yet wired.
  Disk probe coverage verifies the 64 MiB threshold, filesystem errors, and
  probe-file cleanup.
  The no-Redis path now probes the in-process rate-limit cache and
  removes its temporary entry; the Redis probe fails when `SET`, `GET`, or
  cleanup `DEL` fails. Rate limiting is
  always mounted and has no `enabled` setting, as required by
  PART 15. An active TLS listener now registers a noncritical certificate check
  that degrades for a missing or expired certificate, with labels in all
  shipped locales. Database and disk failures are unhealthy, while cache and scheduler
  failures are degraded. Dataset and dependency checks now cache probe results
  for at least 60 seconds; replacing a registered check after a data reload
  invalidates that cached result. Core checks remain on the 30-second refresh.
  Cache fallback is reported only while an external
  cache is configured and the rate limiter confirms local counters are serving; a
  successful cache probe ends fallback mode and resets its one-warning-per-
  outage marker. Local sliding-window counters now load from `rate_limits` in
  `server.db` at startup and flush every 30 seconds and on shutdown; a process
  crash can lose at most the unflushed 30-second interval, while multiple
  instances still require the configured external cache for shared counters.
  The server now uses one 30-second hot-counter writer for request metrics and
  rate-limit counters, flushing both in one transaction on schedule and
  shutdown. A regression test proves both writes roll back together and recover
  on the next flush. Token and session `last_used` updates are not yet buffered
  into this writer with the required 60-second write limit; their server/user
  stores cross the AI.md single-transaction boundary, as recorded in
  `~/Projects/github/webappsgo/TODO.SERVER.md`, and await that contract fix.
  Tor and I2P status now comes from their runtime managers; I2P uses
  a separate cached SAM probe and restarts after repeated probe failures. Public
  Tor and I2P hostnames are each suppressed unless their respective `expose`
  setting is enabled, and both HTML copy controls are covered by tests. Health
  HTML now presents the documented feature/check sections and stable core-row
  order; JSON emits ordered core fields, checks, and features. GeoIP reports the
  required `active` value. Cluster mode now reads its primary and public node
  URLs from the shared cluster tables, reports the local role and node count,
  and adds the cached cluster check between scheduler and overlay checks; the
  check and all six localized labels have focused coverage. Single-instance
  responses omit the cluster check, and frontend text now renders the localized
  cluster state, node count, and role. Health HTML and frontend text use the
  signed-in user's validated timezone preference, with server timezone fallback
  and Tor UTC behavior; a focused request test covers it. Organization
  configuration now has an independent `org.enabled` flag and creation mode; health reports organizations
  enabled only when both organization and multi-user settings are enabled.
  Disabling either setting now omits organization pages, API routes, OpenAPI
  operations, and GraphQL fields; the shared vanity route also stops resolving
  organizations.
  Runtime maintenance state now appears in the regular cached health snapshot,
  including its safe reason/message, UTC start time, and explicit retry state;
  shutdown state keeps precedence. GeoIP and enabled blocklists now register
  probes with the runtime registry when managers load or change, missing
  managers publish degraded probes, and cached health refreshes iterate the
  ordered registry. TLS certificate health registers as a noncritical
  dependency when HTTPS is active. A pending restart now changes an otherwise
  healthy snapshot to `restart_required` while preserving higher-priority
  degraded, unhealthy, maintenance, and shutdown states. Remaining gaps include
  a cluster health manager (health currently queries cluster rows directly),
  config-restart manager integration, separate read/write database probes, and
  broader dataset/dependency coverage. Health reports safe `config_conflict`
  and `config_migration_failed` reasons without exposing setting names or raw
  errors; both labels and the health reason heading follow the PART 13 locale
  keys in all six catalogs. Support attachments register a noncritical scanner
  check only while enabled; missing `clamscan` reports `degraded`, and its key
  has labels in all six locales. Focused runtime and locale-parity tests pass.
  Blocklist health keys now normalize IDs
  to snake_case, and configuration rejects IDs that would collide after that
  normalization. Request counts persist in the database with 30-second and shutdown
  flushes, restore on startup, retain rolling hourly buckets, exclude health/
  metrics scrapes, count in-flight requests, and report configured mode. The
  health statistics collector now provides ordered, validated project-counter
  registration; health HTML, text, JSON, the admin overview, and admin
  statistics render the fixed core followed by the same cached counters.
  Registries and repositories are refreshed every 60 seconds; user and
  organization counters are registered only when their features are enabled,
  and support-ticket counts only when support is enabled. Counter labels are
  translated in all six locales. Broader dataset/dependency checks and
  additional feature counters still remain open. Cluster health now requires a
  local heartbeat newer than 90 seconds and reports degraded when any peer is
  not healthy. Enabled blocklist sources remain visible as degraded when their
  manager fails to initialize. Read-only OCI storage availability now registers
  as a critical dependency probe and participates in cached health refreshes;
  its label is translated in all six locales. Storage integration coverage and
  broader dependency checks remain open.
- [ ] Finish the AI.md sitemap contract: image entries currently use the
  configured OpenGraph image, but each page's actual images still need to be
  included; include every eligible public resource while excluding
  robots-denied paths. Sitemap and feeds now return `503` with one safe warning
  when no origin resolves, and `robots.txt` omits its sitemap line. The sitemap
  emits an index above 50,000 URLs, serves numeric
  child files through the route registry, limits each child to 50,000 URLs,
  and returns `404` for children when unsplit or out of range. Configurable
  `seo.sitemap.max_urls`, numeric child files, and per-child URL limits are
  implemented. Route and public image URLs now follow the configured robots
  rules, with the most specific matching rule winning and `Allow` winning a
  tie. Sitemap resource counts and pagination now apply those same robots
  rules before splitting, so a denied resource cannot create an empty
  advertised child; regression coverage verifies filtered resources and
  out-of-range children. Public active user profiles and public, active
  organization profiles are now included at their explicit profile routes;
  coverage verifies that private and inactive profiles are excluded. When
  image entries are enabled, user and organization profile avatars accompany
  the configured OpenGraph image. Full split-size boundary coverage remains
  open. Empty Atom feeds use the generation timestamp; empty RSS feeds omit
  `lastBuildDate`.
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
  CSRF-protected form, and Bearer GET/PATCH API using the canonical seven
  `notify.email.*` settings. The direct SMTP send paths now apply the AI.md
  certificate-verification exception only when the configured relay host is a
  private IP literal; focused tests cover the listed private and public ranges.
  All email senders now share one RFC 5322/MIME composer with encoded display
  names and subjects, Date and unique Message-ID headers, `Auto-Submitted`,
  multipart plain-text-first bodies, quoted-printable transfer encoding,
  CRLF header rejection, and folded headers. Focused tests cover header
  parsing, non-ASCII round trips, unique IDs, line limits, injection rejection,
  and non-empty plain text. SMTP send and test-delivery paths share TLS mode
  setup: `auto` uses implicit
  TLS only on port 465, upgrades other ports when STARTTLS is offered, and
  refuses authentication unless TLS is active; explicit `starttls` fails when
  the relay does not advertise the upgrade. Startup and settings changes now
  handshake-test the configured endpoint or try the ordered local SMTP
  candidates, keep the first reachable endpoint in memory, and expose runtime
  availability without persisting detected values. All send paths require that
  runtime availability, and focused tests cover endpoint order, SMTP handshakes,
  TLS policy, unavailable transport, and invalid port fallback. Configuration
  documentation now describes detection and runtime availability. The admin
  test endpoint retains PART 16's queued response contract; the conflicting
  PART 18 sentence is recorded in the sibling `TODO.SERVER.md`.
  The template inventory now includes PART 18's `user_activation`,
  `password_reset_admin`, and `database_recovered` defaults. Admin-created
  activation mail renders the live custom/default template with the recipient,
  FQDN, one-use link, and 24-hour expiry. Focused coverage verifies rendering
  and SMTP gating. The template validator now enforces global and
  per-template variable allowlists; embedded defaults use the PART 18 variable
  names and required breach fields, and tests validate and render every
  default without unresolved placeholders.
  Email verification and regular and admin-requested password resets now use
  their configurable templates with the recipient, FQDN, absolute link, expiry,
  and reset request IP/timestamp where required. Welcome mail follows the
  `events_welcome` setting and is sent after registration, invite acceptance,
  activation, or email verification makes the account usable. Initial server
  setup now sends the canonical `admin_welcome` template when SMTP and
  `events_welcome` are enabled. The full test gate passes for these changes.
  Successful user and server-admin TOTP enable/disable actions in the API and
  security pages, plus initial admin TOTP setup, now send `2fa_enabled` or
  `2fa_disabled` to the verified account email when the security-email policy
  and SMTP are available; tests cover delivery, method, and peer IP for user
  and admin API flows. Direct admin password changes in both API and browser flows send
  `password_changed` to the verified account email.
  Other account email flows still bypass the embedded templates or are not
  sent; convert them to the shared renderer with AI.md variables and implement
  configured event email delivery. The username reminder has no defined
  template contract; see the sibling `TODO.SERVER.md`. Policy-gated email
  delivery for backup, SSL expiry and renewal, security alerts, and update
  availability remains unimplemented. The security cleanup task now
  permanently removes user/admin notification rows older than
  `notify.retention_days`.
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
  token after current-password and required second-factor verification. Admin
  recovery-key regeneration supports TOTP, passkey-only, and password-only
  accounts using the factor rules in AI.md. The shared
  login now establishes browser sessions for users,
  server admins, and post-setup operator-token authentication. Its page uses
  the shared public shell, translated fields/errors, active login navigation,
  and CSRF-protected no-JavaScript forms. The user
  profile and both user/admin TOTP security pages are implemented. User token
  issuance/reveal/rotation/revocation now has a page and API; the token page
  uses the shared public shell, translated content and locale-aware timestamps
  in the account timezone (UTC on Tor). Admin invite/reset
  flows and other admin profile/security actions remain incomplete. Encrypted
  invite view cookies now identify the creator, invite, and kind; missing
  in-memory reveal state revokes and audits the undelivered invite. Persist a
  consumed marker so a stale cookie after restart cannot revoke an invite that
  was already disclosed.
  The About page uses built-in localized project facts, an optional tagline,
  and the operator's sanitized content extension; `branding.description` is
  used in page metadata while the AI.md sourcing conflict is tracked in the
  sibling `TODO.SERVER.md`. Its default description now names the replacement
  products, Incus alternative, API implementations, and single-binary SSR/TUI
  delivery model in all six locales, with a rendered-page regression test.
  The privacy page now renders configured storage,
  sharing, retention and third-party data, consent controls, CCPA state, and
  contact details; access/correction rights are explicit, the contact fallback
  is DPO-only to `/server/security`, and the cookie-preference anchor is unique.
  Its built-in disclosure now covers casreg account, registry, image, scan,
  support, and request-log data without unsupported generic storage or periodic
  audit claims.
  Terms use the United States default and `branding.content.terms`. Help links
  directly to Swagger and GraphQL and only displays overlay instructions when
  the configured overlay is exposed and its runtime reports a healthy address.
  The built-in
  public security overview, disclosure policy, acknowledgments and researcher
  status pages now use dedicated route templates; built-in policy defaults are
  localized and filled with request-derived `{app_name}` and `{fqdn}` values,
  and the overview links the configured PGP key when available. The route
  split and registered-page coverage passed the primary test gate.
  Hardcoded security-contact/disclosure labels and human-facing handler errors
  remain untranslated, and researcher status notifications persist English
  instead of the submission locale.
  Locale switching across all six locales remains untested. Admin
  Overview, Email, Info, SSL/TLS, Scheduler, Users, Organizations, Registries,
  Statistics, URL Detection, security disclosure policy, and account preferences
  now use the shared admin layout with breadcrumbs inside the page header;
  their visible labels and page status/error messages are translated across all
  six catalogs. Spanish URL Detection and French security-policy render tests
  pass. The public homepage search now sits in the lead component with the
  required no-card markup, and discovery sections use the shared homepage
  structure. The homepage, public search results, and image detail pages now
  use dedicated route templates and the shared public shell; search remains a
  server-rendered GET form with query-preserving pagination and image details
  retain their breadcrumb and metadata. The E2E assertion checks the
  lead search control instead of the removed heading. Focused public-page
  renders and `TestRegisteredPageTemplatesConformToSharedShell` pass. Other
  server page families and their full AI.md contracts remain unfinished.
  Login and user token management use the shared public layout. `/server/about`
  now has its own route template and project-specific branding, description,
  feature list and official source/documentation links, including localized
  OCI/Docker and Incus coverage. Home, search, image details, privacy, terms,
  help, MCP help, security, security report status, security thanks, the
  disclosure policy, GraphQL docs and Swagger docs also use dedicated route
  templates; `public.tmpl` now contains only the shared error-page branch.
  User profiles and organization profiles use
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
  the second-factor page now renders language and RTL metadata. Page-family
  translation coverage remains open. A shared `src/common/i18n`
  registry, six embedded locale catalogs, placeholder/plural/key validation,
  request language resolution, and template translation helpers now exist.
  Tests now check literal translation keys used by templates and server
  handlers against English; missing lookups fall back to English, log once
  when English also lacks the key, and return no key-shaped text.
  Browser strings are rendered into HTML or the corresponding `data-*`
  attributes; locale catalogs are not exposed over HTTP. Locale-specific date,
  time, datetime, AM/PM, and
  digit patterns are present for all six locales; token-page timestamps use
  those patterns with the account timezone and Tor's UTC rule. Project-wide
  timestamp/number formatting remains incomplete. Shared public/admin shells
  translate their navigation and accessibility labels, display the active language link, and
  use catalog-backed error messages in JSON responses. The preference and
  second-factor/activation/consent templates use the catalog, and the guest
  language selector can return to automatic detection. Application-wide
  translation, CLI/agent integration, all page/API/email/OpenAPI/GraphQL
  strings, detailed error messages, and locale rendering coverage remain
  unfinished. Public user and organization profiles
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
  image-alt, form-label/CSRF (with the explicit setup-token-entry exception),
  table, same-origin link response, install-wording, and 320px overflow checks to linked public and authenticated admin pages with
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
  researcher-visible status notification are implemented. Thanks management now
  edits the single public credit string and visibility, matching `security_thanks`;
  the redundant handle column is no longer used. PGP-backed encryption and
  notifications, retention, complete status lifecycle, full antispam
  content/link/strike behavior, and contact API error descriptor parity remain
  incomplete. The shared admin disclosure policy editor, public Markdown
  rendering, config persistence, audit event, and admin API are now mounted;
  acknowledgments and keypair pages/actions are present. Key metadata now uses
  AI.md's singleton `security_pgp_key_metadata` schema, replaces the row on
  generate/import/rotation, retains it as revoked on deletion, and adopts
  metadata from an existing public key at startup. The key lifecycle still
  needs the full sensitive-action authorization, durable per-actor attempt
  limits, crash-safe file staging and recovery, cluster synchronization, and
  backup/restore integration required by AI.md.
  Administrator appearance
  preferences now have a PageRegistry entry and IDEA.md route rows. The GraphQL API is now
  mounted at its versioned and unversioned aliases. GraphiQL and Swagger now
  use dedicated route templates, retain their interactive views and text
  fallbacks, and use the shared public shell with locally vendored assets. The
  public
  schema now includes filtered image search and safe repository
  metadata/tag reads. A code-generated SDL snapshot is compared by build/test
  targets, oversized POST bodies return 413, GraphiQL maps its palette for
  dark, light, and automatic themes, and REST-backed GraphQL failures preserve
  the REST error code and HTTP status in `extensions`. Translated descriptions,
  every REST read's resolver and typed result remain incomplete. Snapshot checks
  run from Make, Docker image builds, and Go jobs across GitHub, Gitea, Forgejo,
  GitLab, and Jenkins; real provider CI still needs a post-push run. Server-admin
  token first-issue browser flow and passkeys remain incomplete; user token and active-session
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
  production lifecycle and rotation edge-case verification, and remote
  Loki/syslog delivery. The `GET`/`PATCH
  /api/{api_version}/server/{admin_path}/logs/settings` API and its
  `POST /server/{admin_path}/logs/settings` page form now share validation,
  persistence, configuration updates, and changed-key audit handling. The
  `POST /api/{api_version}/server/{admin_path}/logs/test-format`, the generated
  Fail2ban API/page/download handlers and page metadata now exist, and focused
  handler tests pass. Full route-drift and browser verification remain open.
  The filtered log export now supports UTC bounds, case-sensitive substring
  matching, a 100,000-entry limit, text/CEF/NDJSON output, a 100 MiB cap, and
  `log.exported` audit records; focused tests pass. Its full route-drift and
  browser coverage remains open. The format-test API and no-JavaScript page form
  now render fixed samples through the runtime formatters and validate all
  documented access variables; focused tests cover both paths and no-write
  behavior. Full route-drift, page, and browser coverage for logs settings,
  exports, Fail2ban and format preview remains incomplete.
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

- [ ] Migrate enrolled TOTP credentials safely to a SHA-256-based RFC 6238
  algorithm before removing the legacy SHA-1 behavior. New enrollments now use
  SHA-256 and persist the algorithm in the TOTP credential and pending
  enrollment; unsupported algorithms fail closed. Existing rows default to
  SHA-1 so installed authenticators continue to work. Authenticated users can
  now start replacement enrollment by proving the active TOTP code; the old
  factor stays active through verification and is replaced only after recovery
  keys are acknowledged. The browser forms and identity API carry the current
  factor proof, and model and handler regressions cover the transition and
  recovery-key replacement. The focused package tests and `golangci-lint` checks
  pass. The remaining work is startup/backfill and a
  user-safe migration or re-enrollment policy, plus reconciliation of the
  `totp_secrets` canonical DDL, which currently has no algorithm column. Do not
  remove legacy SHA-1 validation until existing credentials migrate without
  lockout. Gravatar now uses the current AI.md-required SHA-256 email
  hash for rendered pages and profile API URLs.

- [ ] Implement the current PART 9 HTTP retry and PART 11 response-time
  contracts. The CLI's configured retry count and delay now drive bounded
  retries for its idempotent API requests, with the exact network/HTTP status
  set, parsed `Retry-After`, capped exponential jitter and overall deadline
  handling. The shared configured policy now covers outbound CLI HTTP calls,
  including discovery, token validation, setup, TUI, update, OCI, and Incus.
  Server release metadata, checksum, binary, GeoIP, and blocklist GETs now use
  the bounded shared retry helper; a regression covers a `503` followed by a
  successful checksum response. The retry audit of remaining direct outbound
  GETs found OIDC discovery and JWKS as gaps. They now use the bounded shared
  retry helper while retaining the 10-second request deadline; a regression
  covers a transient `503` followed by success. The inventory found remaining
  direct clients only on local health/readiness and operator status probes;
  other network GETs use the shared helpers.
  Retries and cluster failover are limited to GET, HEAD, PUT, and DELETE;
  replayable request bodies are reconstructed for each attempt. Non-idempotent
  POSTs retry only on retryable DNS, connection-refused, or known TLS-handshake
  failures before request headers can be written; response statuses, timeouts,
  resets after transmission, and other ambiguous failures are not replayed.
  Focused tests cover pre-send refusal, post-header reset, and ambiguous timeout.
  One-row success/failure writes remain open. Alternating-request latency
  coverage now exercises 200 valid, 200 wrong-password, and 200 unknown-account
  API logins, plus 200 valid and 200 invalid bearer-token checks. Each outcome's
  median must reach 100 ms and same-endpoint medians must differ by at most
  25 ms; both gated tests pass.
  Covered authentication and account-existence endpoints also need the fixed
  100 ms response floor and the prescribed success/failure write shape.
  Unknown identifiers and inactive or locked accounts now perform the same
  Argon2id password verification using a fixed dummy hash where no account
  exists. Audit every applicable call path and add timing and retry regression
  coverage before marking this complete. The login handler now buffers POST
  responses and releases them only after the fixed 100 ms floor, skipping
  rate-limited responses; focused tests cover both cases. Registration,
  email-verification API POSTs, and the email-verification page's GET, HEAD,
  and POST paths use the same floor. Invite acceptance page GET, HEAD, and POST
  paths, the separate API login, account activation API/page, and public
  user/server invite validation APIs now use the floor. Organization invite
  acceptance API/page, browser registration, recovery-key verification, and
  passkey login challenge/verify and TOTP verification handlers also use it.
  Token refresh and the public bearer token check now use it too. OIDC browser
  callback/API exchange, LDAP authentication/API exchange/browser login, and
  SAML API exchange and external identity username completion also use it.
  SAML assertion-consumer POSTs now use the same floor, with a regression for
  the missing-provider outcome. Restricted password-change pages/API methods
  and SAML logout callbacks now use the floor, with missing-session and
  disabled-provider regressions. Password-reset and username-reminder pages
  and APIs retain their stricter 500 ms recovery floor. Organization email token
  verification now pads GET, HEAD, and POST responses to the same 100 ms floor;
  a replayed-token regression checks the not-found path. User deletion-status
  capability POSTs also use the 100 ms floor, with invalid-capability timing
  covered by the existing no-leak regression.
  Password-change-required routes and SAML logout callbacks also now use the
  floor. Notification WebSocket connection attempts now show the shared
  localized reconnecting indicator until the socket opens; the browser E2E
  suite verifies the disconnect and recovery states. Login and recovery-key
  handlers now create request-local GORM sessions instead of reassigning the
  closure-captured database handle; concurrent malformed-request regressions
  pass under the Go race detector. Remaining work is the
  comparable one-row success/failure write shape and a final route inventory
  for any other covered endpoint. The admin landing and first-run setup pages,
  setup-token API, recovery, TOTP and setup action routes now apply the floor
  to GET, HEAD and POST requests; regressions cover all three methods. Mounted
  admin and user passkey, TOTP, recovery-key and reauthentication routes now
  apply the floor across GET, HEAD, POST, PATCH and DELETE; the wrapper test
  covers every supported method and router-level setup tests cover invalid
  bearer responses. The broader route inventory remains open.
  The mounted setup status and verification endpoints also have an invalid-
  bearer timing regression. The rest of the covered-route inventory remains
  open. The user password-change API now pads current-password success and
  failure outcomes to the shared 100 ms floor; focused handler coverage checks
  both paths. OIDC/SAML provider-start, SAML metadata, and SAML API logout now
  pad provider-dependent missing-resource responses to the same floor; a
  focused route regression covers each unavailable-provider response.
  Server-side idempotent GETs in
  `fetchGitHubReleases`, `GeoIPManager.updateOne`, and
  `BlocklistManager.fetch` now use the shared bounded retry policy, including
  `Retry-After`, jitter, and request-context deadlines. Server update checksum
  and binary downloads also retry transient failures; regressions cover both
  download paths, including checksum verification after binary retry. Retry exhaustion
  returns the final network error instead of a nil response with no error;
  regressions cover retry success and exhaustion.
  SAML IdP metadata, security-report researcher-key, public-IP discovery, and
  tracking-validation GETs now use the same bounded policy; public-IP lookups
  also have a ten-second total request deadline. Cluster identity and public
  health GETs now use the same policy. Cluster join, CAPTCHA verification, and
  OpenPGP upload POSTs use the helper's definite pre-send-only retry behavior.
  A focused transport regression verifies retry after `503`. Remaining direct
  HTTP calls are local self-health/readiness and operator status probes.

- [ ] Complete organization notices. Event hooks now cover member joins,
  removals and departures, role changes, and token creation, revocation, and
  rotation. They honor event preferences, select the owner or verified
  organization address with owner fallback, store user inbox notices, and send
  email only when SMTP is enabled. The organization profile now renders up to
  20 current manager notices when SMTP is unavailable; the test verifies
  owner/admin visibility and excludes member, cross-organization, and unrelated
  notices. The handler and app package checks pass. Remaining work: implement the
  OFF-by-default weekly activity digest, add notices for suspicious activity,
  and verify all event paths and recipient/preference cases. Organization
  settings changes, notification email changes, and ownership transfers now
  create preference-independent warning notices for owners and admins; SMTP
  sends use the configured owner/verified organization recipient. Billing
  notices remain disabled because IDEA.md does not define organization billing.
  The OFF-by-default weekly activity summary now runs as a global scheduler
  task, counts organization audit events from the preceding seven days, and
  stores a unique organization/period record with manager notices in one
  transaction. SMTP delivery uses the existing verified-address/owner fallback.
  Focused coverage verifies default-off behavior and duplicate-run suppression.
  Organization notice email success and failure now produce safe delivery logs
  with organization IDs and no recipient addresses; database notice failures
  are reported too. Focused coverage verifies an SMTP failure is logged without
  exposing the owner's email.

- [ ] Enforce the current external identity uniqueness and trusted proxy
  contracts. Admin and user models now represent external IDs as nullable
  values; the idempotent index migration converts empty local IDs to NULL,
  replaces a same-named non-unique index when pairs are unambiguous, and leaves
  duplicate pairs for generic sign-in rejection. External sync now rejects
  ambiguous pairs, and provider group removal disables but retains the admin,
  revokes all its sessions and API tokens, audits `admin.demoted`, then follows
  the existing-user or first-login flow; matching groups can re-enable the
  retained row. The migration now handles canonical `admins` and the current
  `server_admins` table, with focused coverage for the latter. Canonical admin
  table adoption and uniqueness after the PART 10 ownership migration remain
  incomplete. `proxy.trusted` config,
  settings form, and API now share IP/CIDR
  parsing that rejects DNS names; the form submits the required
  `proxy.trusted` and `proxy.ip_header` fields, while the API retains its
  documented `trusted_proxies.additional` and `client_ip_header` shape.
  `security.allowlist` now accepts normalized CIDR objects and compatible bare
  strings, skips invalid entries with a warning, marks requests before IP
  security enforcement, bypasses IP blocks, blocklists, rate limits, GeoIP and
  login lockout counters without bypassing authentication, and merges read-only
  config entries into the admin page/API. The canonical table and audit event
  names now match PART 12. Tor requests now bypass clearnet IP blocks, login
  breach counting, and blocklists so the loopback address shared by Tor clients
  cannot trigger or inherit a clearnet block; account-level authentication
  controls still run. Offline adoption of legacy `ip_allowlist` data remains
  incomplete. Keep this item open for the external identity schema and
  migration, demotion transitions, full proxy verification, and remaining
  IP-block behavior.

- [ ] Complete PART 12 account lockout and automatic IP-block escalation.
  Rolling account lockout windows now record failures for password login, API
  login, Docker Basic Auth, and second-factor completion for user and admin
  accounts. The configured 5/15m soft, 10/1h hard, and 15/24h permanent
  thresholds are covered by regression tests; permanent locks persist until an
  admin unlock or password reset. Authentication-surface inventory and
  allowlist behavior still need full verification. The browser login now has
  regressions for allowlisted locked user and admin accounts, proving trusted
  requests do not add failure counters and can authenticate with valid
  credentials.
  The request middleware selects inventoried login endpoints, counts 401, 403
  and 429 failures, and records a failed attempt only after the outcome is known;
  successful outcomes no longer insert and then delete a temporary attempt row.
  The middleware applies the fixed 10-in-5-minute brute-force threshold,
  creates automatic IP blocks with
  1h/4h/24h/7d escalation, and emits breach/action audits plus an admin alert.
  A 429 path now records a tracked credential failure immediately before the
  rate limiter writes its response; once-only request state prevents the outer
  detector from recording the same attempt again. Coverage checks the database
  count at the point the 429 is written.
  Basic-auth breach tracking is limited to OCI `/v2` requests so unrelated
  HTTP Basic credentials cannot inflate registry login detection; route-scope
  regressions cover registry and non-registry requests.
  Credential stuffing detection counts 50 distinct targets in 10 minutes and
  alerts without creating an IP block, matching the specified rate-limit action.
  Allowlisted requests bypass these detector records and still reach normal
  authentication. Seven-day attempt retention runs with security cleanup.
  Threshold checks now trigger at or above 10 brute-force attempts and 50
  distinct credential-stuffing targets, so concurrent count jumps cannot skip
  detection; model regressions cover already-exceeded thresholds. Focused model
  and middleware tests pass. A status matrix covers recorded 401/403/429
  outcomes and excludes malformed 400 and server-error 500 responses. The full
  authentication endpoint inventory, non-browser allowlist behavior, and
  cross-database concurrency coverage remain incomplete. Same-IP breach
  evaluation now locks a
  durable per-IP row before counting attempts and creating/escalating blocks;
  cleanup removes rows after seven days without activity. Focused model tests
  cover lock-row migration/reuse and cleanup, and the server-store ownership
  inventory now includes the table. Escalation now applies the
  4-hour and 24-hour steps only
  to repeat offenses within 24 hours; the 7-day step still applies from the
  fourth offense within seven days. A regression verifies that a second offense
  outside 24 hours retains the configured first duration. A singleton server
  database row now serializes the global cross-IP stuffing count before each
  failed-attempt insert, with a concurrent 50-target regression; PostgreSQL and
  MySQL multi-connection integration coverage remains open.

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
  the busy/reset states. Button width preservation now writes and clears the
  documented `--btn-hold-width` custom property, which the stylesheet reads;
  the CSS-variable contract test follows AI.md's generic token categories.
  Browser and Incus suites now run only through their
  standalone scripts, as PART 29 requires; an earlier `./tests/e2e.sh` run
  passed all three browser tiers. The latest full browser E2E suite now passes.
  The no-JavaScript login/logout test waits for
  the login form after redirects
  instead of racing the previous page's heading. All 250 rendered template
  submit controls now have translated loading text: shared actions use
  `common.loading_submit`, while announcement dismissal has a context-specific
  translation in all six locales; an embedded-asset test enforces the control
  contract. The Tor and I2P admin settings forms re-render invalid boolean
  submissions with HTTP 400 and accessible field-linked inline errors; an
  authenticated server-rendered regression test covers both Tor and I2P paths.
  The shared no-JavaScript flash regression now also covers a failed POST,
  including the one-use error cookie and translated failure message.

- [ ] Finish PART 16's installable/offline PWA contract. Added a generated
  manifest and build-stamped worker, platform icons and splash screens,
  a base-path-aware manifest with PWA/shortcut launch sources, orientation,
  and categories, install/update controls, translated offline fallback text, public-page
  variant checks, and operator docs. The Help page now owns the only install
  card, with translated static browser-family steps and one initially hidden
  `beforeinstallprompt`-gated action; browser detection, iOS dialogs, and global
  install controls are removed. Focused tests cover localization and placement.
  Browser E2E now verifies secure-context
  worker installation, manifest requirements, service-worker control and an
  offline navigation fallback, offline/reconnected indicators, 50 MiB quota
  trimming and stale-entry expiry; build-stamp cookies are tested for clearnet,
  Tor, and I2P semantics. A browser regression now verifies the accepted-update
  `SKIP_WAITING` message and `controllerchange` reload path. Worker registration
  disables HTTP cache reuse and checks for a new worker on load, tab visibility,
  reconnection, and hourly while open; an already waiting worker activates on
  page load, and `/sw.js` always returns the current body with
  `Cache-Control: no-cache` and a build-stamp ETag, including conditional
  requests. Registration now
  runs only in an installed app or an explicitly required worker page; ordinary
  tabs unregister leftovers and remove `casreg-` caches. Browser coverage
  simulates installed display mode and verifies leftover-worker removal. A
  focused installed-app browser test now verifies worker control, a 10-second
  network outage, and recovery without a reload. A browser test now serves a
  previous-stamp worker, waits for its cache and the current worker to reach the
  waiting state, then checks current HTML and app.js stamps plus stale-cache
  cleanup over two page loads. The focused E2E subtest passes; full browser E2E
  and server-restart backoff verification remain open.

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
  canonical `scheduler.{id}.*` settings and legacy `server.schedule.{id}`
  migration now use the PART 5 paths; unknown or malformed legacy schedules
  are backed up and warned about. Timezone, catch-up/retry, shutdown, task
  locality, history, notification,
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
  state, credential redaction and validation, and issuance status. The ACME
  runtime now adopts DNS credentials after config reloads and SSL admin writes
  through a synchronized private snapshot. Persistent renewal attempt/error
  status, scheduler-failure event delivery, and full issuance/renewal lifecycle
  coverage remain.
  Cluster Mode regressions now verify that DNS credentials saved through both
  the SSL form and write-only API are synchronized as encrypted shared secrets
  without exposing the submitted values.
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
  and user/active-user/active-token business gauges. HTTP method labels are
  bounded to the seven documented methods plus `OTHER`; regression coverage
  verifies extension methods cannot create new series. A Grafana 12 importable
  dashboard now includes datasource templating and HTTP/database/cache/
  scheduler/system/business panels. Cache hit/miss/eviction/size metrics cover
  in-memory rate-limit buckets; Redis rate-limit size/evictions and any other
  application cache remain uninstrumented. SQLite busy/write-wait metrics and
  the Loki delivery manager remain unfinished. The in-memory per-client limiter now caps state
  at 10,000 buckets, evicts least-recently-used entries, and expires buckets
  after their configured window. Linux systemd and OpenRC install/control paths
  now pass isolated install, lifecycle, reboot, disable, and confirmed-uninstall
  checks; other operating systems and init managers remain unsupported.
  The standalone Incus suite passes after the final resource-limit and
  exec-helper updates, including Debian systemd and Alpine OpenRC lifecycles.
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
  The browser E2E suite has focused passing checks for SSR/setup,
  no-JavaScript search and login, and PWA offline navigation. Its previous
  full-browser route crawl stopped at the one-use status link; the crawl now
  skips that link after first use and handles expected guest login redirects.
  The latest full run reached `/server/administration/moderation/users` and
  failed because a long username link in a card heading overflowed at 320 px
  with 200% text. Card `h3` headings and their links now wrap anywhere; the
  focused `E2E_BROWSER_PHASE=admin-pages E2E_BROWSER_PAGE=/server/administration/moderation/users`
  browser run passes. The next full run passed that case and failed on the
  moderation-user detail page because its back link was below the 44 px mobile
  target; moderation user and organization back links now use the shared
  tap-target style. The focused user-detail rerun passes. The following full
  run passed that page and failed on `/server/administration/metrics`: five
  native checkboxes missed the 44 px mobile target, and the raw-key checker
  incorrectly treated documented code values as visible translation keys.
  The form now uses the shared custom checkbox, and the checker excludes
  `<code>` content as PART 16 requires; the focused metrics-page browser run
  passes. The latest full run passed metrics and failed on
  `/server/administration/url` because its checkboxes and text/number/URL inputs
  missed the 44 px target. The page now uses the shared checkbox and input
  components, and its focused browser run passes. The latest full run passed URL
  detection and failed on `/server/administration/logs`: log-type links were
  below the mobile target size and four native checkboxes were 13×13 px. The
  links now use the shared tap-target style, the checkboxes use the shared
  custom component, and the focused logs-page browser run passes. The next
  full run passed logs and stopped on `/server/administration/fail2ban` because
  long file and install paths overflowed the viewport; Fail2ban now renders
  those values in wrapped code elements with translated labels. Its download
  links also missed the 44 px mobile target, so they now use the shared
  tap-target style. The focused Fail2ban browser rerun passes. The next full
  run passed Fail2ban but failed on the audit page when an event identifier
  appeared as raw text; audit event identifiers now render as wrapped code
  data, with a handler regression test for that rendering. The same run logged
  expected redirects for owner-only routes during the administrator identity
  crawl; those routes are checked separately by the fixture-owner sweep. A
  focused audit-page rerun found the filter form overflowed at 200% text zoom
  and a 1024 px viewport; its query, fields and actions now wrap to available
  width. The audit parser also stopped repeating its event field as structured
  metadata. The focused audit page and handler regression tests pass, the full
  `src/handler` package test passes, and `golangci-lint run ./src/handler`
  reports zero issues. An earlier unfiltered standalone `tests/e2e.sh` run
  passed, including its PWA recovery and offline-navigation checks.
  `E2E_BROWSER_PHASE=owner-pages` now passes its owner-page
  layout sweep and verifies session-revoke popover anchoring, the no-anchor
  fallback, Escape and outside dismissal, and focus restoration. The complete
  registered-page theme and responsive layout crawl now passes, including the
  GraphiQL and Swagger pages at 320 px. The complete browser suite now passes;
  the remaining container integration contracts need broader verification.
  The focused branding page rerun also passes after admin main content paragraphs
  gained `overflow-wrap: anywhere`; long settings descriptions no longer widen
  the page at 320 px.
  The browser tier also verifies
  notification history refresh on WebSocket open, once per notification, no
  polling during disconnect, and one refresh after reconnect; the
  `EvalAwaitPromise` option is required for its async result. The isolated
  browser gate passes; its startup assertion now checks the console banner
  separately from structured application logs, and startup-complete log calls
  follow the banner. The notification WebSocket test now captures the live
  unread count immediately after its message, avoiding a race with async
  history refresh. The focused `E2E_BROWSER_PHASE=remaining` run and the full
  `./tests/e2e.sh` suite both pass. The crawl logs each route before navigation
  to make future delays traceable. Makefile
  switches that tried to run E2E
  from `make test` have been removed to match PART 29. Remaining container
  integration scripts and broader Incus lifecycle coverage are incomplete. A registration link shown while
  registration was disabled was fixed. Broader required lifecycle contracts
  remain.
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
  remain incomplete. The E2E database settings API now uses the one-time
  administrator Bearer token disclosed by the setup wizard, matching the
  middleware contract; the isolated `remaining` browser phase passes. An
  full SSR, no-JavaScript, and browser E2E suite now passes. The
  organization invite layout stays disabled in the open-creation fixture.
  The AI.md/IDEA.md route drift checker compares API,
  page, action, and PageRegistry inventories and passed after the metrics routes
  were mounted. Route unit tests now verify that every GET route, including
  APIs and internal routes, receives a bodyless HEAD registration; the IDEA and
  template inventory parsers expand API GET rows to HEAD, preserve well-known
  and `/server` routes, and exclude explicit POST-only actions. Focused route,
  Swagger drift, and app suites pass, and the executable route drift check
  passes. Live HEAD status/header/state parity across every endpoint remains
  unverified. `/nodes/remove` is present in AI.md's PART 34 Web Routes and in
  the rendered admin node page. Optional well-known detection no longer treats
  SSO client federation as server-side federation or OIDC-provider support.
  The public PGP-key handler reads the key file on every request, so its
  observable GET and HEAD availability follows keypair creation and deletion
  without restarting the server. Lifecycle tests cover missing, created, and
  deleted keys. `security.txt` and `llms.txt` now bypass operator overrides on
  Tor and I2P requests; focused tests verify generated overlay variants and
  clearnet override behavior. Literal route-registry mount-state behavior
  remains to verify.
  The debug-only,
  operator-authenticated `/debug/components` route is mounted behind the debug
  flag and operator token. Its server-rendered gallery includes the shared
  component state/size matrix in dark/light and LTR/RTL frames, and page
  conformance tests render those frames; browser visual/layout review remains.
- [ ] After the remaining implementation, rerun the full local verification
  matrix, push from `main`, and fix every real provider CI failure. On
  2026-12-21, `make test`, `make build`, and `make release` passed. On
  2026-12-22, after the latest audit changes, the gated `make test
  DOCKER_TIMEOUT=7200 DOCKER_CPUS=4` passed, and `make release` rebuilt all
  eight server and eight CLI platform binaries plus the source archive. Both
  SHA-256 and SHA-512 manifests verified every release artifact. The full
  standalone Incus suite passed for systemd and OpenRC.
  The strict MkDocs build and earlier standalone SSR, no-JavaScript, and
  browser E2E suite passed. In the current alignment pass,
  The current test gate also passed API snapshot, vet,
  staticcheck, golangci-lint, ShellCheck, `shfmt`, govulncheck (zero
  vulnerabilities reachable from this code), the full Go package test suite,
  the aggregate 60% coverage gate, both binary builds, and server/CLI checks.
  On 2026-12-22, after adding the server-store ownership entry for the durable
  breach lock table, the same complete `make test` gate passed again, including
  the API snapshot, static analyzers, Go package suite, 65.6% aggregate coverage,
  binary checks, and server health endpoint checks.
  It passed again after the allowlisted user-lockout and SAML ACS timing-floor
  regressions; aggregate coverage was 65.6% and handler coverage was 59.8%.
  On 2026-12-22, the full Docker `make test DOCKER_TIMEOUT=7200 DOCKER_CPUS=4`
  gate passed after adding previous-release `server_admins` and legacy external
  identity migration coverage; the required aggregate coverage threshold
  passed, along with vet, staticcheck, golangci-lint, govulncheck, all Go package
  tests, both binary builds, and server endpoint checks.
  It passed again after the login/token median tests and the password-change,
  SAML logout, organization-email, and deletion-capability floor changes;
  aggregate coverage stayed at 65.6% and handler coverage at 59.8%.
  On 2026-12-22, the full gate passed after adding direct health disk probe
  coverage for the 64 MiB threshold, filesystem errors, and probe cleanup.
  It passed again after the organization activity digest task and its
  persisted ownership/deduplication changes, IDEA.md sync, and audit-retention
  cleanup; aggregate coverage remained above the required 60% threshold and
  the security scan found no reachable issues. Handler package coverage is
  59.8%. The latest complete gate passed after the Cluster Mode SSL form and
  DNS credentials API coverage and the ACME runtime credential reload change;
  it included API snapshot checks, static analyzers, all package tests, the
  aggregate coverage threshold, binary builds, and endpoint checks.
  The complete `./tests/e2e.sh` browser suite now passes, including SSR,
  no-JavaScript, route crawl, authentication, owner/admin, PWA, and database
  settings API checks. A middleware-only test after the
  full gate covers the 403 authentication-failure classification; rerun full
  E2E and the full gate after remaining changes.
  On 2026-12-23, the complete gated `make test DOCKER_TIMEOUT=7200` passed
  after the sitemap robots-filtered count regression, including API snapshot,
  static analyzers, vulnerability scan, all Go packages, 60.2% aggregate
  coverage, server/client builds, and endpoint checks. The direct gated
  `golangci-lint run ./...` also passed with zero issues. The strict MkDocs
  build also passed in an isolated Python container.
  After the sitemap robots-count change, the full `bash tests/e2e.sh` suite
  also passed on 2026-12-23 in 1,238.7 seconds across SSR, no-JavaScript, and
  full-browser tiers.
  The 2026-12-23 local workflow inventory also passed `act --list -W` for all
  seven current GitHub workflows (docs, Docker, AIO, devel, beta, release,
  and CI).
  After adding public profile pages and avatar image entries to the sitemap,
  the complete gated test target passed again with 60.2% aggregate coverage,
  and the direct `golangci-lint run ./...` gate passed with zero issues.
  The full browser E2E suite passed again after those changes in 1,341.1
  seconds across SSR, no-JavaScript, and full-browser tiers.
  Final verification after remaining implementation, provider CI, and
  remaining route/endpoint coverage work still requires completion.
- [ ] Complete provider CI/CD and governance requirements, then fix any CI
  failures after the required push. Stable and beta release workflows now
  validate the current strict SemVer/timestamp tag forms across providers;
  stable manual dispatch uses the selected existing tag ref and has no tag
  input, while beta manual dispatch uses the selected existing tag ref with
  no separate tag input and checks out that tag for both build and release.
  Beta runs no longer cancel
  in-progress releases. GitLab's separate 03:00 UTC binary and 04:00 UTC image
  schedule variables are documented beside the existing schedule rules.
  Release artifact retention is explicit. YAML parsing, `act --list`
  for CI/release/beta/devel/Docker/AIO, the cross-platform build, and release
  checksum verification pass. External provider credentials/runners may need
  configuration before their workflows can pass. The configured Read the Docs
  URL currently returns 404; GitHub Pages is not enabled and repository
  variable `DOCS_PAGES` is absent. Documentation hosting is an owner follow-up.

## Medium (P2)

- [ ] Complete the PART 16/17 frontend conformance contract across all pages.
  All app.js fetch calls now go through an AbortController-backed 30-second
  timeout helper that preserves caller cancellation; a source regression
  requires the helper and prevents unwrapped app.js fetch calls.
  The shared public error renderer now executes `error.tmpl`, falls back to a
  negotiated hardcoded response when rendering fails, and uses a root canonical
  URL so error pages cannot disclose route tokens. Organization, logs,
  keypair, web-settings, security, server-role, IP-security, compliance,
  cluster-node, privacy/consent, email-template, network security,
  external-auth, backup, public page/resource, scheduler, admin-token,
  server-settings, notification-preference, user-profile/settings, and
  branding/privacy/update settings handlers now route failures through themed
  rendering or its negotiated fallback.
  Regression coverage exercises invalid log filters, missing compliance,
  node, provider, and scheduler records, invalid one-time capabilities,
  unavailable templates, and unsupported methods. The remaining browser
  error paths still need conversion and coverage. The shared themed error path
  now also covers admin overlay, email, profile, blocked-IP, security-settings,
  storage, update, token, compliance, organization moderation, debug gallery,
  public key/export errors, and external-username, LDAP, OIDC, SAML login and
  logout browser flows. Regression tests now cover unsupported admin page
  methods and existing external-auth flows. Focused failure-path and
  HTML-versus-JSON negotiation coverage remains incomplete, along with
  additional browser page families. The server passkey flow now verifies
  through the documented JSON fetch contract, returns a redirect payload, and
  uses the generic localized login error for failures; negotiation regression
  coverage is present.
  The authored CSS is now limited to the shared, public, and admin files;
  layout tokens and page-grid/form-grid primitives are present, and the
  button base follows the canonical five-variant rules. A parser-backed test
  now checks every embedded project stylesheet for parse errors, cascade-layer
  violations, ID selectors, disallowed `!important`, component selector
  specificity, and CSS variable names checked against the current `AI.md`; the
  PWA offline status styling now uses a class hook. The documented utility
  catalog, icon sizing, code backgrounds, active tiles, cluster alignment, and
  unused CSS variable checks now have implementations. The PART 16 server-
  rendered header contract now places theme switching after the profile menu,
  uses `nav-link` and `aria-current`, omits forbidden label ARIA, renders guest
  Preferences as an icon, resolves avatars to uploads, Gravatar, or the Tor-safe
  built-in image, and keeps the notification live region in the closed bell
  summary. SSR conformance tests cover these states. Public page templates now
  render with the operator header fragment both absent and present, asserting
  that it is the final header child and changes nothing else. The public search
  results page now uses the required responsive GET filter toolbar and
  localized removable active-filter links. The admin logs page now has the
  same responsive GET filter toolbar, translated removable active-filter
  links, and page-size control in the results header. Focused handler tests and
  the browser layout/filter-removal checks pass. The audit date-range filter
  exposes the four PART 19 choices and selects Today by default; file-log views
  remain unbounded, and handler tests cover both behaviors. Every authored
  server page now uses the canonical table classes, and copy controls read the
  adjacent visible value. Remaining work includes the full
  CSS/template/JavaScript/translation lint gate,
  page-kind sizing and container alignment, filter toolbars on remaining list
  pages, panel and toggle adoption, text/accessibility checks, and the
  1280/1440/1920 layout matrix across all page kinds. The admin logs page also
  resolves its headings, filters, actions, notices, errors, and log type labels
  through the required translations in all six supported locales. Browser conformance
  now crawls guest and signed-in public pages with the required preference,
  theme, language,
  consent, CCPA, and owner-token cookies; every rendered public header is
  measured at 320, 768, and 1280 px. The managed E2E suite passes these checks.
  Public HTML routes that render the shared shell now apply optional session
  authentication so signed-in visitors retain the profile header across pages,
  including LDAP login, SAML ACS completion, and external username selection.
  The operator component gallery's headings, controls, demo values, state
  labels, and accessibility text now use translations in all six supported
  locales; a Spanish server-rendered regression test covers the gallery.
  Maintenance health and database-unavailable admin pages now render the
  shared page shells, both skip links, and their navigation targets. Mutating
  header actions are suppressed on maintenance views as required by the
  matching PART 5 and PART 16 maintenance-shell contracts.
- [ ] Complete remaining MkDocs pages, installation and operator guidance,
  translation guidance, and docs coverage for implemented APIs and pages. The
  Configuration page now has its required heading, and both MkDocs theme
  stylesheets include the PART 30 dark/light declarations. The admin guide now
  describes the responsive logs toolbar, removable filters, and cursor reset;
  the API guide now documents event-driven notification history refresh and no
  polling while disconnected. The installation guide now documents Windows
  administrator service installation, its Virtual Service Account, ProgramData
  paths, management permissions, and uninstall behavior. Comprehensive
  route-to-doc coverage and the remaining operator/translation guidance are
  still unfinished. The admin guide now includes a page-registry-backed page
  inventory, and the API guide lists account, support, and server documentation
  page families; full route-to-doc coverage remains incomplete. The
  configuration guide now documents PostgreSQL and MySQL/MariaDB DB_HOST Unix
  socket forms, their distinct path meanings, and DB_TYPE/DB_PORT requirements.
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
  stored personalization. `web.headers.honor_sec_gpc` now defaults to true;
  explicit false disables privacy-signal handling, cookie suppression, tracking
  suppression, and the optional GPC well-known route and preview metadata.
  Tracking scripts and providers remain unfinished.
  Admin theme, font-size, and reduced-motion settings now affect server-rendered
  admin pages; user token management lives on `/users/tokens`, and shared
  browser login sessions are implemented. Server-admin token controls and
  remaining preference conformance are incomplete. Operator-token
  regeneration is implemented at the contracted route with one-time disclosure,
  persistence, audit logging and operator-session revocation. Reauthentication
  accepts TOTP or a passkey assertion when either is enrolled; regression tests
  reject rotation when a passkey-only admin omits the assertion. The separate
  server-admin profile-token browser flow and broader passkey coverage remain
  incomplete.

## Low (P3)

- [ ] Reconcile `AUDIT.AI.md` with implementation, run the complete local and
  container verification matrix, commit using the required gitcommit workflow,
  push from `main`, and resolve every provider CI failure.
  On 2026-12-23, the full gated `make test DOCKER_TIMEOUT=7200` passed: API
  snapshot, vet, staticcheck, golangci-lint, govulncheck (zero reachable
  vulnerabilities), ShellCheck, shfmt, all Go packages, the 60% aggregate
  coverage gate, both binaries, and server endpoint checks. `make build`
  produced both binaries for all eight platforms plus the native binaries.
  `make release` produced both eight-platform binary sets, the source archive,
  and SHA-256/SHA-512 manifests; both checksum manifests verified every
  artifact and `version.txt`. Remaining local verification, audit
  reconciliation, commit, push, and provider CI are still pending.
  The full `make test` passed on 2026-12-22 after the shared URL propagation
  regression and cluster join token ordering change, including package tests,
  the 65.6% aggregate coverage gate, static analyzers, vulnerability scan,
  ShellCheck, `shfmt`, binary checks, and health endpoint checks. Final
  verification after remaining implementation and provider CI still requires
  completion.
