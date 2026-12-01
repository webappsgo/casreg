# Project Audit

Started: 2026-11-30

Open findings from the current AI.md alignment pass. Keep this file until all
findings are fixed and committed.

## Pass 1: Security

- [ ] Admin login lockout: `src/handler/server_login.go` ignores database
  errors while incrementing failed-login counters and setting `locked_until`.
  A failed persistence operation can silently disable brute-force lockout.
  Handle and log the persistence failure without exposing account details.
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
  expired-session/token cleanup tasks. The required application tasks such as
  Spotlight recalculation, image garbage collection, GeoIP/scanner data
  updates, replication, and simplestreams index rebuild are not wired; task
  configuration and controls also remain incomplete.
- [ ] OCI manifest deletion: `src/handler/oci_registry.go` ignores blob
  reference-count decrement errors before deleting a manifest and ignores
  storage deletion errors. A successful response can therefore leave
  reference counts or stored manifest data inconsistent. Make the database
  changes atomic, handle storage cleanup failure, and preserve retryability.

## Pass 3: Logic

- [ ] Health: app startup primes and serves a cached provider refreshed every
  30 seconds. It probes the database, configured Redis, disk write/free space,
  and scheduler heartbeat, and maps core failure status. Cluster remains
  hard-coded disabled; Tor/I2P and dataset checks have no live providers or
  dependency registry; restart and maintenance managers are not wired; Redis
  fallback state does not observe whether the in-process limiter actually
  serves requests. Organizations currently share the `Users.Enabled` flag
  because no independent organization toggle is wired. Verify status
  precedence and every status/rendering format against PART 13. Request totals
  persist, rolling buckets are retained, in-flight requests are counted,
  configured mode is reported, and shutdown flushes counters.
- [ ] Scheduler: cluster-safe ownership, missed-run catch-up, retry policy,
  and configured timezone behavior remain incomplete.

## Pass 4: Documentation

- [ ] Documentation still lacks the required MCP help content/routes and
  complete API/page inventories for unfinished admin and registry features.
  README's About and Features sections and the API health-probe description
  were corrected in this audit; continue updating docs alongside implementation
  and keep unavailable behavior explicitly marked.

## Pass 5: Spec Compliance

- [ ] Password lifecycle: PART 11 lines 19158-19161 requires configurable
  password policy/history, expiry and restricted forced-change sessions.
  Password changes now update the timestamp and revoke sessions, partial
  sessions, and API tokens atomically. The configurable policy/history checks,
  forced-change routes, notifications, and audit events remain incomplete.
- [ ] Database ownership: initialization still places every model in one
  `server.db`; SPEC.md requires separate server and user databases with
  ownership-specific table placement. Configuration and container paths are
  documented, but do not implement the required split.
- [ ] Admin panel: a dashboard, user management/moderation, organization and
  registry listings, statistics, appearance preferences, admin security, and
  server-admin token metadata are mounted. PART 17 setup, general settings,
  profile, SSL, network, web, pages/branding, email, scheduler, backup,
  logs/audit, agent, and update surfaces still need implementation and route
  parity. Owner-scoped server-admin token list/revoke/rotate APIs exist, while
  named-token issuance and no-JavaScript mutation contracts are unspecified in
  AI.md; moderation actions and API/page parity also need complete coverage.
- [ ] Preferences: administrator font-size and reduced-motion choices apply
  on admin pages, and user token create, reveal, rotate, and revoke actions now
  exist at `/users/tokens`. SERVER projects do not register the API/HYBRID-only
  owner-token preference page. Server-admin token controls and shared
  preference registry/conformance requirements remain incomplete.
- [ ] Public help/pages: about, privacy, terms, and help pages have
  server-rendered pages and versioned JSON pairs, but content is not sourced
  from the required IDEA/config fields. Contact and MCP help pages and shared
  public-shell/page-registry conformance remain incomplete.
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
  passed the available lifecycle checks. Required service, maintenance,
  updater, daemon, and directory handling across the remaining supported
  platforms and managers is still incomplete.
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
- [ ] MCP: required `/server/help/mcp` and matching API routes are absent;
  the MCP help endpoint is required to remain available.

## Pass 6: Code Flow Trace

- [ ] Health reports cached database, Redis, disk, and scheduler probes, but
  cluster, overlay, data-set, restart, maintenance, and actual cache-fallback
  state are not connected to runtime managers. Verify the emitted health
  contract and status precedence across HTML, text, and JSON against PART 13.
