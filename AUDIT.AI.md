# Project Audit

Started: 2026-11-30

The findings below are unresolved implementation gaps identified during the
current AI.md alignment pass. Remove this file after all findings are fixed and
committed.

## Pass 1: Security

- [ ] Storage: S3 and NFS constructors succeed while all backend methods return
  `not yet implemented`; a configured backend fails at request time.
- [ ] Multi-user access: user and organization ownership checks and additive
  registry/repository grants are incomplete across management and OCI routes.

## Pass 2: Code Quality

- [ ] Scheduler: persistence and history write errors are discarded, and no
  required built-in task implementations are registered.

## Pass 3: Logic

- [ ] Health: response values include fabricated cache/scheduler checks, zeroed
  request counters, fixed production mode, and fixed disabled overlay states.
- [ ] Scheduler: there is no cluster-safe lease/ownership protocol, catch-up,
  retry policy, or configured timezone behavior.

## Pass 4: Documentation

- [ ] Configuration docs still describe SQLite `./casreg.db`; AI.md requires
  platform data paths and separate server and user databases.
- [ ] Complete admin/API coverage and remaining registry protocol limitations
  must be documented only after corresponding behavior is implemented.

## Pass 5: Spec Compliance

- [ ] Admin panel: PART 17's settings, profile/security, SSL, network, web,
  pages/branding, email, scheduler, backup, logs/audit, agents, moderation,
  updates, and matching APIs are absent.
- [ ] Admin preferences: font-size and reduced-motion preferences are stored
  but do not affect presentation; the preference API is absent.
- [ ] PART 34/35 are activated by SPEC.md, but invites, moderation, scoped
  visibility and complete organization/registry authorization are missing.
- [ ] PART 8/23/24 server service, maintenance, updater, daemon and directory
  handling commands remain incomplete.
- [ ] IDEA.md's mandatory OCI, Incus, simplestreams, discovery, scanning,
  replication, SSO, analytics and related product behavior is mostly absent.

## Pass 6: Code Flow Trace

- [ ] Storage configuration can select S3/NFS and pass startup, then every
  subsequent Get/Put/Delete/Exists/List call returns an implementation error.
- [ ] Health checks do not probe or derive the cache/scheduler/metrics fields
  they report, so operators receive false health data.
