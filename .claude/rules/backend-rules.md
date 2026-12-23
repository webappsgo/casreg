# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `2e1f3394618ce3e49fe47b38b3c2a8e20bb15282d2f42d21a6fbe0cb3ec29772`.

## CRITICAL - NEVER DO

- Never use `SELECT *`, interpolate SQL, store plaintext passwords/tokens, or
  log secrets.
- Never use bcrypt for a new password hash; use Argon2id.
- Never weaken request validation, CSRF/XSS/SSRF defenses, authorization, or
  audit integrity.
- Never make Tor or I2P required for ordinary server operation.
- Never resolve trusted proxy entries from DNS; `additional` accepts IPs and
  CIDRs only.

## CRITICAL - ALWAYS DO

- Use SQLite by default and supported remote relational databases for cluster
  mode; make startup schema changes additive and idempotent.
- Hash API tokens with SHA-256 and reveal raw values only once.
- Apply structured errors, caching rules, security logging, and bounded work.
- Treat non-critical dependency and dataset failures as degraded/unavailable;
  preserve last-known-good state and keep the server serving when possible.
- Auto-enable Tor when available; keep I2P activation per its runtime rules.
- Configured log compression is global; only `log.audit.compress` overrides it.
- Legacy log-rotation compression remains global; canonical `log.compress` or
  `log.audit.compress` wins during migration.
- `security.allowlist` entries require `cidr`, may include `description`, and
  accept bare strings as legacy `cidr` values; invalid entries are skipped with
  one warning.
- Add request `actor.user_agent` to audit events only when configured and
  non-empty; strip controls, truncate to 256 UTF-8 bytes, and omit it for system
  actors and events without a request.
- External-admin demotion disables but preserves the admin row, revokes its
  sessions and `adm_` tokens, and resolves the regular-user identity without
  creating it in the demotion transaction.

For complete details, see AI.md PART 9, 10, 11, 32.
