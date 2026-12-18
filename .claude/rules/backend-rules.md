# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `1afacb97229ffa7e0b63c12a43d7b1bfd85a8490bec4b9424260608aa2660cdf`.

## CRITICAL - NEVER DO

- Never use `SELECT *`, interpolate SQL, store plaintext passwords/tokens, or
  log secrets.
- Never use bcrypt for a new password hash; use Argon2id.
- Never weaken request validation, CSRF/XSS/SSRF defenses, authorization, or
  audit integrity.
- Never make Tor or I2P required for ordinary server operation.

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

For complete details, see AI.md PART 9, 10, 11, 32.
