# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `4532d504df7700b6097209a1f398b01d373e8332f0b6a0233302526ee9e77446`.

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

For complete details, see AI.md PART 9, 10, 11, 32.
