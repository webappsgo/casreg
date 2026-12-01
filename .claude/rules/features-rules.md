# Feature Rules (PART 18, 19, 20, 21, 22, 23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never use external cron, expose internal metrics publicly, or treat GeoIP as
  the sole access-control decision.
- Never fail core operation solely because optional email or external datasets
  are unavailable.
- Never perform destructive backup/restore/update actions without safeguards.

## CRITICAL - ALWAYS DO

- Provide SMTP auto-detection, notifications, an internal scheduler, GeoIP,
  authenticated internal metrics, encrypted backups, and update management.
- Make scheduled work observable, retry boundedly, and preserve last-known-good
  data on failed updates.
- Keep operator settings configurable and auditable.

For complete details, see AI.md PART 18, 19, 20, 21, 22, 23.
