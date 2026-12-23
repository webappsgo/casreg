# Feature Rules (PART 18, 19, 20, 21, 22, 23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `2e1f3394618ce3e49fe47b38b3c2a8e20bb15282d2f42d21a6fbe0cb3ec29772`.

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
- Keep backup/restore atomic and verified; never replace the last good dataset
  before the downloaded or restored content passes validation.
- Implement the current PART 19 log settings, filtered export, format-test,
  and Fail2ban API contracts with matching no-JavaScript admin forms/pages.
- Fail2ban routes generate text attachments and rendered instructions only;
  the application never edits or controls Fail2ban or the firewall.

For complete details, see AI.md PART 18, 19, 20, 21, 22, 23.
