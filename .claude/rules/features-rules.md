# Feature Rules (PART 18, 19, 20, 21, 22, 23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `cc7360f3c9fa6e1482605edc396e650296f2aca317b593ba780733b9bac09af2`.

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
