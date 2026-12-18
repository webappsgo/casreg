# Optional Feature Rules (PART 34, 35, 36)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `3bf2653ba986bad60a0a0ae4845933930495e06e58cf3b99a13f5849a4d07bb8`.

## CRITICAL - NEVER DO

- Never implement an optional PART unless `SPEC.md` declares it enabled.
- Never mix Server Admin identities with Regular User accounts or weaken
  tenant/object-level authorization.
- Never allow an organization to exist without its required owner invariants.

## CRITICAL - ALWAYS DO

- PART 34 Multi-User and PART 35 Organizations are enabled for casreg in
  `SPEC.md`; implement their full requirements and route/page coverage.
- Keep PART 36 Custom Domains disabled unless `SPEC.md` activates it.
- Follow exact token scopes, role permissions, privacy, and organization
  membership rules from `AI.md`.
- PART 36 Custom Domains is inactive in this project; do not implement it
  unless project activation changes.

For complete details, see AI.md PART 34, 35, 36.
