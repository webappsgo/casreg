# Optional Feature Rules (PART 34, 35, 36)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `0d3e860da4b354c3ebb73283a02cec68bd00bb302152b7bff229a6464006ca23`.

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
