# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `13ed6aee06638392fedcb0985cb2f6b8c30ae3e80ad9a11a8d082a701b7dc940`.

## CRITICAL - NEVER DO

- Never call Makefile targets or install toolchains inline in CI.
- Never use mutable third-party action tags, Dependabot, or publish without
  release preflight and checksums.
- Never treat a failed or pending provider CI run as complete.

## CRITICAL - ALWAYS DO

- Provide GitHub, GitLab, Gitea/Forgejo, and Jenkins workflows as required by
  AI.md; use the Go rolling toolchain image directly.
- Run lint, tests, build, vulnerability, secret, workflow-policy, and image
  scans with least privilege and pinned actions.
- Check the real triggered provider CI run after every push and fix failures.
- Keep every third-party action and container reference pinned to its required
  immutable SHA or digest, with only the provider-approved version annotation.
- Stable tags are `MAJOR.MINOR.PATCH` with optional leading `v` or `V`; beta
  tags are timestamp form or `MAJOR.MINOR.PATCH-beta` with optional `v`/`V`.
  Validate tags against the current AI.md rules on every provider.

For complete details, see AI.md PART 28.
