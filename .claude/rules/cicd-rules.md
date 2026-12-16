# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `4532d504df7700b6097209a1f398b01d373e8332f0b6a0233302526ee9e77446`.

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

For complete details, see AI.md PART 28.
