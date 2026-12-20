# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `9f58a4684e59fb650b8d58fa0636a3d4840f08b1020f77b1e3727f19cc089a15`.

## CRITICAL - NEVER DO

- Never add Makefile targets beyond `build`, `test`, `release`, `docker`,
  `clean`, and `help`.
- Never use Makefile commands in CI or publish/push from a Makefile target.
- Never write build outputs into the repository checkout.

## CRITICAL - ALWAYS DO

- Keep `help` first/default and list all six targets accurately.
- Build and test in `casjaysdev/go:latest` with resource limits and shared,
  project-scoped module/build caches.
- Build debug and release binaries for all eight platform pairs.
- Make `test` run lint, vulnerability, unit/coverage, and required basic binary
  checks.

For complete details, see AI.md PART 26.
