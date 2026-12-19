# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `93c872e43e1c2ea603c9784d0d75bdc1f49ac756ba2b3f3f6f906340bedff0c5`.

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
