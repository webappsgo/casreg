# Project Structure Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `cc7360f3c9fa6e1482605edc396e650296f2aca317b593ba780733b9bac09af2`.

## CRITICAL - NEVER DO

- Never put Go source outside `src/` or build/runtime output in the checkout.
- Never add root `cmd/`, `internal/`, or `pkg/` directories.
- Never omit required license attribution or misstate bundled content provenance.

## CRITICAL - ALWAYS DO

- Keep server, required client, Docker, docs, tests, and support source in the
  prescribed project directories.
- Use MIT for project code and update `LICENSE.md` for dependency changes.
- Resolve platform paths from `internal_org` and `internal_name` at runtime.
- Keep runtime/build/test artifacts in the project-scoped temp root.

For complete details, see AI.md PART 2, 3, 4.
