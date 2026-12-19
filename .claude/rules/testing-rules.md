# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `93c872e43e1c2ea603c9784d0d75bdc1f49ac756ba2b3f3f6f906340bedff0c5`.

## CRITICAL - NEVER DO

- Never run Go tools or binaries directly on the host.
- Never store test data, coverage, runtime state, or logs in the source tree.
- Never claim route coverage without exercising each route and required
  content-negotiation behavior.

## CRITICAL - ALWAYS DO

- Run Go unit tests through the Docker toolchain and maintain at least 60%
  coverage; integration tests cover every endpoint and page.
- Keep basic binary tests in the required basic tier; run other tiers only when
  requested or explicitly triggered.
- Provide MkDocs/ReadTheDocs docs and complete translation/accessibility parity.
- Never put a Read the Docs token in project files, workflows, logs, reports,
  or commit messages. Its optional API validity check is read-only, never a
  gate, and reports no token value.
- Run project toolchains only in the prescribed Docker environment and keep
  coverage, logs and runtime state outside the checkout.

For complete details, see AI.md PART 29, 30, 31.
