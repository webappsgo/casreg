# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `336a0a1a30408fc46a46e5c4b8f9103f80f148facbb14ef7e0085cb636c764a8`.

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
