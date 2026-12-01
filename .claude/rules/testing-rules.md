# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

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

For complete details, see AI.md PART 29, 30, 31.
