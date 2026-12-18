# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `3bf2653ba986bad60a0a0ae4845933930495e06e58cf3b99a13f5849a4d07bb8`.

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
- Run project toolchains only in the prescribed Docker environment and keep
  coverage, logs and runtime state outside the checkout.

For complete details, see AI.md PART 29, 30, 31.
