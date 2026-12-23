# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `2e1f3394618ce3e49fe47b38b3c2a8e20bb15282d2f42d21a6fbe0cb3ec29772`.

## CRITICAL - NEVER DO

- Never add an undocumented unversioned native API route or keep obsolete
  project routes as compatibility shims.
- Never return inconsistent JSON, ad hoc errors, or expose private data through
  health/status output.
- Never disable certificate verification.

## CRITICAL - ALWAYS DO

- Use canonical `/api/{api_version}/...` paths, plural lowercase nouns,
  pagination, JSON envelopes, RFC 7807 errors, and request IDs.
- Follow `IDEA.md` for project routes and protocol compatibility paths.
- Pair every user-facing API with a server-rendered page and test content
  negotiation and `HEAD` behavior.
- Implement TLS, certificate renewal, and HSTS as specified.
- Keep health and discovery contracts consistent with the mounted route set;
  do not publish stale or private operational data.
- Health and `--version` report timestamp-form or SemVer
  `MAJOR.MINOR.PATCH-beta` beta versions consistently.

For complete details, see AI.md PART 13, 14, 15.
