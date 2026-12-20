# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `cc7360f3c9fa6e1482605edc396e650296f2aca317b593ba780733b9bac09af2`.

## CRITICAL - NEVER DO

- Never use CGO or require external runtime tools beyond the specified optional
  overlay daemons.
- Never omit the companion `{project_name}-cli` binary.
- Never parse the primary server flag set by hand or execute binaries on host.

## CRITICAL - ALWAYS DO

- Embed templates, static files, translations, and required application data.
- Build static binaries for Linux, Darwin, Windows, and FreeBSD on amd64/arm64.
- Implement standardized help, version, status, flags, output streams, exit
  codes, NO_COLOR, and language selection.
- Send every outbound request with the correct binary-specific User-Agent and
  the running build version; display the actual executable name to operators.
- Make the client a native API client with the required CLI/TUI behavior.
- Persist a configured or supplied token only after the selected server returns
  `200`; replace a non-empty configured token only after `401`. Indeterminate
  checks never authorize replacement. `--token-file` and environment tokens
  are never saved.
- The CLI client prints no startup banner. The server and optional agent share
  the banner renderer, with the agent's specified lines.

For complete details, see AI.md PART 7, 8, 33.
