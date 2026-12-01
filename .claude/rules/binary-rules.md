# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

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
- Make the client a native API client with the required CLI/TUI behavior.

For complete details, see AI.md PART 7, 8, 33.
