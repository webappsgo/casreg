# Service Rules (PART 24, 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `336a0a1a30408fc46a46e5c4b8f9103f80f148facbb14ef7e0085cb636c764a8`.

## CRITICAL - NEVER DO

- Never assume root privileges or alter host services during development.
- Never install a service by copying or symlinking the binary from a test run.

## CRITICAL - ALWAYS DO

- Support documented privilege escalation and service lifecycle commands with
  platform-specific systemd, runit, OpenRC, launchd, and rc.d definitions.
- Validate permissions, paths, service state, and command arguments before
  changing the host.
- Keep installation and lifecycle checks in isolated test containers.
- Resolve system versus user paths before any privilege drop; never derive
  user paths from the service account's post-drop home directory.

For complete details, see AI.md PART 24, 25.
