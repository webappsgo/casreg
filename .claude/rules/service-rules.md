# Service Rules (PART 24, 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `3bf2653ba986bad60a0a0ae4845933930495e06e58cf3b99a13f5849a4d07bb8`.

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
