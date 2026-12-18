# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `0d3e860da4b354c3ebb73283a02cec68bd00bb302152b7bff229a6464006ca23`.

## CRITICAL - NEVER DO

- Never put a Dockerfile at the repository root or copy/symlink binaries into
  an image from an unsafe build path.
- Never bypass the `tini → entrypoint.sh → app` startup chain.
- Never expose all interfaces or use shared/default test networks.

## CRITICAL - ALWAYS DO

- Keep Docker files under `docker/`; use multi-stage static builds, OCI labels,
  health checks, and the required rootfs overlay.
- Provide production, development, test, and deployment Compose definitions
  with zero-config defaults and bounded resources.
- Bind exposed test services only to the designated Docker gateway and a
  runtime-selected port.

For complete details, see AI.md PART 27.
