# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `13ed6aee06638392fedcb0985cb2f6b8c30ae3e80ad9a11a8d082a701b7dc940`.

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
