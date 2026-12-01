# casreg AI.md Alignment Plan

## Dependency order

1. Align IDEA.md and SPEC.md with AI.md, including required project variables,
   optional-part activation, and the complete project route contract.
2. Establish the project identity, required source layout, configuration,
   paths, binary CLI, and safe startup/health behavior.
3. Implement database, authentication, authorization, audit, and security
   primitives before product APIs.
4. Implement the OCI/Incus storage, registry, support, and other product APIs
   with migrations and tests alongside each subsystem.
5. Implement matching server-rendered public/admin pages and responsive themes
   after their API contracts are complete.
6. Add client binary, scheduler and required server features, then Docker and
   service integration.
7. Add tests, security checks, documentation, license inventory, and
   multi-provider CI/CD after implementation interfaces stabilize.
8. Run the prescribed container-only verification matrix, fix all failures,
   synchronize user documentation, then use the required gitcommit workflow
   and verify the pushed provider CI run.

## Current state

This plan remains in progress. The working tree contains partial work across
steps 2–8, but the project is not yet aligned with `AI.md`: important config,
database, CLI, authorization, product API, admin page, storage, scheduler,
client, test, documentation, and provider workflow requirements remain. The
current remaining implementation work is tracked in `TODO.AI.md`; do not
replace this plan with the completion marker until every planned step and its
verification are complete.
