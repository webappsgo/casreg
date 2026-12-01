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

Step 1 is in progress. The project API route inventory is missing from
IDEA.md; project-specific APIs must not be implemented until that contract is
complete. The existing code and documentation are being treated as inaccurate
inputs, as directed by the user.
