# Project Instructions

`AI.md` is the read-only implementation source of truth. `IDEA.md` defines the
product, and `SPEC.md` records activated optional parts and project context; it
does not override AI.md requirements. Read the applicable `.claude/rules/*.md`
before work, then read every relevant AI.md PART completely. Keep
implementation, pages, API, tests, and documentation aligned with those
sources.

## Required workflow

- Follow `AI.md` exactly; never use code or existing docs to overrule it.
- Update `IDEA.md` when product behavior changes. Do not edit `AI.md`.
- Track unfinished work in `TODO.AI.md`; remove completed items.
- Run Go builds, tests, and linters only in the prescribed Docker toolchain.
- Run the required verification before committing. Commit and push only through
  the documented `gitcommit` workflow.

For project behavior and implementation rules, see `IDEA.md`, `SPEC.md`,
`AI.md`, and the matching files under `.claude/rules/`.
