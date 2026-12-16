# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `bf142831edcb038ce79cd46925a6764c964b8f46750a98f3dc066bd1b5adadb2`.

## CRITICAL - NEVER DO

- Never commit generated `server.yml`, secrets, credentials, or machine values.
- Never accept unsafe paths, unknown security-sensitive values, or secrets in
  ordinary area files.
- Never enable debug endpoints merely because development mode is active.

## CRITICAL - ALWAYS DO

- Use `server.yml`, ordered `server.d/` drop-ins, and `secrets.yml` with the
  exact precedence in AI.md PART 5: defaults, base file, ordered drop-ins,
  generated cluster settings, secrets, every-start environment, then flags.
- In Cluster Mode, keep node-local settings in `server.yml` or hand-written
  drop-ins; shared settings belong in `srv_config` and the generated
  `server.d/cluster.yml`, while credentials sync through encrypted `srv_secrets`.
- Treat hand edits to `server.d/cluster.yml` as temporary; the database is the
  source of truth and periodic reconciliation regenerates the file.
- Validate configuration and paths, apply sane defaults, and warn once for an
  unknown key.
- Reject identifier/path traversal before normalization; use `SafePath` for
  configured identifiers and `SafeResourcePath` for file/resource names.
- Keep `debug` as an explicit run-time flag; development mode alone never
  enables debug endpoints.
- Separate production, development, and explicit debug behavior.
- Keep runtime-reloadable settings and restart-required settings distinct.

For complete details, see AI.md PART 5, 6, 12.
