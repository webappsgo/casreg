# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never commit generated `server.yml`, secrets, credentials, or machine values.
- Never accept unsafe paths, unknown security-sensitive values, or secrets in
  ordinary area files.
- Never enable debug endpoints merely because development mode is active.

## CRITICAL - ALWAYS DO

- Use `server.yml`, `yaml.d/`, and `secrets.yml` with CLI > environment > file
  > defaults precedence and the exact documented environment names.
- Validate configuration and paths, apply sane defaults, and warn once for an
  unknown key.
- Separate production, development, and explicit debug behavior.
- Keep runtime-reloadable settings and restart-required settings distinct.

For complete details, see AI.md PART 5, 6, 12.
