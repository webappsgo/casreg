# Security policy

## Supported versions

casreg is in active development and has no stable release yet. Until stable
releases are published, security fixes are made on `main`. Once stable releases
are available, report issues against the latest supported stable release and
update to a fixed release as soon as one is published.

## Report a vulnerability privately

The primary reporting channel is
[GitHub private vulnerability reporting](https://github.com/webappsgo/casreg/security/advisories/new)
or the repository's **Security** tab → **Report a vulnerability**. Do not open
a public issue or publish exploit details before maintainers coordinate a fix.
If this repository is mirrored on another forge, report to the GitHub origin
first because mirrors may not support private vulnerability reporting.

For a deployed instance, consult its `/server/security` page and
`/.well-known/security.txt` for the operator's reporting channels. The
repository does not publish a separate security email address.

## Response and disclosure

Maintainers will review private reports, request details through the private
advisory, assess affected versions, and coordinate a fix and disclosure with
the reporter. Please allow time for investigation and remediation before
sharing vulnerability details publicly. No response-time guarantee is
published. See the project's [security documentation](../docs/security.md).
