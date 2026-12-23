## Project description

casreg is a self-hosted, public-first image registry intended as a complete drop-in replacement for Docker Hub, GitHub Container Registry (GHCR), Quay.io, and GoHarbor — and as a self-hosted alternative to images.linuxcontainers.org for Incus images. No account is required to browse, search, or pull public images — registration is only needed to push or manage private content. The platform hosts both OCI/Docker images (via the Docker Registry V2 API) and Incus container/VM images (via the Incus REST API and simplestreams protocol), with supply-chain security (Trivy scanning, Cosign signing, SBOM generation, SLSA provenance), pull-through proxy caching, registry replication, robot/service accounts, SSO federation, and a comprehensive support system — all as a single self-contained binary with a server-side-rendered web UI and an interactive TUI CLI.

## Project variables

project_name: casreg
project_org: webappsgo
internal_name: casreg
internal_org: webappsgo
app_name: casreg
official_site: https://github.com/webappsgo/casreg
resource_label: image
resource_label_plural: images

## Business logic

### Product scope & non-goals

**In scope:**
- Honor `Sec-GPC: 1` on every request as a privacy opt-out, disable optional
  cookies and tracking for that request, record the compliance event, and serve
  `/.well-known/gpc.json`.
- Allow operators to opt in to `DNT: 1` handling; it disables personalization
  and optional cookies for that request without setting CCPA sale-or-sharing
  opt-out status.
- Full Docker Registry HTTP API V2 (distribution spec) compliance
- OCI Distribution Specification compliance including the OCI Referrers API
- Incus REST API compliance (`/1.0/images`, `/1.0/operations`, `/1.0/` server info) for authenticated push and pull
- Simplestreams protocol for anonymous public Incus image discovery and pull
- Public-first anonymous browsing, searching, and pulling of public registries — no account required
- Self-service data exports and account deletion; after the cooling-off period, deletion removes all account-owned data and associated stored files, while request metadata is retained only for its defined privacy period
- Docker Hub-style public landing page with three mutually exclusive sections — each public image appears in at most one, assigned by priority: (1) **Spotlight**: images with a non-empty description, no critical CVEs, and pull count above the configured threshold, recalculated daily; an admin `is_pinned` flag forces an image into Spotlight regardless of metrics; (2) **Newest**: images pushed within the last 7 days that did not qualify for Spotlight; (3) **Most Pulled**: images in the top-N by rolling 30-day pull count that aged out of Newest and did not qualify for Spotlight — plus a global search bar with filters (image type, OS, architecture); all browsable without login
- Image detail pages showing markdown description, available tags with digest/size/platform metadata, a copy-ready pull command, vulnerability scan summary, and signature verification status
- Organization and user profile pages listing public registries, member count, and featured images
- Global registry: a system-owned namespace (default name `library` for OCI images; top-level simplestreams catalog for Incus images) managed exclusively by server admins; unqualified image names resolve to it (`casreg pull alpine` → `library/alpine`; `incus image copy casreg:oracle/7/default` → global Incus catalog); admins can push directly or promote any public image from a user namespace into the global registry; if a requested unqualified OCI name is not found locally, casreg transparently proxies to Docker Hub and caches the result into the global registry on first fetch; if a requested global Incus alias is not found locally, casreg transparently proxies to `images.linuxcontainers.org` and caches the result; this global-registry pull-through is independent of user-configured pull-through caches
- OCI image push/pull with content-addressable, SHA256-verified blob storage
- Incus image push: `lxd.tar.xz` metadata and rootfs file pair received, metadata.yaml extracted automatically to populate os/release/variant/arch/type properties; images identified by combined SHA256 fingerprint
- Both Incus image types: container (rootfs tarball or squashfs) and VM (disk image)
- Incus image alias management: multiple aliases per image, scoped by namespace prefix (`{namespace}/os/release/variant`); aliases are globally unique within the casreg instance; the global Incus registry responds to unqualified aliases (no namespace prefix)
- Async operation model for Incus push: operation ID returned immediately, client polls for completion
- Lightweight in-registry image operations requiring no container runtime:
  - **Cross-namespace copy**: copy any tag to another namespace or registry (`casreg copy {src}/image:tag {dst}/image:tag`); creates new Tag and Manifest records pointing to the same blob digests and increments each blob's ref_count — zero additional storage due to content-addressable deduplication; requires read permission on source and write permission on destination
  - **Multi-arch manifest assembly**: combine existing single-arch manifests already present in the registry into a multi-arch manifest index — pure metadata, no layer data moved
  - **Incus cross-namespace copy**: copy an Incus image to another namespace by fingerprint; creates a new IncusImage row and IncusAlias records referencing the same on-disk rootfs and metadata files — no file copy, new database rows only
  - All operations available via the management API, web UI image detail page, and the casreg CLI
- Native CLI companion (`casreg`) that speaks both OCI V2 and Incus REST directly — not a wrapper around the docker or incus CLIs; `casreg login`, `casreg push`, `casreg pull`, `casreg copy`, `casreg tag`, `casreg rm`, `casreg search` work for both image types; type is detected from the image reference format or overridden with `--type`
- Supply-chain security: Trivy CVE scanning (Incus container images supported; VM disk images excluded — see non-goals), Cosign signature verification, SBOM generation (Syft), SLSA provenance attestation
- Pull-through proxy cache for upstream OCI registries (Docker Hub, GHCR, Quay, gcr.io)
- Registry-to-registry replication (push/pull sync)
- Multi-database support: SQLite (default), PostgreSQL, MySQL/MariaDB, and MSSQL
- Multi-storage backend: local filesystem (default), S3-compatible, NFS
- Organizational hierarchy: users → organizations → registries → repositories; a registry is typed as either OCI or Incus — the same org/namespace tree, same visibility and access control, same quota system
- Robot/service accounts for CI/CD automation
- SSO federation: OIDC/OAuth2 (GitHub, GitLab, Google, Entra ID), LDAP/Active Directory
- Webhook delivery with HMAC-SHA256 payload signing
- Immutable append-only audit log with JSON/CSV export
- Integrated support ticket system:
  - Guests may submit through the email-verified guest flow. Signed-in accounts may create and mutate their own tickets only when their regular-user role grants `write`; the built-in `user` role grants `read` only and may read its own tickets. Cross-account support actions require `moderate` in addition to the method permission.
  - Users open tickets with a title, description, priority (low/medium/high/critical), and category (technical-issue, feature-request, account-management, billing-inquiry, security-concern, verification-request, general-question, or abuse-report)
  - Before submission the UI suggests relevant knowledge base articles to reduce duplicate tickets
  - Statuses: open → in-progress → awaiting-user → awaiting-agent → resolved → closed; resolved and closed tickets may be reopened by their owner
  - Threaded comments; email and in-app notifications on each update
  - Admins and system-designated support staff can assign, re-categorise, and resolve tickets
  - Verification request category: user provides a link to their official website, GitHub/GitLab org, or other identity proof; admin grants Verified Publisher status directly from the ticket view; ticket auto-closes with a confirmation note when verification is granted or denied
  - Abuse report category: reporter may remain anonymous to the reported party; admin-only visibility on the reporter identity
  - Tickets can be linked to a specific resource (registry, repository, org, user account)
- Knowledge base: admin-authored articles in markdown, organised by category, publicly readable without login; search within KB; articles surface automatically in the ticket creation flow based on the ticket title
- Per-repository issue tracker: title, body, labels (custom per repository), assignee, status (open/closed); threaded comments; label-based filtering and search; separate from the support ticket system — issue trackers are for the image maintainers' community, tickets are for casreg platform support
- Management REST API (versioned, rate-limited, paginated)
- Notification system: casreg extends the standard notification framework (SMTP, email templates, in-app inbox, and user preference controls defined in AI.md) with registry-specific event types — image pushed, scan completed with findings, quota at 80% and 100%, API token or robot account expiring within configurable lead time, replication rule failure, new support ticket comment; users control per-event whether to receive email or in-app notification only
- Organization activity summaries: owners and admins may opt in to a weekly digest of organization audit activity; the in-app notice is always available to managers, and email uses the verified organization address or the owner's address according to organization email routing
- Stars/favorites: users can star any public image (OCI or Incus); star count is a secondary popularity signal displayed on image detail pages and factored into Spotlight ranking
- Image deprecation notices: maintainers can mark any image or tag as deprecated with a free-text migration message; the message is displayed prominently on the image detail page and returned as a `Deprecation` warning header on pull so CLI clients surface it automatically
- Badge generation: embeddable shields-style badges for any public image — pull count, latest tag, scan status, signature status — returned as SVG from a stable URL for use in README files
- Garbage collection visibility: the server-admin page at `/server/{admin_path}/storage` and its authenticated storage API show current storage breakdown by org/user/registry and blobs eligible for deletion (`ref_count = 0`) with estimated reclaimable space. The page's CSRF-protected POST requires fresh administrator password reauthentication, the typed phrase `GARBAGE COLLECT`, and a TOTP code or one-time recovery key when TOTP is enabled; it queues a durable operation for the scheduler.
- Pull analytics: per-image and per-tag pull statistics aggregated daily and queryable as weekly/monthly time-series; maintainers see adoption trends, admins see instance-wide totals
- OCI artifact support beyond container images: Helm OCI charts, WebAssembly modules, and generic OCI artifacts stored and served via the same V2 API; artifact type detected from the manifest `mediaType` and displayed correctly in the UI rather than rendered as a container image
- Namespace reservation: casreg's fixed reserved-name rules apply to usernames, organizations, registries, repositories, vanity routes, and aliases. The AI.md reserved-name list is supplemented by the exact protected image and vendor names below. Reservations are not operator-configurable, and matching uses only the normalization and matching rules defined in AI.md.
- Two trust tiers for public discovery:
  - **Official Image** — images in the global `library` OCI registry or global Incus catalog carry this designation implicitly; no separate flag needed; displayed as a distinct "Official Image" badge on image cards and in search results
  - **Verified Publisher** — admin-granted badge at the org or user namespace level confirming real-world identity; displayed as a checkmark next to the name everywhere it appears (namespace page, image cards, search results, pull command snippets); verified namespaces rank above unverified ones when search queries are ambiguous; admins can configure OIDC org mappings to auto-grant Verified Publisher status on first SSO login (verified_by_user_id is null for auto-grants, non-null for manual grants); revocable by admins at any time; does not imply image security — scan results carry that signal separately
- Scheduled task visibility: UI panel and API endpoint showing last-run time and next scheduled run for all background tasks — daily Spotlight recalculation, GC sweep, scan DB update, replication sync, simplestreams index rebuild; operators use this for operational confidence without needing log access
- Per-user dark/light/auto theme preference (dark is default; auto follows system preference) — as already defined in AI.md; unauthenticated visitors see dark by default

### MCP project help

The MCP `#project` section is stored in `page.help.mcp`. Its default content is:

#### Find and inspect images

Use `getApiV1Search` to search OCI and Incus images. Set `type` to `oci` or `incus`, and use `os` and `architecture` to narrow results. For example, search for `alpine` with type `oci` and architecture `amd64`.

Tool tips and limits: `getApiV1Search` returns paginated results, so continue through the response's pagination data before treating the result set as complete. `getApiV1DiscoveryNewest` covers the prior seven days and excludes Spotlight images; `getApiV1DiscoveryMostPulled` covers rolling 30-day leaders and excludes images already shown in higher-priority sections; `getApiV1DiscoverySpotlight` returns the daily ranked selection. `getApiV1RegistriesByRegistryRepositories` and `getApiV1RegistriesByRegistryRepositoriesByRepositoryTags` are paginated; follow their response pagination data to inspect all visible repositories or tags. Repository and scan reads remain limited by registry visibility and the caller's grants.

Use `getApiV1DiscoveryNewest` for recently published images, `getApiV1DiscoveryMostPulled` for popular images, and `getApiV1DiscoverySpotlight` for the ranked public selection. Inspect a result with `getApiV1RegistriesByRegistryRepositories`, then use `getApiV1RegistriesByRegistryRepositoriesByRepositoryTags` for tags and `getApiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTagScans` for available scan results. These reads follow registry visibility and caller permissions.

Example prompt: Find public OCI images matching Alpine for amd64, compare their newest tags and available scan results, and summarize the trade-offs.

#### Copy images

Use `postApiV1ImagesCopies` to copy an image between namespaces. The operation requires read permission on the source and write permission on the destination. OCI images use the Docker Registry HTTP API V2; Incus images use the Incus REST API and simplestreams protocols.

Tool tip and limit: verify that the caller has read access to the source and write access to the destination before requesting a copy. The API returns metadata references and does not copy blob data through the MCP response.

Example prompt: Copy the selected image tag from my source namespace to my destination namespace, and report whether the copy succeeded.

MCP exposes tools only; this project does not expose MCP resources or prompts.

### Homepage

- Title: `app_name` (`casreg`)
- Description: `branding.tagline`, falling back to a concise description
  of public image browsing and pulling
- Lead component: Public image search, with query, image type, operating
  system, and architecture filters
- Actions: none
- Sections, in order:
  - `spotlight` — Public images with a description, no critical CVEs, and pull
    count above the configured threshold; administrator-pinned images qualify
    regardless of those metrics. Ranking is recalculated daily.
  - `newest` — Images pushed in the last seven days that are not in Spotlight.
  - `most-pulled` — Top images by rolling 30-day pull count that are older than
    seven days and are not in Spotlight.

### UI components

| Name | Block and elements | Variants | States |
|------|-------------------|----------|--------|
| Public image search | `.search-form`, `.search-form--lead`, `.search-form-row`, `.form-group`, `.search-form-input`, `.filter-bar`, `.filter-bar-field`, `.input`, `.input-sm`, `.input-lg`, `.btn`, `.btn-primary`, `.btn-lg` | Query, image type, operating system, and architecture filters | Empty query, filtered results, no results, invalid input |

### JavaScript features

| Feature | User action | Why HTML and CSS cannot do it |
|---------|-------------|--------------------------------|
| Notification center live updates | Receive notification and unread-count changes while an authenticated admin or user views a page; reconnect and refresh recent history once | A persistent, authenticated WebSocket connection is needed to receive server-pushed events without polling a page the server can render |

### Page routes

These project-defined pages and form actions supplement the template page and
action inventories. Each method is a separate route; page actions use the
paired versioned API contract where one exists.

| Path | Method | Description | Paired API route |
|------|--------|-------------|------------------|
| `/` | `GET` | Public image discovery landing page | `/api/{api_version}/discovery/spotlight` |
| `/` | `HEAD` | Public image discovery landing page metadata | `/api/{api_version}/discovery/spotlight` |
| `/search` | `GET` | Search public registries and images | `/api/{api_version}/search` |
| `/search` | `HEAD` | Search page metadata | `/api/{api_version}/search` |
| `/images/{registry}/*` | `GET` | View public image details, tags, security status, and pull instructions | `/api/{api_version}/registries/{registry}/repositories/{repository}` |
| `/images/{registry}/*` | `HEAD` | Public image detail metadata | `/api/{api_version}/registries/{registry}/repositories/{repository}` |
| `/server/contact` | `POST` | Submit the public contact or security report form | `/api/{api_version}/server/contact` |
| `/server/{admin_path}/{username}/preferences` | `GET` | Manage administrator appearance preferences | — |
| `/server/{admin_path}/{username}/preferences` | `HEAD` | Administrator appearance preferences metadata | — |
| `/server/{admin_path}/{username}/preferences` | `POST` | Save administrator appearance preferences | — |
| `/server/{admin_path}/security/policy` | `GET` | Edit the shared disclosure policy | — |
| `/server/{admin_path}/security/policy` | `HEAD` | Disclosure policy editor metadata | — |
| `/server/{admin_path}/security/policy` | `POST` | Save the disclosure policy | `/api/{api_version}/server/{admin_path}/security/policy` |
| `/server/{admin_path}/security/policy/reset` | `POST` | Reset the disclosure policy to its default | `/api/{api_version}/server/{admin_path}/security/policy` |
| `/server/{admin_path}/nodes/remove` | `GET` | Review and confirm removal of this node from its cluster | `/api/{api_version}/server/{admin_path}/nodes/{node}` |
| `/server/{admin_path}/nodes/remove` | `HEAD` | Node removal confirmation metadata | `/api/{api_version}/server/{admin_path}/nodes/{node}` |
| `/server/{admin_path}/orgs` | `GET` | Review organizations and their registry usage | — |
| `/server/{admin_path}/orgs` | `HEAD` | Organization administration metadata | — |
| `/server/{admin_path}/orgs/registries` | `GET` | Review registries owned by organizations | — |
| `/server/{admin_path}/orgs/registries` | `HEAD` | Organization registry metadata | — |
| `/server/{admin_path}/scheduler/{id}` | `GET` | Review and edit one scheduled task | `/api/{api_version}/server/{admin_path}/scheduler/{id}` |
| `/server/{admin_path}/scheduler/{id}` | `HEAD` | Scheduled task page metadata | `/api/{api_version}/server/{admin_path}/scheduler/{id}` |
| `/server/{admin_path}/stats` | `GET` | Review registry activity and image statistics | `/api/{api_version}/server/{admin_path}/stats` |
| `/server/{admin_path}/stats` | `HEAD` | Registry statistics page metadata | `/api/{api_version}/server/{admin_path}/stats` |
| `/server/{admin_path}/url` | `GET` | Review URL detection settings and configured domains | — |
| `/server/{admin_path}/url` | `HEAD` | URL detection settings page metadata | — |
| `/server/{admin_path}/url` | `POST` | Save URL detection settings and the public origin | — |
| `/server/{admin_path}/storage` | `GET` | Review storage use and eligible garbage-collection candidates | `/api/{api_version}/server/{admin_path}/storage` |
| `/server/{admin_path}/storage` | `HEAD` | Storage administration page metadata | `/api/{api_version}/server/{admin_path}/storage` |
| `/server/{admin_path}/database` | `GET` | Configure the database connection for the next server start | — |
| `/server/{admin_path}/database` | `HEAD` | Database settings page metadata | — |
| `/server/{admin_path}/database` | `POST` | Save validated database settings and require restart | `/api/{api_version}/server/{admin_path}/settings/database` |
| `/server/{admin_path}/database/test` | `POST` | Test a submitted database connection without saving | `/api/{api_version}/server/{admin_path}/settings/database/test` |
| `/server/{admin_path}/scheduler/{id}` | `POST` | Save scheduled-task settings | `/api/{api_version}/server/{admin_path}/scheduler/{id}` |
| `/server/docs` | `GET` | Browse project documentation | — |
| `/server/docs` | `HEAD` | Documentation index metadata | — |
| `/server/docs/{id}` | `GET` | Read a project documentation article | — |
| `/server/docs/{id}` | `HEAD` | Documentation article metadata | — |
| `/users/{username}` | `GET` | View a public user profile | `/api/{api_version}/users/{username}` |
| `/users/{username}` | `HEAD` | Public user profile metadata | `/api/{api_version}/users/{username}` |
| `/{username}` | `GET` | View the public profile vanity URL | `/api/{api_version}/users/{username}` |
| `/{username}` | `HEAD` | Public profile vanity URL metadata | `/api/{api_version}/users/{username}` |
| `/server/auth/2fa` | `POST` | Complete the shared login second-factor challenge | `/api/{api_version}/server/auth/2fa` |
| `/server/auth/passkey/challenge` | `POST` | Start passkey login verification | `/api/{api_version}/server/auth/passkey/challenge` |
| `/server/auth/passkey/verify` | `POST` | Verify the passkey login response | `/api/{api_version}/server/auth/passkey/verify` |
| `/server/auth/recovery/use` | `POST` | Complete login with a one-time recovery key | `/api/{api_version}/server/auth/recovery/use` |
| `/server/auth/username/forgot` | `POST` | Request a username reminder | `/api/{api_version}/server/auth/username/forgot` |
| `/users` | `POST` | Save the signed-in user's profile | `/api/{api_version}/users` |
| `/users/security/2fa/start` | `POST` | Start TOTP enrollment or replace an existing authenticator after current-factor proof | `/api/{api_version}/users/security/2fa/start` |
| `/users/security/2fa/verify` | `POST` | Verify TOTP enrollment | `/api/{api_version}/users/security/2fa/verify` |
| `/users/security/2fa/disable` | `POST` | Disable two-factor authentication | `/api/{api_version}/users/security/2fa/disable` |
| `/users/security/password` | `POST` | Change the signed-in user's password | `/api/{api_version}/users/security/password` |
| `/users/security/sessions/{session_id}/revoke` | `POST` | Revoke one of the signed-in user's sessions | `/api/{api_version}/users/security/sessions/{session_id}` |
| `/users/security/passkeys/registration/start` | `POST` | Start passkey registration | `/api/{api_version}/users/security/passkeys/registration/start` |
| `/users/security/passkeys/registration/complete` | `POST` | Complete passkey registration | `/api/{api_version}/users/security/passkeys/registration/complete` |
| `/users/security/passkeys/{passkey_id}/revoke` | `POST` | Revoke one of the signed-in user's passkeys | `/api/{api_version}/users/security/passkeys/{passkey_id}` |
| `/users/tokens` | `POST` | Create a user API token | `/api/{api_version}/users/tokens` |
| `/users/tokens/{token_id}/delete` | `POST` | Revoke a user API token | `/api/{api_version}/users/tokens/{token_id}` |
| `/users/tokens/{token_id}/rotate` | `POST` | Rotate a user API token and show its replacement once | `/api/{api_version}/users/tokens/{token_id}/rotate` |
| `/server/{admin_path}/storage` | `POST` | Queue storage garbage collection after administrator reauthentication and typed confirmation | — |
| `/orgs` | `GET` | List the signed-in user's organizations | `/api/{api_version}/orgs` |
| `/orgs` | `HEAD` | Organization list metadata | `/api/{api_version}/orgs` |
| `/orgs` | `POST` | Create an organization | `/api/{api_version}/orgs` |
| `/orgs/new` | `GET` | Render the organization creation form | `/api/{api_version}/orgs` |
| `/orgs/new` | `HEAD` | Organization creation page metadata | `/api/{api_version}/orgs` |
| `/orgs/{slug}` | `GET` | View an organization profile; owners and admins also see up to 20 current organization notices from their own inbox | `/api/{api_version}/orgs/{slug}` |
| `/orgs/{slug}` | `HEAD` | Organization profile metadata | `/api/{api_version}/orgs/{slug}` |
| `/orgs/{slug}/settings` | `GET` | View organization settings | `/api/{api_version}/orgs/{slug}/settings` |
| `/orgs/{slug}/settings` | `HEAD` | Organization settings metadata | `/api/{api_version}/orgs/{slug}/settings` |
| `/orgs/{slug}/settings` | `POST` | Save organization settings | `/api/{api_version}/orgs/{slug}/settings` |
| `/orgs/{slug}/email` | `GET` | Organization owner/admin: manage the organization email address and notice preferences | `/api/{api_version}/orgs/{slug}/email` |
| `/orgs/{slug}/email` | `HEAD` | Organization email settings metadata; owner/admin session required | `/api/{api_version}/orgs/{slug}/email` |
| `/orgs/{slug}/email` | `POST` | Organization owner/admin: save or remove email; fields `csrf_token`, `email`, `remove` | `/api/{api_version}/orgs/{slug}/email` |
| `/orgs/{slug}/email/preferences` | `POST` | Organization owner/admin: save notice routing and event preferences; fields `csrf_token`, `use_owner_email`, `notify_new_member`, `notify_member_leave`, `notify_role_change`, `notify_token_activity`, `notify_activity_summary`, `notify_billing` | `/api/{api_version}/orgs/{slug}/email/preferences` |
| `/orgs/{slug}/email/verify/{token}` | `GET` | Public one-time confirmation page; token must be pending and unexpired | N/A |
| `/orgs/{slug}/email/verify/{token}` | `HEAD` | Public confirmation page metadata for a pending one-time token | N/A |
| `/orgs/{slug}/email/verify/{token}` | `POST` | Public one-time confirmation action; fields `csrf_token`; token is in the path | N/A |
| `/orgs/{slug}/transfer` | `POST` | Transfer organization ownership | `/api/{api_version}/orgs/{slug}/transfer` |
| `/orgs/{slug}/delete` | `POST` | Delete the organization after typed confirmation | `/api/{api_version}/orgs/{slug}` |
| `/orgs/{slug}/members` | `GET` | View organization members | `/api/{api_version}/orgs/{slug}/members` |
| `/orgs/{slug}/members` | `HEAD` | Organization member list metadata | `/api/{api_version}/orgs/{slug}/members` |
| `/orgs/{slug}/members` | `POST` | Add an organization member | `/api/{api_version}/orgs/{slug}/members` |
| `/orgs/{slug}/members/invite` | `GET` | Render the organization member invitation form | `/api/{api_version}/orgs/{slug}/invites` |
| `/orgs/{slug}/members/invite` | `HEAD` | Organization invitation page metadata | `/api/{api_version}/orgs/{slug}/invites` |
| `/orgs/{slug}/invites` | `POST` | Invite a member to the organization | `/api/{api_version}/orgs/{slug}/invites` |
| `/orgs/{slug}/members/{member_id}/role` | `POST` | Change an organization member's role | `/api/{api_version}/orgs/{slug}/members/{member_id}` |
| `/orgs/{slug}/members/{member_id}/remove` | `POST` | Remove an organization member | `/api/{api_version}/orgs/{slug}/members/{member_id}` |
| `/orgs/{slug}/members/leave` | `POST` | Leave the organization | `/api/{api_version}/orgs/{slug}/members/me` |
| `/orgs/{slug}/invites/{invite_id}/revoke` | `POST` | Revoke an organization invitation | `/api/{api_version}/orgs/{slug}/invites/{invite_id}` |
| `/orgs/{slug}/tokens` | `GET` | View organization API tokens | `/api/{api_version}/orgs/{slug}/tokens` |
| `/orgs/{slug}/tokens` | `HEAD` | Organization token list metadata | `/api/{api_version}/orgs/{slug}/tokens` |
| `/orgs/{slug}/tokens` | `POST` | Create an organization API token | `/api/{api_version}/orgs/{slug}/tokens` |
| `/orgs/{slug}/tokens/{token_id}/rotate` | `POST` | Rotate an organization API token | `/api/{api_version}/orgs/{slug}/tokens/{token_id}/rotate` |
| `/orgs/{slug}/tokens/{token_id}/revoke` | `POST` | Revoke an organization API token | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` |
| `/orgs/{slug}/security` | `GET` | View organization security settings | `/api/{api_version}/orgs/{slug}/security` |
| `/orgs/{slug}/security` | `HEAD` | Organization security page metadata | `/api/{api_version}/orgs/{slug}/security` |
| `/orgs/{slug}/security/sessions` | `GET` | View active organization member sessions | `/api/{api_version}/orgs/{slug}/security/sessions` |
| `/orgs/{slug}/security/sessions` | `HEAD` | Organization sessions page metadata | `/api/{api_version}/orgs/{slug}/security/sessions` |
| `/orgs/{slug}/security/sessions/{session_id}/revoke` | `POST` | Revoke an organization member session | `/api/{api_version}/orgs/{slug}/security/sessions/{session_id}` |
| `/orgs/{slug}/security/audit` | `GET` | View the organization audit log | `/api/{api_version}/orgs/{slug}/security/audit` |
| `/orgs/{slug}/security/audit` | `HEAD` | Organization audit page metadata | `/api/{api_version}/orgs/{slug}/security/audit` |
| `/orgs/{slug}/security/audit/export` | `GET` | View and request an organization audit export | `/api/{api_version}/orgs/{slug}/security/audit/export` |
| `/orgs/{slug}/security/audit/export` | `HEAD` | Organization audit export page metadata | `/api/{api_version}/orgs/{slug}/security/audit/export` |
| `/orgs/{slug}/security/audit/export` | `POST` | Request an organization audit export | `/api/{api_version}/orgs/{slug}/security/audit/export` |
| `/orgs/{slug}/security/audit/export/{export_id}` | `GET` | Download a completed audit export | `/api/{api_version}/orgs/{slug}/security/audit/export/{export_id}` |
| `/orgs/{slug}/security/audit/export/{export_id}` | `HEAD` | Audit export download metadata | `/api/{api_version}/orgs/{slug}/security/audit/export/{export_id}` |
| `/support/tickets` | `GET` | List the signed-in user's tickets or the support queue | `/api/{api_version}/support/tickets` |
| `/support/tickets` | `HEAD` | Support ticket list metadata | `/api/{api_version}/support/tickets` |
| `/support/tickets` | `POST` | Submit a ticket using the no-JavaScript form; signed-in accounts need `write` | `/api/{api_version}/support/tickets` |
| `/support/tickets/{id}` | `GET` | View an authorized ticket conversation and lifecycle actions | `/api/{api_version}/support/tickets/{id}` |
| `/support/tickets/{id}` | `HEAD` | Ticket conversation metadata | `/api/{api_version}/support/tickets/{id}` |
| `/support/tickets/{id}/comments` | `POST` | Add a no-JavaScript reply; owners need `write`, support staff need `moderate` for another account's ticket | `/api/{api_version}/support/tickets/{id}/comments` |
| `/support/tickets/{id}/reopen` | `POST` | Reopen an owned resolved or closed ticket; owner needs `write` | `/api/{api_version}/support/tickets/{id}/reopen` |
| `/support/tickets/{id}/resolve` | `POST` | Resolve a ticket with a support response; support staff need `write` and need `moderate` for another account's ticket | `/api/{api_version}/support/tickets/{id}/resolve` |
| `/support/mode` | `POST` | Enter or exit support-agent mode | `/api/{api_version}/support/agents/me/mode` |
| `/support/verify` | `GET` | Validate and display guest ticket verification state without changing it | `/api/{api_version}/support/verify` |
| `/support/verify` | `POST` | Confirm guest email or post a guest ticket reply using the one-time email token and CSRF token | `/api/{api_version}/support/verify` |
| `/support/docs` | `GET` | Search public knowledge-base articles and categories | `/api/{api_version}/support/docs` |
| `/support/docs` | `HEAD` | Knowledge-base index metadata | `/api/{api_version}/support/docs` |
| `/support/docs` | `POST` | Create a support knowledge-base article | `/api/{api_version}/support/docs` |
| `/support/docs/{id}` | `GET` | Read a public or support-only knowledge-base article | `/api/{api_version}/support/docs/{id}` |
| `/support/docs/{id}` | `HEAD` | Knowledge-base article metadata | `/api/{api_version}/support/docs/{id}` |
| `/support/docs/{id}` | `POST` | Save an authorized article edit | `/api/{api_version}/support/docs/{id}` |

**Non-goals (explicit):**
- Docker Registry V1 protocol — deprecated since Docker 1.6 (2015), removed from Docker Hub, no modern client uses it; implementing it would be a security liability with zero real users
- LXD protocol support — Incus is the actively maintained fork; LXD reached end-of-life for community support
- Incus VM disk image scanning — scanning a VM disk image (`.qcow2`, `.img`) requires mounting the filesystem, which needs kernel privileges incompatible with a static binary deployment; container rootfs tarballs are scanned normally
- Client-side rendering — web UI is server-rendered; no JavaScript framework required
- Native mobile apps
- Built-in CI/CD pipeline execution (use webhooks to trigger external CI)
- Image build service involving Dockerfile execution or arbitrary RUN commands — requires a privileged container runtime on the server, conflicts with the single static binary model, and is an unacceptable attack surface; use webhooks to trigger external CI instead
- Helm chart repository (OCI-based Helm is in scope as it uses the same V2 API)
- Incus cluster federation or instance-to-instance live migration

### Roles & permissions

**System roles (global):**
- `admin` — full system control: user management, global config, audit logs, system-wide scan policies, push/promote to the global `library` registry, set the `is_pinned` editorial override on any public image (OCI or Incus), grant and revoke Verified Publisher status on any org or user, configure OIDC org → verified namespace mappings
- `support` — a custom regular-user role named `support` with `read`, `write`, and `moderate` permissions and no `delete`; can view, assign, comment on, and resolve all support tickets including verification-request and abuse-report categories; can see reporter identity on anonymous abuse reports; cannot access system config, user management, or scan policies
- `user` — default for all accounts after the first; manages their own registries and orgs

**Organization roles:**
- `owner` — full org control including member management and deletion
- `admin` — manage members, registries, and org settings; cannot delete the org or remove owners
- `member` — contribute to repositories within the org per per-registry grants

**Registry/repository grants (additive):**
- `read` — pull images and view metadata
- `write` — push images (implies read)
- `admin` — manage registry settings, tokens, and access rules (implies write)

**Special identities:**
- Robot/service accounts — non-human, scoped to specific registries or orgs; never have system-level roles; credentials auto-expire and must be rotated
- Guests (unauthenticated) — can browse/search/pull from any `public` registry; rate-limited per IP

**Visibility model:**
- Registry levels: `public` (world-readable), `organization` (org members only), `private` (explicit grants only), `internal` (authenticated users on this casreg instance)
- Repository visibility can tighten (never loosen) its parent registry's visibility
- Organization visibility: `public`, `internal`, `private`, `hidden`

**Invariants:**
- First registered user becomes the sole system admin; cannot be demoted while they are the only admin
- Org owner cannot remove themselves if they are the only owner
- Deleting a registry requires explicit confirmation and cascades to all contained repositories, tags, and blobs
- Robot accounts cannot be promoted to system roles under any circumstance
- Tags are mutable pointers scoped to their own namespace and repository; overwriting `{userB}/alpine:latest` (including after a cross-namespace copy) only updates that tag record and never affects any tag in another namespace — a user can only modify tags they have write permission on
- Blobs are immutable and content-addressed by SHA256 digest; ref_count tracks all references across all namespaces; a blob is only eligible for GC deletion when ref_count reaches zero — overwriting or deleting a tag in one namespace cannot cause blob deletion while any other namespace still holds a reference to that digest
- Verified Publisher status does not imply image security; scan results, signature status, and SBOM availability are independent signals; a verified namespace can still publish an image with critical CVEs

### Data model & sensitivity

**Sensitivity tiers:**

| Tier | Data | Handling |
|------|------|----------|
| Critical | Passwords (Argon2id hashes), signing secrets, API token values, OIDC client secrets, LDAP bind credentials, robot account tokens, SMTP password, S3 secret key | Never logged, never returned in API responses after creation, stored hashed or encrypted at rest |
| High | User email addresses, IP addresses from audit logs, webhook secrets, passkey credentials | Accessible only to the owning user and system admins; not included in public API responses |
| Medium | Image metadata, tag names, manifest digests, SBOM content, scan results, CVE data | Readable by anyone with read access to the repository |
| Low | Registry/org names, public image layers, documentation, knowledge base articles | Publicly accessible for public registries |

**Core entities:**
- `User` — id, username, email (unique), argon2id_password_hash, role, locked_until, passkey_credentials, 2fa_method, is_verified, verified_at, verified_by_user_id (null = auto-granted via OIDC; non-null = granted by a human admin), created_at
- `Organization` — id, name (unique), visibility, owner_user_id, quota_bytes, is_verified, verified_at, verified_by_user_id (null = auto-granted via OIDC org mapping; non-null = granted by a human admin), created_at
- `Registry` — id, org_id (nullable for personal), name, image_type (`oci` or `incus`), is_global (bool; at most one global OCI registry and one global Incus registry per casreg instance), visibility, immutable_tags, retention_policy, scan_policy, created_at
- `Repository` — id, registry_id, name, visibility (≤ parent), description, pull_count, is_pinned (admin override for spotlight), is_deprecated, deprecation_message, created_at
- `Tag` — id, repository_id, name, manifest_digest, pushed_by, pushed_at, immutable
- `Manifest` — id, repository_id, digest (sha256:…), media_type, size_bytes, config_digest, created_at
- `Blob` — digest (PK), size_bytes, stored_at, ref_count (for deduplication GC)
- `IncusImage` — id, registry_id, fingerprint (SHA256 of combined metadata+rootfs files, unique per registry), os, release, variant, arch, image_type (`container` or `vm`), metadata_size_bytes, rootfs_size_bytes, pull_count, is_pinned (admin override for spotlight), is_deprecated, deprecation_message, pushed_by, pushed_at
- `IncusAlias` — id, incus_image_id, name (alias string e.g. `oracle/7/default`), description
- `IncusOperation` — id, uuid (unique), operation_type, status (`running`/`success`/`failure`), error, created_at, updated_at; short-lived, pruned after 24 hours
- `Token` — id, user_id, name, hashed_value, scopes, expires_at, last_used_at
- `RobotAccount` — id, owner_type (user/org), owner_id, name, hashed_token, scopes, expires_at
- `ScanResult` — id, manifest_digest, scanner_version, db_version, scanned_at, vulnerabilities (JSONB), sbom_spdx (JSONB), sbom_cyclonedx (JSONB), secrets_found (bool)
- `Signature` — id, manifest_digest, payload_type (cosign/notation), keyless (bool), cert_subject, rekor_log_id, verified_at
- `AuditLog` — id, actor_type (user/robot/guest), actor_id, action, resource_type, resource_id, ip_addr, user_agent, created_at; append-only, no UPDATE/DELETE
- `WebhookConfig` — id, owner_type, owner_id, url, hmac_secret_hash, events, active
- `SupportTicket` — id, reporter_user_id, assignee_user_id, status (`open`/`in-progress`/`waiting-for-user`/`resolved`/`closed`), priority (`low`/`medium`/`high`/`critical`), category (`technical`/`abuse-report`/`verification-request`/`other`), title, body, resource_type, resource_id (nullable; links ticket to a registry/repo/org/user), anonymous_report (bool; hides reporter identity from non-admins), created_at, updated_at
- `TicketComment` — id, ticket_id, author_user_id, body, created_at
- `KBArticle` — id, category, title, body (markdown), author_user_id, published, created_at, updated_at
- `Issue` — id, repository_id, author_user_id, assignee_user_id, title, body, status (`open`/`closed`), created_at, updated_at
- `IssueComment` — id, issue_id, author_user_id, body, created_at
- `IssueLabel` — id, repository_id, name, color, description
- `ProxyCache` — id, name, upstream_url, upstream_auth_secret_ref, ttl_hours, last_synced_at
- `ReplicationRule` — id, name, source (local or remote url), dest (local or remote url), filter_pattern, trigger (push/schedule), enabled
- `Star` — id, user_id, resource_type (`oci_repo` or `incus_image`), resource_id, created_at; unique per (user_id, resource_type, resource_id)
- `PullStat` — resource_type, resource_id, date (day bucket), pull_count; daily aggregation used for time-series analytics and rolling-window Most Pulled ranking
- `Notification` — id, user_id, event_type, resource_type, resource_id, message, read, created_at; in-app inbox entries; casreg-specific event types extend the base framework defined in AI.md
**Additional exact reserved names (ships with the binary and supplements AI.md's shared list):**

These protected image and vendor names are reserved exactly, after the normalization defined in AI.md. They apply to every public name kind; there are no glob, fuzzy, or edit-distance matches, and operators cannot add or remove entries at runtime.

*Official image names:*
`alpine`, `ubuntu`, `debian`, `centos`, `fedora`, `rocky`, `almalinux`, `busybox`, `scratch`, `nginx`, `apache`, `httpd`, `caddy`, `traefik`, `haproxy`, `redis`, `memcached`, `mysql`, `mariadb`, `postgres`, `postgresql`, `mongodb`, `mongo`, `cassandra`, `elasticsearch`, `opensearch`, `influxdb`, `node`, `python`, `ruby`, `golang`, `rust`, `php`, `openjdk`, `dotnet`, `perl`, `swift`, `wordpress`, `drupal`, `ghost`, `nextcloud`, `jenkins`, `registry`, `vault`, `consul`, `rabbitmq`, `kafka`, `nats`, `prometheus`, `grafana`, `portainer`, `minio`, `etcd`, `coredns`, `docker`, `moby`

*Vendor and organization names:*
`google`, `microsoft`, `amazon`, `aws`, `azure`, `apple`, `meta`, `facebook`, `github`, `gitlab`, `bitbucket`, `atlassian`, `hashicorp`, `canonical`, `redhat`, `suse`, `docker`, `kubernetes`, `k8s`, `cncf`, `mozilla`, `cloudflare`, `fastly`, `bitnami`, `chainguard`, `linuxfoundation`, `apache`, `eclipse`

### Trust boundaries & external services

**Trusted (inside the trust boundary):**
- Local database (SQLite/PostgreSQL/MySQL/MSSQL) — connection string from config only; never from user input
- Local blob storage or administrator-configured S3/NFS — paths validated and jail-checked against storage root
- Configured upstream OIDC/LDAP providers — certificates verified; JWTs validated against provider's JWKS endpoint
- Internal loopback and RFC 1918 ranges for X-Forwarded-For when `trusted_proxies` is set by an admin

**Untrusted (outside the trust boundary):**
- All HTTP request bodies from anonymous users and authenticated users alike — fully validated and size-limited
- Image layer content — treated as untrusted binary data; never executed; stored by digest only
- OCI manifest JSON — parsed and schema-validated; untrusted field values never interpolated into queries or shell commands
- Upstream pull-through registry responses — content verified by digest before serving to clients; TLS certs required
- Webhook endpoint URLs — SSRF-checked against a blocklist of internal IP ranges before delivery
- OIDC/OAuth2 authorization codes and access tokens from external providers — validated but treated as untrusted input until signature is verified
- `lxd.tar.xz` content pushed by any user — treated as an untrusted archive; only `metadata.yaml` is extracted; all template path entries are validated against path traversal before any file operation; archive is never executed
- `metadata.yaml` field values (os, release, variant, arch, type) — stored as opaque strings, length-limited, never interpolated into queries, commands, or file paths

**External service failure modes:**

| Service | Failure mode | Behavior |
|---------|-------------|----------|
| SMTP | Unavailable | Notification falls back to in-app inbox; no error surfaced to end user |
| Redis/Valkey | Unavailable | Real-time WebSocket features degrade gracefully; rate limiting falls back to in-memory |
| OIDC provider | Unavailable | SSO login fails with a user-visible error; password login still available |
| LDAP/AD | Unavailable | LDAP users cannot log in; local accounts unaffected |
| Upstream proxy registry | Unavailable | Pull-through returns 502; local cache hit still serves successfully |
| Trivy DB update | Unavailable | Scanning uses cached DB (air-gapped mode); scan is not blocked |
| Rekor/Fulcio (Sigstore) | Unavailable | Keyless verification fails closed (image treated as unverified); error surfaced via scan result |

### Threat model & abuse cases

**Primary assets being protected:**
- Private image layers and manifests (confidentiality)
- Image integrity — layers must match their declared SHA256 digest (integrity)
- Auth credentials: passwords, API tokens, robot tokens, OIDC secrets (confidentiality)
- Audit log — must remain append-only and tamper-evident (integrity)
- The registry's blob storage — must not be used as arbitrary file storage (availability/abuse)

**Trusted vs untrusted inputs:**

| Input | Trust level |
|-------|-------------|
| Admin-set config file / environment variables | Trusted |
| Database content written by casreg itself | Trusted |
| Authenticated user API requests (after token validation) | Partially trusted — still validated |
| Anonymous HTTP requests | Untrusted |
| Image layer bytes | Untrusted — verified by digest only |
| OCI manifest JSON | Untrusted — parsed and schema-validated |
| Upstream pull-through responses | Untrusted — digest-verified before serving |
| OIDC/OAuth2 callbacks | Untrusted until signature verified |
| Webhook delivery responses | Irrelevant — casreg is the sender, not the receiver |

**Attacker/abuser goals:**
- Exfiltrate private image content without authorization
- Push malicious images to public registries for supply-chain poisoning
- Use the registry as a free blob CDN by pushing arbitrary binary data
- Credential stuffing against user accounts
- Abuse pull-through cache to pivot to internal network (SSRF)
- Forge or strip image signatures to bypass signature enforcement policy
- Exhaust storage quota of other users/orgs
- Inject malicious content via image metadata (manifest labels, tag names)
- Scrape all public images for secrets embedded in layers

**Abuse cases and required defenses:**

| Abuse case | Defense |
|------------|---------|
| Credential stuffing | Argon2id for every password verification; account lockout after 5 failures for 15 min; constant-time comparison for all token checks |
| Scraping of public images | Per-IP rate limiting for anonymous requests (100 req/hour default); exponential backoff on 429 |
| Blob storage abuse (arbitrary file upload) | Blobs only accepted via the standardized Docker V2 upload endpoint; media type validated; digest verified against declared SHA256 |
| SSRF via pull-through or webhook URLs | Webhook and proxy upstream URLs blocked against RFC 1918, loopback, link-local, and metadata ranges before any outbound connection |
| Supply-chain poisoning via push | Scan gates block push or pull above configured CVE severity; signature enforcement per-registry; tag immutability prevents overwrite |
| Path traversal in storage | Blob paths are derived solely from the hex SHA256 digest; never from user-supplied filenames |
| Manifest injection (YAML/JSON fields) | Manifests parsed with strict schema validation; all string fields are stored as opaque values, never interpolated |
| Secret leakage in image layers | Trufflehog-based secret scanning on push; result surfaced in scan report; policy gate can block pull |
| Quota exhaustion by one org/user | Per-user, per-org, per-registry, and per-repo hard quota limits with configurable grace periods |
| Namespace squatting / typosquatting | Fixed AI.md reserved-name rules plus casreg's additional exact image/vendor names prevent protected names from being registered across all public name kinds; no fuzzy matching is performed |
| Audit log tampering | AuditLog table has no UPDATE or DELETE grants in the ORM layer; application code only calls INSERT |
| Forged HMAC on webhooks | Outgoing webhooks signed with HMAC-SHA256 using a per-hook secret; receivers advised to verify |
| JWT secret compromise | JWT secret is auto-generated on first run if not set; minimum 256 bits enforced; never logged |
| Replay of API tokens | Tokens are stored hashed (SHA256); raw value shown only once at creation; no plaintext ever persisted |
| Tar-slip via malicious lxd.tar.xz | Template path entries inside lxd.tar.xz validated against path traversal (no `..` components, no absolute paths) before extraction; metadata.yaml extracted to memory only, never written to a user-controlled path |
| Large VM image upload exhausting storage | Per-user and per-org quota limits enforced before accepting any Incus image upload; push rejected if remaining quota would be exceeded |
| Malicious rootfs tarball | Incus container rootfs tarballs scanned by Trivy on push; configurable CVE severity gate can block finalization; rootfs bytes stored opaquely and never executed by casreg |

### Security decisions & exceptions

- **Public anonymous access is intentional** — unauthenticated users can browse, search, and pull from `public` registries. This is the product's core value proposition (replacing Docker Hub's anonymous pull model). Rate limiting and digest-verified blob delivery are the controls.
- **Tag immutability is opt-in per registry** — some workflows (e.g., rolling `latest`) require mutable tags. Immutability is a per-registry setting, not a global default, to avoid breaking standard CI workflows out of the box.
- **SQLite in WAL mode is the default database** — chosen for zero-config first-run. Operators moving to production scale are expected to migrate to PostgreSQL. The in-app migration wizard enforces this.
- **Docker Registry V1 protocol is explicitly excluded** — V1 uses MD5 checksums for layer verification and has no content-addressable model. Implementing it would require deliberately weakening the integrity model. All Docker clients since version 1.6 (April 2015) use V2.
- **Single static binary distribution** — eliminates entire classes of glibc/musl version mismatch vulnerabilities and enables minimal container images. All embedded security tools (scanner, signature verifier, SBOM generator, secret scanner) must be available without external runtime dependencies.
- **OIDC/OAuth2 redirect URIs are admin-configured** — the allowed redirect URI list is never derived from user input. Authorization code flow only; implicit flow is disabled.
- **SSRF protection applies to all outbound connections casreg initiates** — pull-through upstream URLs, webhook delivery targets, and OIDC discovery endpoints are all checked against an internal-IP blocklist before connection. The blocklist includes RFC 1918, loopback, link-local (169.254/16), and the AWS metadata endpoint (169.254.169.254).
- **Passkey/WebAuthn is optional and admin-toggleable** — organizations that require FIDO2 can enforce it; those with hardware constraints can disable it. This is a UX tradeoff, not a security downgrade, because password + token auth is still available.
- **Replication and pull-through always verify TLS** — no option to skip certificate verification; operators who need self-signed certs on upstream registries must add the CA to the system trust store.
- **VM disk image scanning is excluded** — scanning a VM disk image (`.qcow2`, `.img`, `.vhd`) requires mounting the filesystem, which demands kernel-level privileges incompatible with a static binary deployed in an unprivileged container. Incus container rootfs tarballs are scanned normally by Trivy.
- **Incus metadata is stored, never interpolated** — os, release, variant, arch, and type values extracted from `metadata.yaml` are stored as opaque database strings and displayed verbatim in the UI; they are never used to construct file paths, shell commands, or database queries.
- **Template entries in lxd.tar.xz are path-traversal-validated** — the Incus image format allows template files inside the metadata archive; every path entry is checked for `..` components and absolute prefixes before any extraction; violating entries cause the push to be rejected with a descriptive error.

### API routes

Native JSON routes use `/api/{api_version}` and follow
AI.md PART 14 response, pagination, content-negotiation, and error contracts.
The Docker Registry V2 and Incus routes below are protocol compatibility
surfaces and retain their externally specified paths and wire formats.

| Method | Path | Auth | Permission | Purpose | GraphQL field | Request / response summary |
| -------- | ------ | ------ | ---------- | --------- | --------------- | ---------------------------- |
| `GET` | `/v2/` | Public or bearer token | - | Advertise Docker Registry V2 support | Compatibility | Empty registry-version response with supported API headers |
| `GET` | `/v2/{name}/manifests/{reference}` | Public for public content; otherwise repository read grant | - | Fetch a manifest or index | Compatibility | Returns validated manifest bytes and digest/content-type headers |
| `PUT` | `/v2/{name}/manifests/{reference}` | Repository write grant | - | Store a manifest or index | - | Accepts manifest bytes; returns the verified digest |
| `DELETE` | `/v2/{name}/manifests/{reference}` | Repository write grant | - | Delete a mutable manifest reference | - | Returns protocol success or a registry error document |
| `GET` | `/v2/{name}/blobs/{digest}` | Public for public content; otherwise repository read grant | - | Fetch a content-addressed blob | Compatibility | Streams bytes verified against the requested SHA-256 digest |
| `DELETE` | `/v2/{name}/blobs/{digest}` | Repository write grant | - | Delete an unreferenced blob | - | Returns success only when no manifest references the blob |
| `POST` | `/v2/{name}/blobs/uploads` | Repository write grant | - | Start a resumable blob upload | - | Returns upload location and opaque upload identifier |
| `GET` | `/v2/{name}/blobs/uploads/{uuid}` | Repository write grant | - | Read upload progress | Compatibility | Returns upload offset and protocol location headers |
| `PATCH` | `/v2/{name}/blobs/uploads/{uuid}` | Repository write grant | - | Append an upload chunk | - | Accepts bounded bytes and returns the next upload offset |
| `PUT` | `/v2/{name}/blobs/uploads/{uuid}` | Repository write grant | - | Finalize and verify a blob upload | - | Accepts the declared digest; returns the verified blob location |
| `DELETE` | `/v2/{name}/blobs/uploads/{uuid}` | Repository write grant | - | Cancel an upload | - | Removes temporary upload state and returns protocol success |
| `GET` | `/v2/{name}/tags/list` | Public for public content; otherwise repository read grant | - | List repository tags | Compatibility | Returns paginated tag names and the repository name |
| `GET` | `/v2/{name}/referrers/{digest}` | Public for public content; otherwise repository read grant | - | List OCI referrers | Compatibility | Returns an OCI index of artifacts referring to the subject digest |
| `GET` | `/v2/_catalog` | Admin or public-catalog policy | - | List repositories in the global registry | Compatibility | Returns paginated repository names |
| `GET` | `/1.0` | Public | - | Return Incus-compatible server metadata | Compatibility | Returns the Incus server information envelope |
| `GET` | `/1.0/images` | Public for public images; otherwise read grant | - | List Incus images | Compatibility | Returns image metadata and aliases in the Incus response envelope |
| `POST` | `/1.0/images` | Registry write grant | - | Start an Incus image upload | - | Accepts image metadata and file-transfer mode; returns an operation UUID |
| `GET` | `/1.0/images/{fingerprint}` | Public for public images; otherwise read grant | - | Read Incus image metadata | Compatibility | Returns metadata for the requested fingerprint |
| `DELETE` | `/1.0/images/{fingerprint}` | Registry write grant | - | Delete an Incus image | - | Deletes metadata and releases storage references when permitted |
| `GET` | `/1.0/images/{fingerprint}/export` | Public for public images; otherwise read grant | - | Download an Incus image | Compatibility | Streams metadata and rootfs files |
| `GET` | `/1.0/operations/{uuid}` | Operation owner or admin | - | Poll an asynchronous Incus operation | Compatibility | Returns status, progress, error, and completion metadata |
| `GET` | `/streams/v1/index.json` | Public | - | Browse the public simplestreams catalog | Compatibility | Returns the generated simplestreams index |
| `GET` | `/streams/v1/images.json` | Public | - | Browse public Incus images | Compatibility | Returns the simplestreams image metadata document |
| `GET` | `/api/{api_version}/registries` | Authenticated user | - | List registries accessible to the caller | Authenticated | Returns paginated registry metadata and grants |
| `POST` | `/api/{api_version}/registries` | Authenticated user | - | Create a registry | - | Accepts name, type, visibility, and policy; returns registry metadata |
| `GET` | `/api/{api_version}/registries/{registry}` | Public if visible; otherwise read grant | - | Read a registry | apiV1RegistriesByRegistry | Returns registry metadata and repository summaries |
| `PATCH` | `/api/{api_version}/registries/{registry}` | Registry admin grant | - | Update registry settings | - | Accepts validated visibility, immutability, retention, scan, and quota policy |
| `DELETE` | `/api/{api_version}/registries/{registry}` | Registry admin grant with reauthentication | - | Delete a registry | - | Requires explicit confirmation and returns deletion status |
| `GET` | `/api/{api_version}/registries/{registry}/repositories` | Public if visible; otherwise read grant | - | List repositories | apiV1RegistriesByRegistryRepositories | Returns paginated repository metadata |
| `POST` | `/api/{api_version}/registries/{registry}/repositories` | Registry write grant | - | Create a repository | - | Accepts a repository name and description; returns repository metadata |
| `GET` | `/api/{api_version}/registries/{registry}/repositories/{repository}` | Public if visible; otherwise read grant | - | Read a repository | apiV1RegistriesByRegistryRepositoriesByRepository | Returns metadata, tags, scan status, signature status, and counts |
| `PATCH` | `/api/{api_version}/registries/{registry}/repositories/{repository}` | Repository admin grant | - | Update repository settings | - | Accepts description, visibility, and deprecation fields |
| `DELETE` | `/api/{api_version}/registries/{registry}/repositories/{repository}` | Repository admin grant with reauthentication | - | Delete a repository | - | Requires confirmation and returns deletion status |
| `GET` | `/api/{api_version}/registries/{registry}/repositories/{repository}/tags` | Public if visible; otherwise read grant | - | List tags and metadata | apiV1RegistriesByRegistryRepositoriesByRepositoryTags | Returns paginated tag, digest, size, platform, and push-time summaries |
| `DELETE` | `/api/{api_version}/registries/{registry}/repositories/{repository}/tags/{tag}` | Repository write grant | - | Delete a tag | - | Removes only the selected tag reference and returns success |
| `POST` | `/api/{api_version}/registries/{registry}/repositories/{repository}/tags/{tag}/scans` | Repository write grant | - | Request an image scan | - | Queues a scan and returns its operation identifier and state |
| `GET` | `/api/{api_version}/registries/{registry}/repositories/{repository}/tags/{tag}/scans` | Public if visible; otherwise read grant | - | Read scan results | apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTagScans | Returns severity totals and vulnerability details |
| `POST` | `/api/{api_version}/images/copies` | Read grant on source and write grant on destination | - | Copy an OCI or Incus image between namespaces | - | Accepts source/destination references; returns new metadata references without copying blob data |
| `POST` | `/api/{api_version}/images/manifest-indexes` | Write grant for the destination repository | - | Assemble a multi-architecture manifest index | - | Accepts existing manifest references; returns the index digest |
| `POST` | `/api/{api_version}/server/{admin_path}/global-images/{image}/promotions` | Server admin | - | Promote a public image into the global registry | - | Accepts a source reference; returns the promoted reference and digest |
| `GET` | `/api/{api_version}/search` | Public | - | Search public registries and images | apiV1Search | Accepts query and image type/OS/architecture filters; returns paginated results |
| `GET` | `/api/{api_version}/discovery/spotlight` | Public | - | List Spotlight images | apiV1DiscoverySpotlight | Returns the daily ranked public image summaries |
| `GET` | `/api/{api_version}/discovery/newest` | Public | - | List recent public images | apiV1DiscoveryNewest | Returns images from the prior seven days not already in Spotlight |
| `GET` | `/api/{api_version}/discovery/most-pulled` | Public | - | List popular public images | apiV1DiscoveryMostPulled | Returns rolling 30-day leaders not already in higher-priority sections |
| `POST` | `/api/{api_version}/images/{image}/stars` | Authenticated user | - | Star a public image | - | Creates the caller's unique star and returns the updated count |
| `DELETE` | `/api/{api_version}/images/{image}/stars` | Star owner | - | Remove the caller's star | - | Removes the star and returns the updated count |
| `GET` | `/api/{api_version}/images/{resource_type}/{image_id}/pull-stats` | Image maintainer or server admin | - | Read image adoption statistics | Authenticated | `resource_type` is `oci_repo` or `incus_image`; accepts `range=weekly` or `range=monthly` and returns daily time-series buckets |
| `GET` | `/api/{api_version}/server/{admin_path}/storage` | Server admin | - | Inspect storage and reclaimable blobs | Authenticated | Returns storage totals and unreferenced blob summaries |
| `POST` | `/api/{api_version}/server/{admin_path}/storage/garbage-collections` | Server admin with reauthentication | - | Start garbage collection | - | Accepts explicit confirmation; returns a queued operation |
| `GET` | `/api/{api_version}/server/{admin_path}/scheduled-tasks` | Server admin | - | Inspect background task state | Authenticated | Returns each task's last and next run plus status |
| `GET` | `/api/{api_version}/server/{admin_path}/replication-rules` | Server admin | - | List replication rules | Authenticated | Returns rule configuration and latest run state |
| `POST` | `/api/{api_version}/server/{admin_path}/replication-rules` | Server admin | - | Create a replication rule | - | Accepts source, destination, filter, trigger, and enabled state |
| `PATCH` | `/api/{api_version}/server/{admin_path}/replication-rules/{id}` | Server admin | - | Update a replication rule | - | Accepts validated rule fields; returns updated rule state |
| `DELETE` | `/api/{api_version}/server/{admin_path}/replication-rules/{id}` | Server admin | - | Delete a replication rule | - | Deletes the rule and returns success |
| `GET` | `/api/{api_version}/server/{admin_path}/webhooks` | Server admin | - | List webhooks | Authenticated | Returns endpoint metadata without secret values |
| `POST` | `/api/{api_version}/server/{admin_path}/webhooks` | Server admin | - | Create a webhook | - | Accepts URL, events, and secret; returns secret once and webhook metadata |
| `PATCH` | `/api/{api_version}/server/{admin_path}/webhooks/{id}` | Server admin | - | Update webhook settings | - | Accepts validated URL/events/enabled fields; returns metadata |
| `DELETE` | `/api/{api_version}/server/{admin_path}/webhooks/{id}` | Server admin | - | Delete a webhook | - | Deletes the webhook and returns success |
| `GET` | `/api/{api_version}/support/tickets` | User/support/admin | - | List support tickets | Authenticated | Users see their own; support/admin see queues; returns paginated tickets |
| `POST` | `/api/{api_version}/support/tickets` | User with write/support/admin | - | Create a support ticket | - | Accepts title, description, priority, and category |
| `GET` | `/api/{api_version}/support/tickets/{id}` | Ticket owner/support/admin | - | Read a ticket thread | Authenticated | Returns ticket fields and visible comments |
| `PUT` | `/api/{api_version}/support/tickets/{id}` | Ticket owner with write before assignment or admin | - | Update ticket fields | - | Accepts title, description, and category; returns updated ticket state |
| `DELETE` | `/api/{api_version}/support/tickets/{id}` | Admin | - | Delete a ticket | - | Deletes the selected ticket and returns success |
| `POST` | `/api/{api_version}/support/tickets/{id}/comments` | Ticket owner with write/support/admin | moderate | Add a comment or internal note | - | Owner replies require `write`; support replies on another account's ticket also require `moderate`; accepts body and internal flag |
| `PUT` | `/api/{api_version}/support/tickets/{id}/comments/{comment_id}` | Comment author within five minutes | - | Edit a comment | - | Accepts replacement body; returns the edited comment |
| `DELETE` | `/api/{api_version}/support/tickets/{id}/comments/{comment_id}` | Admin | - | Delete a comment | - | Deletes the selected comment and returns success |
| `POST` | `/api/{api_version}/support/tickets/{id}/assign` | Support/admin | moderate | Assign a ticket | - | Support staff need `write` and need `moderate` when the ticket belongs to another account; accepts an agent ID and returns the updated assignment |
| `POST` | `/api/{api_version}/support/tickets/{id}/resolve` | Support/admin | moderate | Resolve a ticket | - | Support staff need `write` and need `moderate` when the ticket belongs to another account; accepts resolution text and returns the resolved ticket |
| `POST` | `/api/{api_version}/support/tickets/{id}/close` | Support/admin | moderate | Close a ticket | - | Support staff need `write` and need `moderate` when the ticket belongs to another account; returns the closed ticket state |
| `POST` | `/api/{api_version}/support/tickets/{id}/reopen` | Ticket owner with write/admin | - | Reopen a ticket | - | Returns the reopened ticket state |
| `POST` | `/api/{api_version}/support/tickets/{id}/attachments` | Ticket owner with write/support/admin | moderate | Upload an attachment | - | Support staff uploading to another account's ticket need `moderate`; accepts bounded multipart content and returns attachment metadata |
| `GET` | `/api/{api_version}/support/tickets/{id}/attachments/{attachment_id}` | Ticket owner/support/admin | - | Download an attachment | Authenticated | Streams the authorized attachment with private cache headers |
| `POST` | `/api/{api_version}/support/tickets/drafts` | Authenticated user with write | - | Create a ticket draft | - | Accepts partial ticket fields; drafts remain private to their owner |
| `PUT` | `/api/{api_version}/support/tickets/drafts/{id}` | Draft owner | - | Save a ticket draft | - | Replaces the draft fields while it remains unsubmitted |
| `POST` | `/api/{api_version}/support/tickets/{id}/submit` | Draft owner with write | - | Submit a ticket draft | - | Publishes a complete draft to the support queue |
| `POST` | `/api/{api_version}/support/guest-tickets` | Public | - | Create a guest ticket | - | Creates a pending draft and emails an address-verification link |
| `GET` | `/api/{api_version}/support/verify` | Public bearer link | - | Read guest email verification and ticket status without changing it | Authenticated | A one-time capability token is required in the Authorization bearer header or query parameter; GraphQL does not accept token-gated reads |
| `POST` | `/api/{api_version}/support/verify` | Public bearer link | Confirm guest email or post a ticket reply | - | Accepts `action=verify\|reply`; uses the one-time token from the Authorization bearer header or query parameter |
| `POST` | `/api/{api_version}/support/bot/prescreen` | Public | - | Get deterministic support suggestions | - | Accepts an issue description and prior attempts; does not create a ticket |
| `GET` | `/api/{api_version}/support/docs` | Public for public articles; support/admin for internal articles | - | List knowledge-base articles | apiV1SupportDocs | Accepts category/search/page filters; returns article summaries |
| `GET` | `/api/{api_version}/support/docs/{id}` | Public for public articles; support/admin for internal articles | - | Read an article | apiV1SupportDocsById | Returns sanitized Markdown source and rendered article metadata |
| `POST` | `/api/{api_version}/support/docs` | Support/admin | - | Create a knowledge-base article | - | Accepts article metadata and Markdown body; returns article metadata |
| `PUT` | `/api/{api_version}/support/docs/{id}` | Support/admin | - | Update a knowledge-base article | - | Accepts article fields and Markdown body; returns updated article metadata |
| `DELETE` | `/api/{api_version}/support/docs/{id}` | Admin | - | Archive an article | - | Archives the selected article and returns success |
| `GET` | `/api/{api_version}/support/chat/status` | Public | - | Check live-chat availability | apiV1SupportChatStatus | Returns availability and wait-time estimate |
| `POST` | `/api/{api_version}/support/chat/sessions` | User with write/support/admin | - | Start a chat session | - | Accepts the pre-chat fields; returns session metadata |
| `GET` | `/api/{api_version}/support/chat/sessions/{id}` | Session owner or support agent | - | Upgrade the authorized connection to a WebSocket for live chat | Authenticated | WebSocket messages carry validated chat events and acknowledgments |
| `POST` | `/api/{api_version}/support/chat/sessions/{id}/end` | Session owner or support agent | moderate | End a chat session | - | Session owners need `write`; support staff ending another account's session also need `moderate` |
| `POST` | `/api/{api_version}/support/chat/sessions/{id}/transfer` | Support/admin | moderate | Transfer a chat session | - | Support staff need `write` and need `moderate` when the session belongs to another account; accepts a target agent ID and returns updated assignment |
| `GET` | `/api/{api_version}/support/canned` | Support/admin | - | List canned responses | Authenticated | Returns system and caller-owned responses |
| `POST` | `/api/{api_version}/support/canned` | Support/admin | - | Create a canned response | - | Accepts title, content, category, and availability; returns response metadata |
| `PUT` | `/api/{api_version}/support/canned/{id}` | Admin for system responses; author for personal responses | - | Update a canned response | - | Accepts editable fields; returns updated response metadata |
| `DELETE` | `/api/{api_version}/support/canned/{id}` | Admin for system responses; author for personal responses | - | Delete a canned response | - | Deletes the permitted response and returns success |
| `GET` | `/api/{api_version}/support/agents` | Support/admin | - | List support agents | Authenticated | Returns agent display names and availability |
| `PUT` | `/api/{api_version}/support/agents/me/status` | Support/admin | - | Update the caller's availability | - | Accepts availability state; returns updated status |
| `PUT` | `/api/{api_version}/support/agents/me/mode` | Support/admin | - | Toggle the caller's support mode | - | Accepts enabled state and updates queue visibility |
| `GET` | `/api/{api_version}/support/metrics` | Admin | - | Read support metrics | Authenticated | Returns aggregate queue, SLA, response-time, and resolution metrics |
| `GET` | `/api/{api_version}/notifications` | Authenticated user | self-service | Read the caller's in-app notifications | Authenticated | Returns paginated notification metadata |
| `PATCH` | `/api/{api_version}/notifications/{id}` | Notification owner | self-service | Mark a notification read | - | Accepts read state and returns updated notification |
| `PATCH` | `/api/{api_version}/users/me/notification-preferences` | Authenticated user | self-service | Update event delivery preferences | - | Accepts per-event email/in-app choices and returns normalized preferences |
| `GET` | `/api/{api_version}/orgs/{slug}/email` | Organization owner/admin | - | Read the organization's verified and pending email state | Authenticated | Returns email, verification status, and pending email; never returns the verification token |
| `PUT` | `/api/{api_version}/orgs/{slug}/email` | Organization owner/admin | - | Set, replace, or remove the organization email | - | Accepts an email address or `null`; replacing an address starts one-time verification and sends a message when SMTP is available |
| `GET` | `/api/{api_version}/orgs/{slug}/email/preferences` | Organization owner/admin | - | Read organization email routing and notice preferences | Authenticated | Returns owner routing and per-event notice preferences |
| `PUT` | `/api/{api_version}/orgs/{slug}/email/preferences` | Organization owner/admin | - | Update organization email routing and notice preferences | - | Accepts `use_owner_email` and event preference booleans; returns the normalized saved preferences |

Every native route uses AI.md's standard JSON envelope and RFC 7807 errors;
the payload summaries above describe product data, while AI.md defines the
wire-level response shape. All list routes use AI.md pagination. Routes marked
public still apply rate limits and visibility checks. Browser mutations require
the server session and CSRF protection; bearer-token API calls use the
documented scoped token permissions.
