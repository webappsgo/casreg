# HTTP API

The default API prefix is `/api/v1`; change the version with
`CASREG_API_VERSION`. JSON request and response shapes are defined by the
handlers and are not yet published as a stable contract. Routes under the
authenticated group require a valid bearer token. Authentication and public
documentation routes do not require one. Server administration endpoints
require an admin session and server-admin role.

## Health and documentation

| Method | Path | Access |
|---|---|---|
| GET | `/server/healthz` | Public health page |
| GET | `/api/healthz` | Public health page alias |
| GET | `/api/{version}/server/healthz` | Public health page |
| GET | `/api/{version}/server/healthz.txt` | Public health page |
| GET | `/server/docs` and `/server/docs/{id}` | Documentation page |
| GET | `/api/{version}/support/docs` | Public document listing |
| GET | `/api/{version}/support/docs/{id}` | Public document |
| GET | `/swagger/*` | Swagger UI handler; configured redirect target is not currently served |
| GET | `/metrics` | Currently returns unauthorized; metrics are not available |

## Authentication

| Method | Path | Access |
|---|---|---|
| POST | `/api/{version}/auth/login` | Public |
| POST | `/api/{version}/auth/register` | Public (subject to configuration) |
| POST | `/api/{version}/auth/refresh` | Public |

## Account and tokens

| Methods | Paths | Access |
|---|---|---|
| GET, PUT | `/users/me` | Authenticated |
| POST | `/users/me/password` | Authenticated |
| GET | `/users/{id}` | Authenticated |
| GET, POST | `/tokens` | Authenticated |
| DELETE | `/tokens/{id}` | Authenticated |
| POST | `/tokens/{id}/rotate` | Authenticated |

## Organizations

Authenticated routes: `GET, POST /organizations`, `GET, PUT, DELETE
/organizations/{name}`, `POST, GET /organizations/{name}/members`, and
`DELETE /organizations/{name}/members/{username}`.

## Registries, repositories, tags, and scans

Authenticated routes:

- Registries: `GET, POST /registries`; `GET, PUT, DELETE /registries/{name}`.
- Repositories: `GET, POST /registries/{registry}/repositories`;
  `GET, PUT, DELETE /registries/{registry}/repositories/{repo}`.
- Tags: `GET /registries/{registry}/repositories/{repo}/tags` and
  `GET, DELETE /registries/{registry}/repositories/{repo}/tags/{tag}`.
- Scan requests: `POST .../{tag}/scan`; results: `GET .../{tag}/scan-results`.

A scan request currently records/queues a scan job; it does not run a scanner.

## Support tickets

Authenticated routes: `GET, POST /support/tickets`,
`GET /support/tickets/{id}`, and `POST /support/tickets/{id}/comments`.

## Server administration API

The default server administration prefix is
`/api/{version}/server/administration`. Routes require server-admin privileges:

- `GET, POST /users`; `PUT, DELETE /users/{id}`
- `GET /organizations`
- `GET /registries`
- `GET /system/stats`
- `POST /system/cleanup`

Replace `administration` with `CASREG_ADMIN_PATH` when customized.

## OCI Distribution V2

The server mounts a partial OCI Distribution V2 API under `/v2/`, with
manifest, blob, blob-upload, and tag-list operations. Current route patterns
accept exactly one path segment for `{registry}` and one for `{repository}`;
nested repository names are not handled by these routes. Registry authorization
uses optional authentication, so the effective public/private behavior depends
on registry configuration and handler policy. This implementation is not yet
documented as a complete OCI Distribution conformance implementation.
