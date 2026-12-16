# Support guide

## Open a request

Sign in and open [Support tickets](/support/tickets). Creating a ticket requires
the `write` permission on your regular-user role; the built-in `user` role is
read-only for tickets. Choose a category and priority, then describe the
expected result, what happened, and steps that reproduce the problem. Do not
include passwords, recovery codes, or API tokens.
Guests can submit a request at `POST /api/v1/support/guest-tickets`. Opening
the one-time email link only displays the verification form; it does not
change ticket state. Confirm with a CSRF-protected `POST /support/verify`
using `action=verify` and the link's `token` query parameter. Authenticated
users can save drafts with `POST
/api/v1/support/tickets/drafts`, update them with `PUT
/api/v1/support/tickets/drafts/{id}`, then submit with `POST
/api/v1/support/tickets/{id}/submit`.

After verification, guests can view the ticket and post replies using the same
email link. Submit a form-encoded `action=reply` and `comment` to
`POST /support/verify?token=…`, or JSON `action=reply` and `comment` to
`POST /api/v1/support/verify` with the link token in the `Authorization: Bearer`
header. Browser forms must include the CSRF token issued with the verification
page. API `GET /api/v1/support/verify` accepts the token in the same Bearer
header and only reads ticket state; it never confirms the email.

## Follow the conversation

The ticket page shows public replies and the current status. Reply in the same
thread when support asks for more information. Staff-only notes are visible to
support staff and are not shown in the customer conversation.

Tickets can be open, in progress, awaiting a user reply, awaiting an agent,
resolved, or closed. A ticket owner can reopen a resolved or closed ticket.
Closed tickets are read-only until reopened.

## API access

Authenticated clients can list tickets with `GET /api/v1/support/tickets`.
Creating one with `POST /api/v1/support/tickets` requires the `write` permission.
List requests accept `page`
and `per_page` (default 1 and 20; maximum page size 100). Ticket details and
conversation actions are available under `/api/v1/support/tickets/{id}`.
See the [HTTP API reference](/server/docs/swagger) for request fields, pagination
links, and staff-only actions.

## Knowledge base and chat

Search public help articles at `/support/docs`; support agents can enter support
mode to search internal articles and write drafts. Article CRUD is available
under `/api/v1/support/docs`. Authenticated users can check `/api/v1/support/chat/status`
and create a chat session when an agent is available. Messages are persisted
and can be retrieved from the session endpoint. Support agents can set presence
with `PUT /api/v1/support/agents/me/status` and manage canned responses under
`/api/v1/support/canned`.
