# Support guide

## Open a request

Sign in and open [Support tickets](/support/tickets). Choose a category and
priority, then describe the expected result, what happened, and steps that
reproduce the problem. Do not include passwords, recovery codes, or API tokens.

## Follow the conversation

The ticket page shows public replies and the current status. Reply in the same
thread when support asks for more information. Staff-only notes are visible to
support staff and are not shown in the customer conversation.

Tickets can be open, in progress, awaiting a user reply, awaiting an agent,
resolved, or closed. A ticket owner can reopen a resolved or closed ticket.
Closed tickets are read-only until reopened.

## API access

Authenticated clients can list tickets with `GET /api/v1/support/tickets` and
create one with `POST /api/v1/support/tickets`. List requests accept `page`
and `per_page` (default 1 and 20; maximum page size 100). Ticket details and
conversation actions are available under `/api/v1/support/tickets/{id}`.
See the [HTTP API reference](/server/docs/api) for request fields, pagination
links, and staff-only actions.
