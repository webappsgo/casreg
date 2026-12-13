# Server-rendered pages

The web interface uses Go's `html/template`. Template files live under
`src/server/template/`; static CSS, JavaScript, icons, images, and vendor
assets live under `src/server/static/`. Both trees are embedded in the server
binary.

## Shared page shell

Every public, account, and administrative page uses `layout/base.tmpl` for
the document shell. It renders the page language and theme, shared head,
skip links, server-rendered announcements, the consent and update banner dock,
page layout, toast region, confirmation dialog, and scripts. Announcements
appear immediately after the skip links; the consent and update banners share
the bottom dock. The public, account, and admin layouts
provide the header/navigation, main content, and footer for their page family.

Page-specific content is defined as the `content` template. A page is parsed
with its selected layout and the shell partials, then rendered through the
`base` template. User account pages, public user and organization profiles,
and organization audit pages use the account layout; other public information
pages use the public layout; administrative pages use the admin layout.

## Homepage

The homepage uses the configured application name and tagline, a global image
search form with image type, operating system, and architecture filters, and
the Spotlight, Newest, and Most Pulled discovery sections. Discovery entries
use stable IDs and the shared hub link components. Do not add statistics strips
or blocks outside these sections.

## Security and accessibility

Templates use `html/template` auto-escaping. Untrusted Markdown and uploaded
content must be sanitized before it is rendered as HTML. Never cast user
content directly to `template.HTML` or parse user content as a template.

Keep page behavior usable without JavaScript unless the page is an interactive
API explorer. State-changing forms use POST and include the request's CSRF
token. Pages preserve the shared skip links, language and direction metadata,
theme classes, and responsive shared components.

For the complete markup, accessibility, and component requirements, see the
Go Templates, Page Shell, and Homepage Rendering sections in `AI.md`.
