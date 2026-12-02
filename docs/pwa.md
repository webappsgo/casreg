# Installable web app and offline behavior

casreg serves a web app manifest at `/manifest.json` and a build-specific
service worker at `/sw.js`. The worker is available under the configured
server base path and requires HTTPS in browsers, except on localhost.

## Install

Supported browsers can show an **Install app** control at the end of the page.
On iOS, use the control for instructions, then choose **Add to Home Screen**
from the browser's Share menu. The manifest includes regular and maskable
icons, a standalone display mode, and a Preferences shortcut.

## Offline access

The worker precaches the shared application styles, JavaScript, and app icons.
It keeps a small, time-limited cache of static resources. Image detail, About,
Terms, Help, disclosure policy, and security acknowledgments pages may be
stored as navigation fallbacks when the configured public origin exactly
matches the request host and their content is stable across visitors. Home and
search pages contain forms and remain online-only. Theme, language, and consent
choices form separate cache variants.

Authenticated, administrative, token-bearing, and form pages are not stored.
API, registry protocol, upload, and cross-origin requests bypass the worker.
Offline navigation misses receive a generated 503 page. The worker never
queues a form submission or writes credentials to browser storage.

## Updates

The worker cache name includes the running version and short commit. A newly
installed worker waits for the user to choose **Update now**; the page reloads
after the worker takes control, with a five-second fallback reload if takeover
does not arrive. First installation activates without a prompt.
