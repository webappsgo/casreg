# Installable web app and offline behavior

casreg serves a web app manifest at `/manifest.json` and a build-specific
service worker at `/sw.js`. The worker is available under the configured
server base path. Browsers require a secure context: HTTPS, localhost, or a Tor
onion service. I2P eepsites use plain HTTP and do not support service workers.

## Install

Browsers provide their own installation controls. Installation information
appears only in the `/server/help#install` card. Its static steps cover the
Chrome and Edge address-bar icon or menu, Safari on iOS (Share → Add to Home
Screen), Safari on macOS (File → Add to Dock), Firefox on Android (menu →
Install), and Firefox on desktop (installation is unsupported). These steps
remain available without JavaScript. One install button in the card is hidden
by default and appears only when the browser fires `beforeinstallprompt`;
browsers without that event use the static steps. There is no install dialog or
browser detection. An installed app hides the card through CSS. The manifest
uses the configured base path for its scope, start URL, icons, and Preferences
shortcut. App launches include `?source=pwa`, and the shortcut includes
`?source=shortcut` so clients can distinguish those entry points. It includes
regular and maskable icons, a standalone display mode, and the `utilities`
category.

## Offline access

The worker precaches the shared application styles, JavaScript, and app icons.
Its cache is limited to 50 MiB and removes entries older than seven days. Before
each page write, the worker checks the browser's available storage estimate
when that API is supported. Browser E2E verifies quota trimming and stale-entry
eviction. Image detail, About,
Terms, Help, disclosure policy, and security acknowledgments pages may be
stored as navigation fallbacks when the configured public origin exactly
matches the request host and their content is stable across visitors. Home and
search pages contain forms and remain online-only. Theme, language, and consent
choices form separate cache variants.

Authenticated, administrative, token-bearing, and form pages are not stored.
API, registry protocol, upload, and cross-origin requests bypass the worker.
After a navigation fetch fails, the worker retries once if time remains within
the same 8-second network budget. A timeout is final and is never retried. The
worker then uses a fresh cached public page or a generated 503 page. It never
queues a form submission or writes credentials to browser storage.

Every successful top-level HTML navigation sets a public build-stamp cookie.
When the stamp changes, the response asks the browser to clear its HTTP and
service-worker caches while preserving session and preference cookies. The
page also has a one-time recovery watchdog for browsers that stall during this
purge.

## Updates

The worker cache name includes the running version and short commit. In a
regular browser tab, a waiting worker activates automatically and the page
reloads after it takes control. An installed app shows a translated banner with
**Update now** and **Later** controls. A dirty form is preserved until the user
chooses whether to reload. First installation activates without an update
prompt.
