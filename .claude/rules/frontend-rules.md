# Frontend Rules (PART 16, 17)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

Current source baseline: AI.md SHA-256 `1afacb97229ffa7e0b63c12a43d7b1bfd85a8490bec4b9424260608aa2660cdf`.

## CRITICAL - NEVER DO

- Never use client-side rendering frameworks or require JavaScript for core
  flows.
- Never expose admin links or identify admin routes on public pages.
- Never render unsanitized Markdown or user-controlled active content.

## CRITICAL - ALWAYS DO

- Render pages on the server with Go templates; use mobile-first accessible
  layouts, dark/light/auto themes, and 44px touch targets.
- Compose pages from `layout/public.tmpl` or `layout/admin.tmpl` and the
  required shared head, scripts, public, and admin partials. Keep page content
  in one `.tmpl` file per route; do not embed HTML templates in Go source.
- Put project JavaScript in `static/js/app.js`; only the service worker and
  vendored API explorer assets use separate script files.
- Make every user-facing API action available in a matching page/form.
- Protect form mutations with CSRF and preserve no-JavaScript operation.
- Implement the complete isolated Server Admin area and first-run wizard.
- Render every documented component/size/state in the required theme and
  direction matrix and keep the debug gallery restricted to debug mode.

For complete details, see AI.md PART 16, 17.
