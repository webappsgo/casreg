# Frontend Rules (PART 16, 17)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never use client-side rendering frameworks or require JavaScript for core
  flows.
- Never expose admin links or identify admin routes on public pages.
- Never render unsanitized Markdown or user-controlled active content.

## CRITICAL - ALWAYS DO

- Render pages on the server with Go templates; use mobile-first accessible
  layouts, dark/light/auto themes, and 44px touch targets.
- Make every user-facing API action available in a matching page/form.
- Protect form mutations with CSRF and preserve no-JavaScript operation.
- Implement the complete isolated Server Admin area and first-run wizard.

For complete details, see AI.md PART 16, 17.
