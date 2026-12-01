# Translating casreg

casreg's application translation catalog and runtime are not yet implemented.
Do not add ad hoc catalogs or translate templates directly. This guide records
the translation rules contributors must follow when that system is enabled;
until then, coordinate proposed translations with maintainers.

## Format and locale rules

- The source locale is English (`en`). Locale files use UTF-8 and the catalog
  format and location defined by the translation implementation.
- Every supported locale must contain exactly the same keys as `en`; missing
  keys are validation errors. Keep message placeholders identical to the
  source message.
- Use complete messages for visible labels and surrounding text. Keep versions,
  measurements, numeric identifiers, URLs, and protocol values as data rather
  than translation keys.
- Follow the locale's plural categories, direction, and number-formatting
  conventions. Unsupported locale requests fall back to English.
- Do not translate product names, code, command names, environment-variable
  names, protocol terms, or other identifiers designated as untranslated by
  the catalog glossary.

## Review process

1. Translate from the current English source; do not create or rename keys to
   make an individual locale fit.
2. Preserve interpolation placeholders and formatting markup exactly.
3. Have a fluent reviewer check meaning, tone, accessibility, and consistency
   with the glossary before merging.
4. Run the catalog validation and application checks once the translation
   system is available. Do not claim a locale is supported until it passes
   those checks across the server and client surfaces.

## Glossary and credits

Use the project glossary when it is introduced alongside the catalog. Raise
unclear or conflicting terms with maintainers instead of inventing a local
translation. Translation credits should follow the project's published credit
policy; no credit file or contributor list is currently defined.
