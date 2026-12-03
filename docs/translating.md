# Translating casreg

This guide describes the translation format and contribution process required
by AI.md PART 31. The embedded message catalog currently contains six locale
files, but application-wide translation coverage is still in progress. Do not
describe the whole application as translated until every user-facing string
uses the shared catalog.

## Required language baseline

The initial supported set must include at least these six languages. Projects
may add more complete locales, but must not ship fewer than this baseline.

| Code | Language | Direction | Plural categories |
|---|---|---|---|
| `en` | English | `ltr` | one, other |
| `es` | Spanish | `ltr` | one, other |
| `fr` | French | `ltr` | one, other (0 is one) |
| `ar` | Arabic | `rtl` | zero, one, two, few, many, other |
| `de` | German | `ltr` | one, other |
| `it` | Italian | `ltr` | one, many, other |

The shared registry, embedded locale files, runtime defaults, and language
selector must contain the same set. Every locale must have the same message
keys as English and all plural categories required by its language. The
catalog currently contains six locales; documentation counts must match the
embedded files. See [configuration](configuration.md#languages) for request
language precedence and server settings.

## File format and messages

Locale files belong under `src/common/i18n/locales/` and are embedded in the
server and client binaries. English (`en.json`) is the source. Translators
translate values only; never translate keys or edit `en.json` as part of a
translation contribution.

- Use UTF-8 JSON, two-space indentation, the English key order, and no comments
  or trailing commas.
- Translate complete phrases, not fragments. Preserve every named placeholder
  exactly, including its braces; its position may change to fit the language.
- Include every required CLDR plural category. Keep plural category structure
  consistent with the language registry.
- Use locale-appropriate punctuation, quotation marks, direction, and writing
  conventions. Number formatting is handled by the application.
- Do not translate brand and product names, technology or protocol names, code,
  filenames, configuration keys, URLs, or literal option values such as `dark`
  and `auto`.
- Visible text belongs in translation messages. Numeric data such as versions,
  measurements, and identifiers stays data, while its surrounding labels are
  translated.

## Date and time formatting

Each locale defines `format.date`, `format.time`, and `format.datetime` as Go
reference-time layouts. Optional `format.am` and `format.pm` values localize
day periods, and `format.digits` provides the ten display digits for locales
that use a non-Latin numeral system. The server applies these values through
the shared i18n formatter. The user token page passes the account timezone,
and Tor requests render its timestamps in UTC; other timestamp displays still
need to adopt the formatter. Keep layout tokens valid Go time layouts and
preserve the ten-digit order from zero through nine.

## Contribution process

AI-generated translations are welcome when the author can produce reliable,
natural wording. Human contributors may refine or correct translations at any
time; native-speaker review is welcome but is not a merge requirement. For a
new language, contribute its complete locale file and registry entry, including
direction and CLDR plural categories. For an existing language, edit only that
locale file, with an optional translator credit in its `meta.translators`
field.

Before merging, maintainers check key and placeholder parity, plural coverage,
glossary consistency, and rendering at 320, 768, and 1280 pixels. Check RTL
locales in mirrored layout. Long translations should not clip or overflow; for
scripts that may not be covered by the system font stack, add an appropriate
font stack and verify long unspaced text wraps.

Locale validation is part of `make test` and runs in the project's Docker
toolchain. `TestKeyConsistency` checks key parity, empty messages,
interpolation placeholders, metadata, and plural categories;
`TestLocalesFS` checks that registered locale files are embedded and valid
JSON. Rebuild all binaries after adding a locale because translations are
embedded.

## Glossary

Keep recurring terminology consistent across messages. Preserve the following
technical terms unless a language has an established localized equivalent:

| Term | Meaning |
|---|---|
| account | A registered user identity |
| API token | A credential used to authenticate API requests |
| image | An OCI or Incus image hosted by casreg |
| registry | A namespace and access boundary containing images |
| repository | An OCI image collection within a registry |
| tag | A human-readable reference to an OCI manifest |
| rotate | Replace a credential while invalidating its predecessor |
| revoke | Invalidate a credential or access grant |

## Credits

Contributors may add their name or handle to the locale file's
`meta.translators` field. The project documentation credits translators when
their locale contribution is merged.
