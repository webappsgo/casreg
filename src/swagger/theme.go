package swagger

import (
	"fmt"
	"strings"

	"github.com/webappsgo/casreg/src/common/theme"
)

// ThemeCSS creates Swagger UI overrides from the shared application palette.
func ThemeCSS() string {
	var css strings.Builder
	css.WriteString(paletteCSS(".theme-dark", theme.ThemePaletteDark))
	css.WriteString(paletteCSS(".theme-light", theme.ThemePaletteLight))
	css.WriteString("@media (prefers-color-scheme: light) {\n")
	css.WriteString(paletteCSS(".theme-auto", theme.ThemePaletteLight))
	css.WriteString("}\n@media (prefers-color-scheme: dark) {\n")
	css.WriteString(paletteCSS(".theme-auto", theme.ThemePaletteDark))
	css.WriteString("}\n")
	css.WriteString(swaggerRules)
	return css.String()
}

func paletteCSS(selector string, palette theme.ThemePalette) string {
	return fmt.Sprintf(`html%s .swagger-ui {
  --color-bg: %s;
  --color-bg-secondary: %s;
  --color-bg-card: %s;
  --color-text: %s;
  --color-muted: %s;
  --color-border: %s;
  --color-border-strong: %s;
  --color-primary: %s;
  --color-secondary: %s;
  --color-accent: %s;
  --color-info: %s;
  --color-success: %s;
  --color-warning: %s;
  --color-error: %s;
  --color-on-primary: %s;
}
`, selector, palette.Background, palette.SurfaceAlt, palette.Surface,
		palette.Foreground, palette.Muted, palette.Border, palette.Border,
		palette.Primary, palette.Secondary, palette.Accent, palette.Info,
		palette.Success, palette.Warning, palette.Error, palette.Background)
}

const swaggerRules = `
.swagger-ui {
  color: var(--color-text);
  font-family: var(--font-family);
}
.swagger-ui .wrapper,
.swagger-ui .scheme-container { background: var(--color-bg-card); }
.swagger-ui .scheme-container { box-shadow: none; }
.swagger-ui .info .title,
.swagger-ui .opblock-tag,
.swagger-ui .opblock-description-wrapper p,
.swagger-ui .opblock-summary-description,
.swagger-ui table thead tr td,
.swagger-ui table thead tr th,
.swagger-ui .parameter__name,
.swagger-ui .response-col_status { color: var(--color-text); }
.swagger-ui .info a,
.swagger-ui .info a:hover,
.swagger-ui a.nostyle,
.swagger-ui a.nostyle:hover { color: var(--color-info); }
.swagger-ui .opblock,
.swagger-ui .opblock .opblock-section-header,
.swagger-ui .model-box,
.swagger-ui section.models {
  background: var(--color-bg-secondary);
  border-color: var(--color-border);
}
.swagger-ui .opblock.opblock-get {
  background: var(--color-info-bg);
  border-color: var(--color-info);
}
.swagger-ui .opblock.opblock-post {
  background: var(--color-success-bg);
  border-color: var(--color-success);
}
.swagger-ui .opblock.opblock-put,
.swagger-ui .opblock.opblock-patch {
  background: var(--color-warning-bg);
  border-color: var(--color-warning);
}
.swagger-ui .opblock.opblock-delete {
  background: var(--color-error-bg);
  border-color: var(--color-error);
}
.swagger-ui .opblock .opblock-summary-method {
  color: var(--color-on-primary);
}
.swagger-ui .opblock.opblock-get .opblock-summary-method { background: var(--color-info); }
.swagger-ui .opblock.opblock-post .opblock-summary-method { background: var(--color-success); }
.swagger-ui .opblock.opblock-put .opblock-summary-method,
.swagger-ui .opblock.opblock-patch .opblock-summary-method { background: var(--color-warning); }
.swagger-ui .opblock.opblock-delete .opblock-summary-method { background: var(--color-error); }
.swagger-ui input,
.swagger-ui textarea,
.swagger-ui select,
.swagger-ui .model-box-control,
.swagger-ui .tab li button.tablinks {
  background: var(--color-bg-secondary);
  border-color: var(--color-border-strong);
  color: var(--color-text);
}
.swagger-ui .opblock-body pre,
.swagger-ui .highlight-code,
.swagger-ui .microlight {
  background: var(--color-bg-secondary);
  color: var(--color-text);
}
.swagger-ui .btn {
  min-height: var(--tap-target);
  border-color: var(--color-border-strong);
  color: var(--color-text);
}
.swagger-ui .btn.execute {
  background: var(--color-primary);
  color: var(--color-on-primary);
}
.swagger-ui button:focus-visible,
.swagger-ui a:focus-visible,
.swagger-ui input:focus-visible,
.swagger-ui textarea:focus-visible,
.swagger-ui select:focus-visible {
  outline: 2px solid var(--color-primary);
  outline-offset: 2px;
}
.swagger-ui .response-col_description__inner div.markdown p,
.swagger-ui .markdown p,
.swagger-ui .markdown li { color: var(--color-text); }
.swagger-ui .markdown code,
.swagger-ui code,
.swagger-ui pre { overflow-wrap: anywhere; }
@media (max-width: 767px) {
  .swagger-ui .opblock-summary { align-items: flex-start; }
  .swagger-ui .opblock-summary-description { overflow-wrap: anywhere; }
}
`
