package graphql

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/common/theme"
)

// ThemeCSS builds GraphiQL overrides from the shared web color palette.
func ThemeCSS() string {
	dark := graphiQLPalette(theme.ThemePaletteDark)
	light := graphiQLPalette(theme.ThemePaletteLight)
	var css strings.Builder
	fmt.Fprintf(&css, `
#graphiql {
  height: min(75vh, 60rem);
  min-height: 32rem;
}
.graphiql-container {
  background: var(--color-bg);
  color: var(--color-text);
  --color-base: %s;
  --color-neutral: %s;
  --color-primary: %s;
  --color-secondary: %s;
  --color-tertiary: %s;
  --color-info: %s;
  --color-success: %s;
  --color-warning: %s;
  --color-error: %s;
  --editor-background: var(--color-bg-secondary);
  --alpha-background-heavy: 0.24;
  --alpha-background-medium: 0.16;
  --alpha-background-light: 0.1;
  --popover-border: 1px solid var(--color-border);
  --popover-box-shadow: 0 8px 24px var(--color-overlay);
}
.graphiql-container input,
.graphiql-container textarea,
.graphiql-container select,
.graphiql-container button {
  background: var(--color-bg-secondary);
  border-color: var(--color-border);
  color: var(--color-text);
}
.graphiql-container a,
.graphiql-container .graphiql-button {
  color: var(--color-primary);
}
.graphiql-container :focus-visible {
  outline: 2px solid var(--color-primary);
  outline-offset: 2px;
}
.theme-light .graphiql-container {
  --color-base: %s;
  --color-neutral: %s;
  --color-primary: %s;
  --color-secondary: %s;
  --color-tertiary: %s;
  --color-info: %s;
  --color-success: %s;
  --color-warning: %s;
  --color-error: %s;
}
.theme-dark .graphiql-container { color-scheme: dark; }
.theme-light .graphiql-container { color-scheme: light; }
@media (prefers-color-scheme: dark) {
  .theme-auto .graphiql-container { color-scheme: dark; }
}
@media (max-width: 767px) {
  #graphiql {
    height: 72vh;
    min-height: 28rem;
  }
}
`, dark.base, dark.neutral, dark.primary, dark.secondary, dark.tertiary, dark.info, dark.success, dark.warning, dark.error,
		light.base, light.neutral, light.primary, light.secondary, light.tertiary, light.info, light.success, light.warning, light.error)
	fmt.Fprintf(&css, `@media (prefers-color-scheme: light) {
  .theme-auto .graphiql-container {
    --color-base: %s;
    --color-neutral: %s;
    --color-primary: %s;
    --color-secondary: %s;
    --color-tertiary: %s;
    --color-info: %s;
    --color-success: %s;
    --color-warning: %s;
    --color-error: %s;
    color-scheme: light;
  }
}
`, light.base, light.neutral, light.primary, light.secondary, light.tertiary, light.info, light.success, light.warning, light.error)
	return css.String()
}

type graphiQLColors struct {
	base, neutral, primary, secondary, tertiary, info, success, warning, error string
}

func graphiQLPalette(palette theme.ThemePalette) graphiQLColors {
	return graphiQLColors{
		base: hslTriplet(palette.Foreground), neutral: hslTriplet(palette.Muted),
		primary: hslTriplet(palette.Primary), secondary: hslTriplet(palette.Secondary),
		tertiary: hslTriplet(palette.Accent), info: hslTriplet(palette.Info),
		success: hslTriplet(palette.Success), warning: hslTriplet(palette.Warning),
		error: hslTriplet(palette.Error),
	}
}

func hslTriplet(hex string) string {
	if len(hex) != 7 || hex[0] != '#' {
		return "0, 0%, 0%"
	}
	red, redErr := strconv.ParseUint(hex[1:3], 16, 8)
	green, greenErr := strconv.ParseUint(hex[3:5], 16, 8)
	blue, blueErr := strconv.ParseUint(hex[5:7], 16, 8)
	if redErr != nil || greenErr != nil || blueErr != nil {
		return "0, 0%, 0%"
	}
	r, g, b := float64(red)/255, float64(green)/255, float64(blue)/255
	maximum := max(r, g, b)
	minimum := min(r, g, b)
	delta := maximum - minimum
	hue := 0.0
	lightness := (maximum + minimum) / 2
	saturation := 0.0
	if delta != 0 {
		if lightness > 0.5 {
			saturation = delta / (2 - maximum - minimum)
		} else {
			saturation = delta / (maximum + minimum)
		}
		switch maximum {
		case r:
			hue = (g - b) / delta
			if g < b {
				hue += 6
			}
		case g:
			hue = (b-r)/delta + 2
		default:
			hue = (r-g)/delta + 4
		}
		hue *= 60
	}
	return fmt.Sprintf("%.0f, %.0f%%, %.0f%%", hue, saturation*100, lightness*100)
}
