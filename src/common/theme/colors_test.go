package theme

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestTerminalPalettesUseANSIIndexes(t *testing.T) {
	for name, palette := range map[string]TerminalPalette{
		"dark":  TerminalPaletteDark,
		"light": TerminalPaletteLight,
	} {
		for role, value := range map[string]string{
			"foreground": palette.Foreground,
			"muted":      palette.Muted,
			"primary":    palette.Primary,
			"success":    palette.Success,
			"warning":    palette.Warning,
			"error":      palette.Error,
			"info":       palette.Info,
			"border":     palette.Border,
		} {
			index, err := strconv.Atoi(value)
			if err != nil || index < 0 || index > 15 {
				t.Errorf("%s palette %s color %q is not an ANSI index from 0 through 15", name, role, value)
			}
		}
	}
}

func TestGetThemePaletteSelectsLightOrDark(t *testing.T) {
	tests := []struct {
		name string
		mode string
		want ThemePalette
	}{
		{name: "light", mode: "light", want: ThemePaletteLight},
		{name: "dark default", mode: "dark", want: ThemePaletteDark},
		{name: "auto default", mode: "auto", want: ThemePaletteDark},
		{name: "unknown default", mode: "unknown", want: ThemePaletteDark},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := GetThemePalette(test.mode); got != test.want {
				t.Errorf("GetThemePalette(%q) = %+v, want %+v", test.mode, got, test.want)
			}
		})
	}
}

func TestWebPaletteMatchesCommonCSS(t *testing.T) {
	contents, err := os.ReadFile("../../server/static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(contents)
	tests := []struct {
		name     string
		selector string
		palette  ThemePalette
	}{
		{name: "dark", selector: `:root,\s*\[data-theme="dark"\]\s*\{([^}]*)\}`, palette: ThemePaletteDark},
		{name: "light", selector: `html\.theme-light,\s*\[data-theme="light"\]\s*\{([^}]*)\}`, palette: ThemePaletteLight},
		{name: "auto", selector: `html\.theme-auto,\s*\[data-theme="light"\]\s*\{([^}]*)\}`, palette: ThemePaletteLight},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			match := regexp.MustCompile(test.selector).FindStringSubmatch(css)
			if len(match) != 2 {
				t.Fatalf("theme CSS block %q was not found", test.selector)
			}
			for token, value := range map[string]string{
				"--color-bg": test.palette.Background, "--color-text": test.palette.Foreground,
				"--color-primary": test.palette.Primary, "--color-secondary": test.palette.Secondary,
				"--color-accent": test.palette.Accent, "--color-success": test.palette.Success,
				"--color-warning": test.palette.Warning, "--color-error": test.palette.Error,
				"--color-info": test.palette.Info, "--color-bg-card": test.palette.Surface,
				"--color-bg-secondary": test.palette.SurfaceAlt, "--color-border": test.palette.Border,
				"--color-muted": test.palette.Muted,
			} {
				if !strings.Contains(match[1], token+": "+value+";") {
					t.Errorf("%s palette token %s does not match Go value %s", test.name, token, value)
				}
			}
		})
	}
}
