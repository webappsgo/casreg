package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"sync"

	"github.com/webappsgo/casreg/src/config"
)

func RuntimeCSSHandler(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings := loadToastRuntimeSettings(cfg)
		version := runtimeCSSVersion(settings)
		etag := `"` + version + `"`
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = fmt.Fprintf(w, "@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; %s } %s}\n",
			settings.Duration, settings.WarningDuration, toastPositionCSS(settings.Position), runtimeAccentCSS(settings.AccentColor))
	}
}

type toastRuntimeSettings struct {
	Position        string
	Duration        int
	WarningDuration int
	AccentColor     string
}

type accentRGB struct {
	red   int
	green int
	blue  int
}

type accentHSL struct {
	hue        float64
	saturation float64
	lightness  float64
}

var invalidRuntimeAccentWarning sync.Once

func webUISettingsFromConfig(cfg *config.Config) toastRuntimeSettings {
	if cfg == nil {
		return toastRuntimeSettings{Position: "top-right", Duration: 3, WarningDuration: 5}
	}
	settings := cfg.Server.Notifications.WebUI
	return toastRuntimeSettings{Position: settings.Position, Duration: settings.Duration, WarningDuration: settings.WarningDuration, AccentColor: cfg.Application.AccentColor}
}

func loadToastRuntimeSettings(cfg *config.Config) toastRuntimeSettings {
	settings := webUISettingsFromConfig(cfg)
	if settings.Position == "" {
		settings.Position = "top-right"
	}
	return settings
}

func runtimeCSSVersion(settings toastRuntimeSettings) string {
	value := fmt.Sprintf("%s:%d:%d:%s", settings.Position, settings.Duration, settings.WarningDuration, settings.AccentColor)
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:8])
}

func runtimeAccentCSS(value string) string {
	if value == "" {
		return ""
	}
	base, valid := parseAccentRGB(value)
	if !valid {
		invalidRuntimeAccentWarning.Do(func() {
			log.Print("invalid web.ui.accent; using the built-in palette")
		})
		return ""
	}
	darkAccent := contrastSafeAccent(base, accentRGB{red: 40, green: 42, blue: 54})
	lightAccent := contrastSafeAccent(base, accentRGB{red: 255, green: 255, blue: 255})
	return fmt.Sprintf(":root, [data-theme=\"dark\"] { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.15); }\nhtml.theme-light, [data-theme=\"light\"] { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); }\n@media (prefers-color-scheme: light) { html.theme-auto, [data-theme=\"auto\"] { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); } }\n",
		formatAccentHex(darkAccent), darkAccent.red, darkAccent.green, darkAccent.blue,
		formatAccentHex(lightAccent), lightAccent.red, lightAccent.green, lightAccent.blue,
		formatAccentHex(lightAccent), lightAccent.red, lightAccent.green, lightAccent.blue)
}

func parseAccentRGB(value string) (accentRGB, bool) {
	if len(value) != 7 || value[0] != '#' {
		return accentRGB{}, false
	}
	decoded, err := hex.DecodeString(value[1:])
	if err != nil || len(decoded) != 3 {
		return accentRGB{}, false
	}
	return accentRGB{red: int(decoded[0]), green: int(decoded[1]), blue: int(decoded[2])}, true
}

func contrastSafeAccent(accent, background accentRGB) accentRGB {
	if contrastRatio(accent, background) >= 4.5 {
		return accent
	}
	original := rgbToHSL(accent)
	direction := -1.0
	if relativeLuminance(background) < 0.5 {
		direction = 1
	}
	for step := 1; step <= 100; step++ {
		lightness := math.Max(0, math.Min(1, original.lightness+direction*float64(step)/100))
		candidate := hslToRGB(accentHSL{hue: original.hue, saturation: original.saturation, lightness: lightness})
		if contrastRatio(candidate, background) >= 4.5 {
			return candidate
		}
	}
	return hslToRGB(accentHSL{hue: original.hue, saturation: original.saturation, lightness: 1})
}

func rgbToHSL(value accentRGB) accentHSL {
	red, green, blue := float64(value.red)/255, float64(value.green)/255, float64(value.blue)/255
	maximum := math.Max(red, math.Max(green, blue))
	minimum := math.Min(red, math.Min(green, blue))
	delta := maximum - minimum
	lightness := (maximum + minimum) / 2
	if delta == 0 {
		return accentHSL{lightness: lightness}
	}
	saturation := delta / (1 - math.Abs(2*lightness-1))
	hue := 0.0
	switch maximum {
	case red:
		hue = math.Mod((green-blue)/delta, 6)
	case green:
		hue = (blue-red)/delta + 2
	default:
		hue = (red-green)/delta + 4
	}
	hue *= 60
	if hue < 0 {
		hue += 360
	}
	return accentHSL{hue: hue, saturation: saturation, lightness: lightness}
}

func hslToRGB(value accentHSL) accentRGB {
	chroma := (1 - math.Abs(2*value.lightness-1)) * value.saturation
	x := chroma * (1 - math.Abs(math.Mod(value.hue/60, 2)-1))
	match := value.lightness - chroma/2
	var red, green, blue float64
	switch {
	case value.hue < 60:
		red, green = chroma, x
	case value.hue < 120:
		red, green = x, chroma
	case value.hue < 180:
		green, blue = chroma, x
	case value.hue < 240:
		green, blue = x, chroma
	case value.hue < 300:
		red, blue = x, chroma
	default:
		red, blue = chroma, x
	}
	return accentRGB{
		red:   int(math.Round((red + match) * 255)),
		green: int(math.Round((green + match) * 255)),
		blue:  int(math.Round((blue + match) * 255)),
	}
}

func contrastRatio(first, second accentRGB) float64 {
	firstLuminance, secondLuminance := relativeLuminance(first), relativeLuminance(second)
	if firstLuminance < secondLuminance {
		firstLuminance, secondLuminance = secondLuminance, firstLuminance
	}
	return (firstLuminance + 0.05) / (secondLuminance + 0.05)
}

func relativeLuminance(value accentRGB) float64 {
	linear := func(channel int) float64 {
		component := float64(channel) / 255
		if component <= 0.04045 {
			return component / 12.92
		}
		return math.Pow((component+0.055)/1.055, 2.4)
	}
	return 0.2126*linear(value.red) + 0.7152*linear(value.green) + 0.0722*linear(value.blue)
}

func formatAccentHex(value accentRGB) string {
	return fmt.Sprintf("#%02x%02x%02x", value.red, value.green, value.blue)
}

func runtimeCSSURL(r *http.Request, cfg *config.Config) string {
	settings := loadToastRuntimeSettings(cfg)
	value := templatePath(resolvedBaseURL(r, cfg), "/static/css/runtime.css")
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	query := parsed.Query()
	query.Set("v", runtimeCSSVersion(settings))
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func toastPositionCSS(position string) string {
	positions := map[string]string{
		"top-right":    "--toast-inset-block-start: 1rem; --toast-inset-inline-end: 1rem; --toast-inset-block-end: auto; --toast-inset-inline-start: auto;",
		"top-left":     "--toast-inset-block-start: 1rem; --toast-inset-inline-end: auto; --toast-inset-block-end: auto; --toast-inset-inline-start: 1rem;",
		"bottom-right": "--toast-inset-block-start: auto; --toast-inset-inline-end: 1rem; --toast-inset-block-end: 1rem; --toast-inset-inline-start: auto;",
		"bottom-left":  "--toast-inset-block-start: auto; --toast-inset-inline-end: auto; --toast-inset-block-end: 1rem; --toast-inset-inline-start: 1rem;",
	}
	if css, ok := positions[position]; ok {
		return css
	}
	return positions["top-right"]
}
