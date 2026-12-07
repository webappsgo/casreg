package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestRuntimeCSSReflectsNotificationConfiguration(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Notifications.WebUI.Position = "bottom-left"
	cfg.Server.Notifications.WebUI.Duration = 0
	cfg.Server.Notifications.WebUI.WarningDuration = 9
	handler := RuntimeCSSHandler(cfg)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, expected := range []string{
		"--toast-duration: 0s", "--toast-duration-warning: 9s",
		"--toast-inset-block-end: 1rem", "--toast-inset-inline-start: 1rem",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("runtime CSS missing %q: %s", expected, response.Body.String())
		}
	}
	etag := response.Header().Get("ETag")
	if etag == "" || response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("runtime CSS cache headers = ETag %q, Cache-Control %q", etag, response.Header().Get("Cache-Control"))
	}
	conditional := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	request.Header.Set("If-None-Match", etag)
	handler.ServeHTTP(conditional, request)
	if conditional.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want %d", conditional.Code, http.StatusNotModified)
	}
}

func TestRuntimeCSSVersionChangesWithNotificationSettings(t *testing.T) {
	first := toastRuntimeSettings{Position: "top-right", Duration: 3, WarningDuration: 5}
	second := first
	second.WarningDuration++
	if runtimeCSSVersion(first) == runtimeCSSVersion(second) {
		t.Fatal("runtime CSS version did not change with notification settings")
	}
}

func TestRuntimeCSSIncludesConfiguredAccentForEveryTheme(t *testing.T) {
	cfg := &config.Config{}
	cfg.Application.AccentColor = "#ff0000"
	handler := RuntimeCSSHandler(cfg)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, expected := range []string{
		":root, [data-theme=\"dark\"] { --color-primary:",
		"html.theme-light, [data-theme=\"light\"] { --color-primary:",
		"@media (prefers-color-scheme: light) { html.theme-auto, [data-theme=\"auto\"]",
		"--color-primary-bg: rgba(",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("runtime CSS missing %q: %s", expected, response.Body.String())
		}
	}
	version := response.Header().Get("ETag")
	cfg.Application.AccentColor = "#00ff00"
	changed := httptest.NewRecorder()
	RuntimeCSSHandler(cfg).ServeHTTP(changed, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if changed.Header().Get("ETag") == version {
		t.Fatal("runtime CSS ETag did not change after the configured accent changed")
	}
}

func TestRuntimeCSSIgnoresInvalidAccentAndContrastAdjustsBothThemes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Application.AccentColor = "pink"
	response := httptest.NewRecorder()
	RuntimeCSSHandler(cfg).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if strings.Contains(response.Body.String(), "--color-primary:") {
		t.Fatalf("invalid accent emitted primary-color rules: %s", response.Body.String())
	}

	base, valid := parseAccentRGB("#ff0000")
	if !valid {
		t.Fatal("valid accent was rejected")
	}
	for _, test := range []struct {
		name       string
		background accentRGB
	}{{name: "dark", background: accentRGB{red: 40, green: 42, blue: 54}}, {name: "light", background: accentRGB{red: 255, green: 255, blue: 255}}} {
		t.Run(test.name, func(t *testing.T) {
			adjusted := contrastSafeAccent(base, test.background)
			if ratio := contrastRatio(adjusted, test.background); ratio < 4.5 {
				t.Errorf("adjusted accent contrast = %.2f, want at least 4.5", ratio)
			}
		})
	}
}

func TestPageTemplateDataVersionsConfiguredRuntimeAccent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Application.AccentColor = "#345678"
	first := pageTemplateData(struct{}{}, "/registry", cfg)
	cfg.Application.AccentColor = "#765432"
	second := pageTemplateData(struct{}{}, "/registry", cfg)
	firstURL, err := url.Parse(first["RuntimeCSSURL"].(string))
	if err != nil {
		t.Fatal(err)
	}
	secondURL, err := url.Parse(second["RuntimeCSSURL"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if firstURL.Path != "/registry/static/css/runtime.css" || firstURL.Query().Get("v") == secondURL.Query().Get("v") {
		t.Fatalf("runtime CSS URLs do not reflect the configured accent: first=%q second=%q", firstURL, secondURL)
	}
}
