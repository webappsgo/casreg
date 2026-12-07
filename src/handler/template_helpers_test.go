package handler

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
)

func TestOperatorHTMLFooterIsLanguageResolvedSanitizedAndVariableAware(t *testing.T) {
	configDir := t.TempDir()
	configuration := "server:\n  branding:\n    content:\n      footer:\n        format: html\n        body:\n          default: '<p>{project_name} {current_year}</p>'\n          fr: '<p>Salut {project_org}</p><script>alert(1)</script><a href=\"/server/contact\">contact</a>'\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Version: "1.2.3"}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Language", "fr")
	got := string(operatorHTML(cfg, r, "footer"))
	if !strings.Contains(got, "Salut webappsgo") || strings.Contains(got, "script") || strings.Contains(got, "/server/contact") {
		t.Fatalf("localized footer was not safely rendered: %q", got)
	}
	r.Header.Set("Accept-Language", "de")
	got = string(operatorHTML(cfg, r, "footer"))
	if !strings.Contains(got, "casreg") || !strings.Contains(got, time.Now().Format("2006")) {
		t.Fatalf("default footer variables were not rendered: %q", got)
	}
}

func TestOperatorHTMLFooterOmitsBlankBody(t *testing.T) {
	configDir := t.TempDir()
	configuration := "server:\n  branding:\n    content:\n      footer:\n        format: html\n        body: '   '\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir}
	if got := operatorHTML(cfg, httptest.NewRequest("GET", "/", nil), "footer"); got != "" {
		t.Fatalf("blank footer should be omitted, got %q", got)
	}
}

func TestFormatFooterBuildDateUsesConfiguredTimezone(t *testing.T) {
	if got := formatFooterBuildDate("2026-12-04T12:00:00Z", "America/New_York"); got != "December 04, 2026 at 07:00:00 EST" {
		t.Fatalf("footer build date = %q", got)
	}
	if got := formatFooterBuildDate("invalid", "America/New_York"); got != "" {
		t.Fatalf("invalid build date = %q", got)
	}
}

func TestPageTemplateFuncsApplyBasePathAndAssetStamp(t *testing.T) {
	server.SetBuildInfo("1.2.3", "abcdef012345")
	t.Cleanup(func() { server.SetBuildInfo("", "") })
	funcs := pageTemplateFuncs()
	view := struct{ BaseURL string }{BaseURL: "/edge"}
	if got := funcs["path"].(func(any, string) string)(view, "/server/login"); got != "/edge/server/login" {
		t.Fatalf("path helper returned %q", got)
	}
	if got := funcs["path"].(func(any, string) string)(view, "/edge/server/login"); got != "/edge/server/login" {
		t.Fatalf("path helper duplicated base path: %q", got)
	}
	if got := funcs["asset"].(func(any, string) string)(view, "/static/css/common.css"); got != "/edge/static/css/common.css?v=1.2.3-abcdef0" {
		t.Fatalf("asset helper returned %q", got)
	}
	if got := funcs["asset"].(func(any, string) string)(view, "https://attacker.example.com/style.css"); got != "" {
		t.Fatalf("asset helper accepted an absolute URL: %q", got)
	}
}

func TestSharedPageTemplateRendersItsLayout(t *testing.T) {
	data := map[string]any{
		"ApplicationName": "Registry", "Title": "Settings", "Description": "Account settings",
		"Language": "en", "Dir": "ltr", "Theme": "dark", "NextTheme": "light",
		"Mode": "health", "Status": "healthy", "Project": map[string]string{}, "Build": map[string]string{},
		"Cluster": map[string]any{}, "Features": map[string]any{}, "Checks": map[string]string{}, "Stats": healthStats{},
	}
	for _, name := range []string{"user_settings.tmpl", "second_factor.tmpl", "setup.tmpl", "healthz.tmpl", "user_security.tmpl"} {
		t.Run(name, func(t *testing.T) {
			page, err := parsePublicShellPage(server.Assets, name)
			if err != nil {
				t.Fatal(err)
			}
			var rendered strings.Builder
			if err := executePageTemplate(&rendered, page, data); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(rendered.String(), `<main id="main-content"`) || !strings.Contains(rendered.String(), `href="#navigation"`) {
				t.Fatalf("shared page template did not render its shell: %s", rendered.String())
			}
		})
	}
}

func TestHealthTemplateEntriesKeepCoreOrderAndSortDynamicChecks(t *testing.T) {
	features := pageTemplateFuncs()["healthFeatureEntries"].(func(map[string]any) []healthTemplateEntry)(map[string]any{
		"organizations": false,
		"geoip":         "active",
		"custom_z":      true,
		"tor":           map[string]any{"enabled": true},
		"i2p":           map[string]any{"enabled": false},
		"cache":         map[string]any{"fallback": false},
		"multi_user":    true,
	})
	if got, want := healthEntryNames(features), []string{"tor", "i2p", "geoip", "cache", "multi_user", "organizations", "custom_z"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("feature order = %v, want %v", got, want)
	}
	checks := pageTemplateFuncs()["healthCheckEntries"].(func(map[string]string) []healthTemplateEntry)(map[string]string{
		"geoip_country": "degraded",
		"tor":           "ok",
		"scheduler":     "ok",
		"database":      "ok",
		"disk":          "ok",
		"cache":         "ok",
		"i2p":           "ok",
	})
	if got, want := healthEntryNames(checks), []string{"database", "cache", "disk", "scheduler", "tor", "i2p", "geoip_country"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("check order = %v, want %v", got, want)
	}
}

func TestHealthTemplateChecksHonorRegistrationOrderAndTranslateFallback(t *testing.T) {
	checks := orderedHealthCheckEntries(map[string]string{
		"database":              "ok",
		"cache":                 "ok",
		"disk":                  "ok",
		"scheduler":             "ok",
		"geoip_city_ipv4":       "degraded",
		"geoip_country":         "ok",
		"blocklist_custom_feed": "error",
	}, []string{"geoip_city_ipv4", "geoip_country", "blocklist_custom_feed"}, "en")
	if got, want := healthEntryNames(checks), []string{"database", "cache", "disk", "scheduler", "geoip_city_ipv4", "geoip_country", "blocklist_custom_feed"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("health check order = %v, want %v", got, want)
	}
	if checks[len(checks)-1].Label != "Check: blocklist_custom_feed" {
		t.Fatalf("unknown check label = %q", checks[len(checks)-1].Label)
	}
}

func healthEntryNames(entries []healthTemplateEntry) []string {
	names := make([]string, len(entries))
	for index, entry := range entries {
		names[index] = entry.Name
	}
	return names
}
