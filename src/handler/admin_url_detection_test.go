package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

func TestAdminURLDetectionPageRendersSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Server.URLDetection = config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	page := protectedAdminPage(cfg, db, AdminURLDetectionPage(cfg, db, os.DirFS("..")))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/url?lang=es", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Muestras mínimas") || !strings.Contains(response.Body.String(), "Origen público para enlaces de activación") {
		t.Fatalf("URL detection page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminURLDetectionWebActionPersistsValidatedSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Server.URLDetection = config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "learning": {"0", "1"}, "min_samples": {"5"},
		"sample_window": {"2m"}, "log_changes": {"0"}, "live_reload": {"0", "1"},
		"public_origin": {"http://127.0.0.1:8080"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/url", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminURLDetectionWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || cfg.Server.PublicOrigin != "http://127.0.0.1:8080" || cfg.Server.URLDetection != (config.URLDetectionConfig{Learning: true, MinSamples: 5, SampleWindow: 2 * time.Minute, LogChanges: false, LiveReload: true}) {
		t.Fatalf("URL detection save status=%d origin=%q settings=%+v body=%s", response.Code, cfg.Server.PublicOrigin, cfg.Server.URLDetection, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.d", "web.yml")); err != nil {
		t.Fatalf("web drop-in was not written: %v", err)
	}
}

func TestAdminURLDetectionWebActionRejectsInvalidPublicOrigin(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Server.URLDetection = config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "learning": {"1"}, "min_samples": {"3"}, "sample_window": {"5m"}, "log_changes": {"1"}, "live_reload": {"1"}, "public_origin": {"http://registry.example.com"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/url", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminURLDetectionWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "server.public_origin") || cfg.Server.PublicOrigin != "https://registry.example.com" {
		t.Fatalf("invalid public origin changed settings: status=%d origin=%q", response.Code, cfg.Server.PublicOrigin)
	}
}
