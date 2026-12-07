package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

func TestAdminMetricsSettingsAPIPersistsAndReturnsControls(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	cfg.Server.Metrics = config.MetricsConfig{Enabled: true, RootEnabled: true, IncludeSystem: true, IncludeRuntime: true, AllowUnauthenticated: true}
	handler := AdminMetricsSettingsAPI(cfg)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || cfg.Server.Metrics.Enabled || !cfg.Server.Metrics.RootEnabled || !cfg.Server.Metrics.IncludeSystem || !cfg.Server.Metrics.IncludeRuntime || !cfg.Server.Metrics.AllowUnauthenticated {
		t.Fatalf("metrics patch status=%d cfg=%+v body=%s", response.Code, cfg.Server.Metrics, response.Body.String())
	}
	settings, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.d", "observability.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: false"} {
		if !strings.Contains(string(settings), expected) {
			t.Errorf("metrics settings lack %q: %s", expected, settings)
		}
	}
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"include_runtime": true`) {
		t.Fatalf("metrics GET status=%d body=%s", get.Code, get.Body.String())
	}
}

func TestAdminMetricsWebActionRequiresAdminAndPersists(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "enabled": {"0", "1"}, "root_enabled": {"0"}, "include_system": {"0", "1"}, "include_runtime": {"0"}, "allow_unauthenticated": {"0"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminMetricsWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !cfg.Server.Metrics.Enabled || cfg.Server.Metrics.RootEnabled || !cfg.Server.Metrics.IncludeSystem || cfg.Server.Metrics.IncludeRuntime {
		t.Fatalf("metrics form status=%d config=%+v body=%s", response.Code, cfg.Server.Metrics, response.Body.String())
	}
}
