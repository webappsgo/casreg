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

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminUpdateSettingsPageAndWebActionPersistCanonicalSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Version = "1.0.0"
	if err := db.AutoMigrate(&model.UpdateCheckState{}); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Update.Branch = "stable"
	cfg.Server.Update.DeferDays = 2
	if err := model.SaveUpdateCheckState(db, model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: "stable", CurrentVersion: cfg.Version, LatestVersion: "9.9.9", Available: true, CheckedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	page := protectedAdminPage(cfg, db, AdminConfigurationPage(cfg, db, os.DirFS(".."), "updates"))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Release channel") || !strings.Contains(response.Body.String(), "Minimum CLI version") || !strings.Contains(response.Body.String(), `action="/server/administration/updates/check"`) || !strings.Contains(response.Body.String(), `action="/server/administration/updates/apply"`) || !strings.Contains(response.Body.String(), `action="/server/administration/updates/dismiss"`) || !strings.Contains(response.Body.String(), `action="/server/administration/restart"`) {
		t.Fatalf("updates page status=%d body=%s", response.Code, response.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "branch": {"beta"}, "auto_install": {"0", "1"},
		"defer_days": {"14"}, "cli_min_version": {"20261203120000-beta"},
		"agent_min_version": {"20261204120000-beta"},
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/updates", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "updates")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !cfg.Server.Update.AutoInstall || cfg.Server.Update.Branch != "beta" || cfg.Server.Update.DeferDays != 14 {
		t.Fatalf("update save status=%d settings=%+v body=%s", response.Code, cfg.Server.Update, response.Body.String())
	}
	settings, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.d", "maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"branch: beta", "auto_install: true", "defer_days: 14", "cli_min_version: 20261203120000-beta"} {
		if !strings.Contains(string(settings), expected) {
			t.Errorf("persisted update config lacks %q: %s", expected, settings)
		}
	}
}

func TestAdminUpdateSettingsAPIRequiresChannelCompatibleMinimum(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	cfg.Server.Update.Branch = "stable"
	handler := AdminAreaSettingsAPI(cfg, "updates")
	getRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	getResponse := httptest.NewRecorder()
	handler.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `"branch": "stable"`) {
		t.Fatalf("update settings API GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"branch":"stable","defer_days":7,"cli_min_version":"20261203120000-beta"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid minimum version status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"branch":"devel","auto_install":false,"defer_days":7,"cli_min_version":"abcdef0"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || cfg.Server.Update.Branch != "devel" || cfg.Server.Update.AutoInstall || cfg.Server.Update.CLIMinVersion != "abcdef0" {
		t.Fatalf("valid update API patch status=%d settings=%+v body=%s", response.Code, cfg.Server.Update, response.Body.String())
	}
}
