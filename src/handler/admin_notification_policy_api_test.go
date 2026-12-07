package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/middleware"
)

func TestAdminNotificationPolicyAPIGetAndPatch(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	cfg.Server.Notifications.SSLExpiringDays = 7
	cfg.Server.Notifications.BackupFailure = true
	handler := AdminNotificationPolicyAPI(cfg)
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"ssl_expiring_days": 7`) || !strings.Contains(get.Body.String(), `"backup_failure": true`) {
		t.Fatalf("notification policy GET status=%d body=%s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"notifications":{"backup_success":true,"ssl_expiring_days":3}}`))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	handler.ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"backup_success": true`) || !strings.Contains(updated.Body.String(), `"ssl_expiring_days": 3`) || cfg.Server.Notifications.SSLExpiringDays != 3 {
		t.Fatalf("notification policy PATCH status=%d settings=%+v body=%s", updated.Code, cfg.Server.Notifications, updated.Body.String())
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(contents), "backup_success: true") || !strings.Contains(string(contents), "ssl_expiring_days: 3") {
		t.Fatalf("notification policy persistence contents=%s err=%v", contents, err)
	}
}

func TestAdminNotificationPolicyPageAndWebAction(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	page := protectedAdminPage(cfg, db, AdminConfigurationPage(cfg, db, os.DirFS(".."), "notifications"))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Backup success") || !strings.Contains(response.Body.String(), "Urgent expiry threshold") {
		t.Fatalf("notification policy page status=%d body=%s", response.Code, response.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token":                       {csrf},
		"notifications.backup_success":     {"0", "1"},
		"notifications.backup_failure":     {"1"},
		"notifications.ssl_expiring":       {"1"},
		"notifications.ssl_expiring_days":  {"3"},
		"notifications.ssl_renewal_failed": {"0"},
		"notifications.security_alerts":    {"1"},
		"notifications.update_available":   {"0"},
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "notifications")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !cfg.Server.Notifications.BackupSuccess || cfg.Server.Notifications.SSLExpiringDays != 3 || cfg.Server.Notifications.SSLRenewalFailed {
		t.Fatalf("notification policy form status=%d settings=%+v body=%s", response.Code, cfg.Server.Notifications, response.Body.String())
	}
}

func TestAdminNotificationPolicyAPIRejectsUnknownAndInvalidValues(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	handler := AdminNotificationPolicyAPI(cfg)
	for _, body := range []string{`{"notifications":{"unknown":true}}`, `{"notifications":{"ssl_expiring_days":14}}`} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(body))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid notification policy status=%d body=%s", response.Code, response.Body.String())
		}
	}
}
