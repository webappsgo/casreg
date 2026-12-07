package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestAdminEmailPatchPreservesAndClearsPassword(t *testing.T) {
	storedPassword := testutil.Credential(t, "")
	replacementPassword := testutil.Credential(t, "")
	jsonBody := func(value any) string {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	for _, test := range []struct {
		name          string
		body          string
		wantPassword  string
		wantHost      string
		invalidStatus bool
	}{
		{name: "omitted password preserves", body: jsonBody(map[string]any{"smtp": map[string]any{"host": "mail.example.com"}}), wantPassword: storedPassword, wantHost: "mail.example.com"},
		{name: "empty password preserves", body: jsonBody(map[string]any{"smtp": map[string]any{"password": ""}}), wantPassword: storedPassword, wantHost: "smtp.example.com"},
		{name: "null password clears", body: jsonBody(map[string]any{"smtp": map[string]any{"password": nil}}), wantPassword: "", wantHost: "smtp.example.com"},
		{name: "unknown setting rejected", body: jsonBody(map[string]any{"smtp": map[string]any{"password": replacementPassword, "unexpected": true}}), wantPassword: storedPassword, wantHost: "smtp.example.com", invalidStatus: true},
		{name: "invalid port rejected", body: jsonBody(map[string]any{"smtp": map[string]any{"port": 70000}}), wantPassword: storedPassword, wantHost: "smtp.example.com", invalidStatus: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{SMTP: config.SMTPConfig{
				Host: "smtp.example.com", Port: 587, Username: "operator",
				Password: storedPassword, From: "robot@example.test", FromName: "Robot", TLS: "starttls",
			}}
			request := httptest.NewRequest("PATCH", "/email", strings.NewReader(test.body))
			patch, err := decodeAdminEmailPatch(httptest.NewRecorder(), request)
			if test.invalidStatus {
				if err == nil {
					settings, password, applyErr := applyAdminEmailPatch(cfg, patch)
					_ = settings
					_ = password
					err = applyErr
				}
				if err == nil {
					t.Fatal("invalid settings were accepted")
				}
				if cfg.SMTP.Password != storedPassword || cfg.SMTP.Host != "smtp.example.com" {
					t.Fatal("invalid patch changed the current settings")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			settings, password, err := applyAdminEmailPatch(cfg, patch)
			if err != nil {
				t.Fatal(err)
			}
			if settings.SMTP.Host != test.wantHost {
				t.Fatalf("host = %q, want %q", settings.SMTP.Host, test.wantHost)
			}
			if password == nil && test.wantPassword != storedPassword {
				t.Fatal("password patch omitted")
			}
			if password != nil && *password != test.wantPassword {
				t.Fatal("password patch did not produce the expected state")
			}
			response, err := json.Marshal(settings)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(response), storedPassword) || strings.Contains(string(response), replacementPassword) {
				t.Fatal("email settings response exposed an SMTP password")
			}
		})
	}
}

func TestAdminEmailTemplateParses(t *testing.T) {
	if _, err := parseAdminShellPage(server.Assets, "server/template/page/admin_email.tmpl"); err != nil {
		t.Fatalf("parse admin email page: %v", err)
	}
}

func TestAdminEmailAPIIsRedactedAndPersistsPartialChanges(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigDir = t.TempDir()
	previousPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	cfg.SMTP = config.SMTPConfig{Host: "smtp.example.com", Port: 587, Username: "operator", Password: previousPassword, From: "robot@example.test", FromName: "Robot", TLS: "starttls"}
	api := middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(AdminEmailAPI(cfg, db)))
	request := httptest.NewRequest(http.MethodGet, "/email", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), previousPassword) || !strings.Contains(response.Body.String(), `"password_configured": true`) {
		t.Fatalf("email settings GET status=%d body=%s", response.Code, response.Body.String())
	}
	patchBody, err := json.Marshal(map[string]any{"smtp": map[string]string{"host": "mail.example.com", "password": newPassword}})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPatch, "/email", strings.NewReader(string(patchBody)))
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), newPassword) || cfg.SMTP.Host != "mail.example.com" || cfg.SMTP.Password != newPassword {
		t.Fatalf("email settings PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	area, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(area), newPassword) || !strings.Contains(string(secrets), newPassword) {
		t.Fatal("SMTP password was written outside secrets.yml")
	}
	for _, test := range []struct {
		body string
		code int
	}{
		{body: `{"smtp":`, code: http.StatusBadRequest},
		{body: `{"smtp":{"unexpected":true}}`, code: http.StatusUnprocessableEntity},
		{body: `{"smtp":{"port":70000}}`, code: http.StatusUnprocessableEntity},
	} {
		request = httptest.NewRequest(http.MethodPatch, "/email", strings.NewReader(test.body))
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response = httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != test.code || cfg.SMTP.Host != "mail.example.com" || cfg.SMTP.Password != newPassword {
			t.Fatalf("invalid PATCH status=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func TestAdminEmailPageUsesEmbeddedShellAndHidesPassword(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	privatePassword := testutil.Credential(t, "")
	cfg.SMTP = config.SMTPConfig{Host: "smtp.example.com", Port: 587, Password: privatePassword, From: "robot@example.test", FromName: "Robot", TLS: "starttls"}
	page := protectedAdminPage(cfg, db, AdminEmailPage(cfg, db, server.Assets))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `name="to"`) || !strings.Contains(body, `name="csrf_token"`) || strings.Contains(body, privatePassword) || strings.Contains(body, "/network/tor") || !strings.Contains(body, "/network/i2p") || !strings.Contains(body, `id="navigation"`) || !strings.Contains(body, `href="/server/administration/email" aria-current="page"`) || !strings.Contains(body, `data-theme="dark"`) || !strings.Contains(body, "SMTP settings") {
		t.Fatalf("email settings page status=%d body=%s", response.Code, response.Body.String())
	}
	cfg.I18n.DefaultLanguage = "ar"
	request = httptest.NewRequest(http.MethodGet, "/server/administration/email", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	body = response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `<html lang="ar" dir="rtl"`) || !strings.Contains(body, "إعدادات SMTP") {
		t.Fatalf("Arabic email settings page status=%d body=%s", response.Code, body)
	}
	cfg.I18n.DefaultLanguage = "en"
	page = AdminTorMounted(true)(protectedAdminPage(cfg, db, AdminEmailPage(cfg, db, server.Assets)))
	request = httptest.NewRequest(http.MethodGet, "/server/administration/email", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/network/tor") {
		t.Fatalf("email settings page omitted mounted Tor route: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminEmailTestAPIUsesAdminFallbackAndMasksRecipient(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.Model(&model.ServerAdmin{}).Where("id = ?", admin.ID).Update("email", "operator@example.test").Error; err != nil {
		t.Fatal(err)
	}
	cfg.SMTP = config.SMTPConfig{Host: "127.0.0.1", Port: 1, From: "robot@example.test", FromName: "Robot", TLS: "none"}
	api := middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(AdminEmailTestAPI(cfg, db)))
	request := httptest.NewRequest(http.MethodPost, "/email/test", strings.NewReader(`{}`))
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"queued": true`) || !strings.Contains(response.Body.String(), `"recipient": "masked"`) || strings.Contains(response.Body.String(), "operator@example.test") {
		t.Fatalf("test email response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminEmailWebActionRequiresCSRFAndPreservesBlankPassword(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigDir = t.TempDir()
	password := testutil.Credential(t, "")
	initial := map[string]any{
		"smtp": map[string]any{"host": "old.example.com", "port": 587, "username": "operator", "tls": "starttls"},
		"from": map[string]any{"name": "Robot", "email": "robot@example.test"},
	}
	if err := config.WriteEmailSettings(cfg.ConfigDir, initial, &password); err != nil {
		t.Fatal(err)
	}
	cfg.SMTP = config.SMTPConfig{Host: "old.example.com", Port: 587, Username: "operator", Password: password, From: "robot@example.test", FromName: "Robot", TLS: "starttls"}
	page := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(AdminEmailWebAction(cfg, db, "save"))))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token":                               {csrf},
		"server.notifications.email.smtp.host":     {"mail.example.com"},
		"server.notifications.email.smtp.port":     {"587"},
		"server.notifications.email.smtp.username": {"operator"},
		"server.notifications.email.smtp.password": {""},
		"server.notifications.email.smtp.tls":      {"starttls"},
		"server.notifications.email.from.name":     {"Robot"},
		"server.notifications.email.from.email":    {"robot@example.test"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/email", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || cfg.SMTP.Host != "mail.example.com" || cfg.SMTP.Password != password {
		t.Fatalf("email save status=%d location=%q config=%+v", response.Code, response.Header().Get("Location"), cfg.SMTP)
	}
	secrets, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), password) {
		t.Fatalf("blank form password did not preserve secrets.yml: %v", err)
	}
	form.Set("csrf_token", "invalid")
	request = httptest.NewRequest(http.MethodPost, "/server/administration/email", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("email save accepted an invalid CSRF token: status=%d body=%s", response.Code, response.Body.String())
	}
}
