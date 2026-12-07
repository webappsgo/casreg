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

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestEmailTemplatePreviewRendersSubmittedContentWithoutSaving(t *testing.T) {
	configDir := t.TempDir()
	cfg := &config.Config{ConfigDir: configDir}
	cfg.Application.Name = "Preview Registry"
	cfg.Server.FQDN = "preview.example.com"
	content := model.EmailTemplateContent{Subject: "Welcome to {app_name}", Body: "Hello {recipient_email} at {fqdn}"}
	preview := renderEmailTemplatePreview(cfg, nil, content)
	if preview.Subject != "Welcome to Preview Registry" || preview.Body != "Hello user@example.test at preview.example.com" {
		t.Fatalf("unexpected rendered preview: %#v", preview)
	}
	if _, err := os.Stat(filepath.Join(configDir, "email")); !os.IsNotExist(err) {
		t.Fatalf("preview created or changed the template directory: %v", err)
	}
	if strings.Contains(preview.Body, "{fqdn}") {
		t.Fatal("preview left a sample variable unresolved")
	}
}

func TestAdminEmailTemplatePagesRenderShellAndKeepSessionTokenPrivate(t *testing.T) {
	db, cfg, sessionToken, _ := newAdminPageFlow(t)
	cfg.Application.Name = "Mail Registry"
	router := chi.NewRouter()
	router.Get("/server/{admin_path}/email/templates", AdminEmailTemplatesPage(cfg, db, server.Assets, false))
	router.Get("/server/{admin_path}/email/templates/{name}", AdminEmailTemplatesPage(cfg, db, server.Assets, true))
	page := protectedAdminPage(cfg, db, router)

	for _, test := range []struct {
		path string
		want []string
	}{
		{path: "/server/administration/email/templates", want: []string{`class="admin-footer site-footer"`, "user_welcome", "password_reset"}},
		{path: "/server/administration/email/templates/user_welcome", want: []string{`action="/server/administration/email/templates/user_welcome"`, "Welcome to {app_name}", "recipient_email"}},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
			response := httptest.NewRecorder()
			page.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				t.Fatalf("page status=%d body=%s", response.Code, body)
			}
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("page is missing %q", want)
				}
			}
			if strings.Contains(body, sessionToken) {
				t.Fatal("admin session token was exposed in rendered HTML")
			}
		})
	}

	badName := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/not_a_template", nil)
	badName.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, badName)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown template status=%d, want 404", response.Code)
	}
}

func TestAdminEmailTemplateWebActionsSavePreviewAndResetWithCSRF(t *testing.T) {
	db, cfg, sessionToken, admin := newAdminPageFlow(t)
	cfg.Application.Name = "Preview Registry"
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Handle("/server/{admin_path}/email/templates/{name}", AdminEmailTemplateWebAction(cfg, db, "save", server.Assets))
	router.Handle("/server/{admin_path}/email/templates/{name}/preview", AdminEmailTemplateWebAction(cfg, db, "preview", server.Assets))
	router.Handle("/server/{admin_path}/email/templates/{name}/reset", AdminEmailTemplateWebAction(cfg, db, "reset", server.Assets))
	page := protectedAdminPage(cfg, db, router)
	base := "/server/administration/email/templates/user_welcome"

	post := func(path string, values url.Values, includeCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
		if includeCSRF {
			csrf, err := middleware.GenerateCSRFToken(cfg)
			if err != nil {
				t.Fatal(err)
			}
			values.Set("csrf_token", csrf)
			request.Body = http.NoBody
			request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
			request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		}
		response := httptest.NewRecorder()
		page.ServeHTTP(response, request)
		return response
	}

	values := url.Values{"subject": {"Hello {app_name}"}, "body": {"Welcome to {app_name} ({fqdn}). Sign in at {login_url} as {recipient_email}."}}
	withoutCSRF := post(base, values, false)
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("save without CSRF status=%d, want 403", withoutCSRF.Code)
	}
	saved := post(base, values, true)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != base+"?notice=saved" {
		t.Fatalf("save status=%d location=%q", saved.Code, saved.Header().Get("Location"))
	}
	content, state, err := loadAdminEmailTemplate(cfg, "user_welcome")
	if err != nil || state != "custom" || content.Subject != "Hello {app_name}" {
		t.Fatalf("saved template=%+v state=%q err=%v", content, state, err)
	}

	previewValues := url.Values{"subject": {"Preview {app_name}"}, "body": {"Welcome to {app_name} ({fqdn}). Sign in: {login_url}, recipient {recipient_email}."}}
	preview := post(base+"/preview", previewValues, true)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Preview Registry") || !strings.Contains(preview.Body.String(), "user@example.test") {
		t.Fatalf("preview status=%d body=%s", preview.Code, preview.Body.String())
	}
	if content, _, err := loadAdminEmailTemplate(cfg, "user_welcome"); err != nil || content.Subject != "Hello {app_name}" {
		t.Fatalf("preview changed saved template: %+v err=%v", content, err)
	}

	invalid := url.Values{"subject": {"Invalid {unknown_variable}"}, "body": {"Body"}}
	invalidResponse := post(base, invalid, true)
	if invalidResponse.Code != http.StatusSeeOther || invalidResponse.Header().Get("Location") != base+"?error=invalid" {
		t.Fatalf("invalid save status=%d location=%q", invalidResponse.Code, invalidResponse.Header().Get("Location"))
	}

	badReset := post(base+"/reset", url.Values{"confirm": {"different"}}, true)
	if badReset.Code != http.StatusSeeOther || badReset.Header().Get("Location") != base+"?error=confirm" {
		t.Fatalf("unconfirmed reset status=%d location=%q", badReset.Code, badReset.Header().Get("Location"))
	}
	reset := post(base+"/reset", url.Values{"confirm": {"user_welcome"}}, true)
	if reset.Code != http.StatusSeeOther || reset.Header().Get("Location") != base+"?notice=reset" {
		t.Fatalf("reset status=%d location=%q", reset.Code, reset.Header().Get("Location"))
	}
	if content, state, err := loadAdminEmailTemplate(cfg, "user_welcome"); err != nil || state != "default" || content.Subject == "Hello {app_name}" {
		t.Fatalf("reset template=%+v state=%q err=%v", content, state, err)
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action IN ?", admin.ID, []string{"email.template_updated", "email.template_reset"}).Count(&auditCount).Error; err != nil || auditCount != 2 {
		t.Fatalf("template audit count=%d err=%v, want 2", auditCount, err)
	}
}

func TestAdminEmailTemplateWebActionRedirectsUnauthenticatedAndRejectsMethods(t *testing.T) {
	db, cfg, sessionToken, _ := newAdminPageFlow(t)
	handler := AdminEmailTemplateWebAction(cfg, db, "save", server.Assets)
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, "/", nil))
	if unauthenticated.Code != http.StatusSeeOther || unauthenticated.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated action status=%d location=%q", unauthenticated.Code, unauthenticated.Header().Get("Location"))
	}
	router := chi.NewRouter()
	router.Handle("/server/{admin_path}/email/templates/{name}", handler)
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/user_welcome", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET action status=%d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

// The API tests use the same authenticated in-process admin fixture as the
// page tests, keeping template persistence and auditing local to the test.
func TestAdminEmailTemplatesAPIListReadAndUpdate(t *testing.T) {
	db, cfg, sessionToken, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.Application.Name = "API Registry"
	router := chi.NewRouter()
	router.Handle("/api/templates", AdminEmailTemplatesAPI(cfg, db, "list"))
	router.Handle("/api/templates/{name}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := "update"
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			action = "get"
		}
		AdminEmailTemplatesAPI(cfg, db, action)(w, r)
	}))
	page := protectedAdminPage(cfg, db, router)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}

	listed := request(http.MethodGet, "/api/templates", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"name": "user_welcome"`) || strings.Contains(listed.Body.String(), `"body":`) {
		t.Fatalf("template list status=%d body=%s", listed.Code, listed.Body.String())
	}

	read := request(http.MethodGet, "/api/templates/user_welcome", "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"body":`) || !strings.Contains(read.Body.String(), "{recipient_email}") {
		t.Fatalf("template read status=%d body=%s", read.Code, read.Body.String())
	}

	updated := request(http.MethodPut, "/api/templates/user_welcome", `{"subject":"Hello {app_name}","body":"Welcome {recipient_email} to {app_name} at {fqdn}: {login_url}"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status": "custom"`) {
		t.Fatalf("template update status=%d body=%s", updated.Code, updated.Body.String())
	}
	content, state, err := loadAdminEmailTemplate(cfg, "user_welcome")
	if err != nil || state != "custom" || content.Subject != "Hello {app_name}" || content.Body != "Welcome {recipient_email} to {app_name} at {fqdn}: {login_url}\n" {
		t.Fatalf("persisted template=%+v state=%q err=%v", content, state, err)
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "email.template_updated").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("template update audit count=%d err=%v, want 1", auditCount, err)
	}
}

func TestAdminEmailTemplatesAPIRejectsMalformedRequestsAndDisabledTestSend(t *testing.T) {
	db, cfg, sessionToken, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	for _, action := range []string{"update", "test"} {
		action := action
		router.Handle("/api/templates/{name}/"+action, AdminEmailTemplatesAPI(cfg, db, action))
	}
	router.Handle("/api/templates/{name}", AdminEmailTemplatesAPI(cfg, db, "update"))
	page := protectedAdminPage(cfg, db, router)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}

	for _, test := range []struct {
		name, method, path, body string
		status                   int
	}{
		{name: "malformed update JSON", method: http.MethodPut, path: "/api/templates/user_welcome", body: `{"subject":`, status: http.StatusBadRequest},
		{name: "unknown template", method: http.MethodPut, path: "/api/templates/missing", body: `{"subject":"x","body":"y"}`, status: http.StatusNotFound},
		{name: "invalid recipient", method: http.MethodPost, path: "/api/templates/user_welcome/test", body: `{"to":"invalid"}`, status: http.StatusUnprocessableEntity},
		{name: "SMTP disabled", method: http.MethodPost, path: "/api/templates/user_welcome/test", body: `{"to":"user@example.test"}`, status: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := request(test.method, test.path, test.body)
			if response.Code != test.status {
				t.Fatalf("status=%d, want %d; body=%s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestAdminEmailTemplatesAPIPreviewResetAndSendTestMessage(t *testing.T) {
	db, cfg, sessionToken, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.Application.Name = "Mail Registry"
	cfg.Server.FQDN = "mail.example.com"
	port, messages := startEmailSettingsSMTP(t)
	cfg.SMTP = config.SMTPConfig{Enabled: true, Host: "127.0.0.1", Port: port, From: "robot@example.test", FromName: "Mail Registry"}
	router := chi.NewRouter()
	for _, action := range []string{"preview", "reset", "test"} {
		action := action
		router.Handle("/api/templates/{name}/"+action, AdminEmailTemplatesAPI(cfg, db, action))
	}
	page := protectedAdminPage(cfg, db, router)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}

	preview := request(http.MethodPost, "/api/templates/user_welcome/preview", `{"subject":"Hello {app_name}","body":"Welcome {recipient_email} to {app_name} at {fqdn}. Sign in at {login_url}"}`)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Hello Mail Registry") || !strings.Contains(preview.Body.String(), "user@example.test") {
		t.Fatalf("preview status=%d body=%s", preview.Code, preview.Body.String())
	}
	if _, state, err := loadAdminEmailTemplate(cfg, "user_welcome"); err != nil || state != "default" {
		t.Fatalf("preview changed saved state: state=%q err=%v", state, err)
	}

	testBody := `{"to":"recipient@example.test","subject":"Test {app_name}","body":"Message for {recipient_email} at {app_name} ({fqdn}). Sign in at {login_url}"}`
	sent := request(http.MethodPost, "/api/templates/user_welcome/test", testBody)
	if sent.Code != http.StatusOK || !strings.Contains(sent.Body.String(), `"sent_to": "recipient@example.test"`) || !strings.Contains(sent.Body.String(), `"subject": "[TEST] Test Mail Registry"`) {
		t.Fatalf("test send status=%d body=%s", sent.Code, sent.Body.String())
	}
	select {
	case message := <-messages:
		if !strings.Contains(message, "[TEST] Test Mail Registry") || !strings.Contains(message, "Message for user@example.test") || !strings.Contains(message, "mail.example.com") || !strings.Contains(message, "recipient@example.test") {
			t.Fatalf("unexpected SMTP message: %s", message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP test message was not delivered")
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "email.template_test").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("test-send audit count=%d err=%v, want 1", auditCount, err)
	}

	reset := request(http.MethodPost, "/api/templates/user_welcome/reset", "")
	if reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), `"status": "default"`) {
		t.Fatalf("reset status=%d body=%s", reset.Code, reset.Body.String())
	}
}
