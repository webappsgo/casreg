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

func TestAdminAuthPolicyPageAndWebAction(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	assets := os.DirFS("..")
	page := protectedAdminPage(cfg, db, AdminConfigurationPage(cfg, db, assets, "auth"))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/auth", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	for _, expected := range []string{`method="post"`, `action="/server/administration/security/auth"`, `name="password.min_length"`, `name="password.require_uppercase"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("auth page missing %q: status=%d body=%s", expected, response.Code, response.Body.String())
		}
	}

	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "password.min_length": {"14"},
		"password.require_uppercase": {"0", "1"}, "password.require_lowercase": {"0"},
		"password.require_number": {"0", "1"}, "password.require_special": {"0", "1"},
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/security/auth", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAuthSettingsWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/auth?notice=saved" {
		t.Fatalf("save status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if policy := cfg.Security.Password; policy.MinLength != 14 || !policy.RequireUppercase || policy.RequireLowercase || !policy.RequireNumber || !policy.RequireSpecial {
		t.Fatalf("password policy was not applied: %+v", policy)
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "min_length: 14") {
		t.Fatalf("password policy not persisted: %s", contents)
	}
}

func TestAdminAuthPolicyWebActionRejectsInvalidAndUnknownFields(t *testing.T) {
	for _, form := range []url.Values{
		{"password.min_length": {"7"}},
		{"password.min_length": {"12"}, "unexpected": {"value"}},
	} {
		db, cfg, session, _ := newAdminPageFlow(t)
		cfg.Security.Password.MinLength = 8
		csrf, err := middleware.GenerateCSRFToken(cfg)
		if err != nil {
			t.Fatal(err)
		}
		form.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		response := httptest.NewRecorder()
		protectedAdminPage(cfg, db, AdminAuthSettingsWebAction(cfg)).ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "?notice=invalid") {
			t.Fatalf("invalid form status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
		}
		if cfg.Security.Password.MinLength != 8 {
			t.Fatalf("invalid form changed runtime policy: %+v", cfg.Security.Password)
		}
		if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.yml")); !os.IsNotExist(err) {
			t.Fatalf("invalid form wrote server.yml: %v", err)
		}
	}
}
