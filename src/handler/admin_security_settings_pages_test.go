package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminSecuritySettingsPagesRenderAndSaveWithoutJavaScript(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	settingsPath := "/server/administration/security/settings"
	ratePath := "/server/administration/security/ratelimit"
	router := chi.NewRouter()
	router.Get(settingsPath, AdminSecuritySettingsPage(cfg, db, server.Assets, false))
	router.Post(settingsPath, AdminSecuritySettingsPage(cfg, db, server.Assets, false))
	router.Get(ratePath, AdminSecuritySettingsPage(cfg, db, server.Assets, true))
	router.Post(ratePath, AdminSecuritySettingsPage(cfg, db, server.Assets, true))
	app := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	request := func(method, path string, body io.Reader, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		app.ServeHTTP(res, req)
		return res
	}
	for _, check := range []struct{ path, heading, field string }{{settingsPath, "Security settings", "admin_path"}, {ratePath, "Rate limits", "strict.requests"}} {
		response := request(http.MethodGet, check.path, nil)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), check.heading) || !strings.Contains(response.Body.String(), `name="csrf_token"`) || !strings.Contains(response.Body.String(), `name="`+check.field+`"`) || !strings.Contains(response.Body.String(), `method="post"`) {
			t.Fatalf("GET %s status=%d body=%s", check.path, response.Code, response.Body.String())
		}
	}
	get := request(http.MethodGet, settingsPath, nil)
	tokens := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(get.Body.String())
	if len(tokens) != 2 || len(get.Result().Cookies()) == 0 {
		t.Fatalf("security form missing CSRF token: %s", get.Body.String())
	}
	values := url.Values{
		"csrf_token": {tokens[1]}, "admin_path": {"administration"},
		"rate_limit.read.requests": {"200"}, "rate_limit.read.window": {"120"},
		"rate_limit.write.requests": {"10"}, "rate_limit.write.window": {"60"},
		"rate_limit.health.requests": {"120"}, "rate_limit.health.window": {"60"}, "rate_limit.global_burst": {"240"},
		"cors.origins": {"https://registry.example.com"}, "cors.methods": {"GET", "POST"}, "hsts.max_age": {"8760h"}, "hsts.enabled": {"on"}, "hsts.include_subdomains": {"on"}, "hsts.preload": {"on"},
		"security.account_lockout.soft_lock_attempts": {"5"}, "security.account_lockout.soft_lock_window": {"15m"}, "security.account_lockout.soft_lock_duration": {"15m"},
		"security.account_lockout.hard_lock_attempts": {"10"}, "security.account_lockout.hard_lock_window": {"1h"}, "security.account_lockout.hard_lock_duration": {"1h"},
		"security.account_lockout.permanent_lock_attempts": {"15"}, "security.account_lockout.permanent_lock_window": {"24h"},
		"ip_block.first_duration": {"1h"}, "ip_block.max_duration": {"168h"},
	}
	post := httptest.NewRequest(http.MethodPost, settingsPath, strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	post.AddCookie(get.Result().Cookies()[0])
	response := httptest.NewRecorder()
	app.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=saved") || cfg.RateLimit.Read.Requests != 200 || !cfg.Web.HSTS.Enabled || !cfg.Web.HSTS.IncludeSubdomains || !cfg.Web.HSTS.Preload {
		t.Fatalf("POST status=%d location=%q requests=%d hsts=%+v body=%s", response.Code, response.Header().Get("Location"), cfg.RateLimit.Read.Requests, cfg.Web.HSTS, response.Body.String())
	}
}

func TestAdminSecuritySettingsFormRejectsInvalidFields(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	path := "/server/administration/security/ratelimit"
	router := chi.NewRouter()
	router.Post(path, AdminSecuritySettingsPage(cfg, db, server.Assets, true))
	app := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrf}, "read.requests": {"0"}, "read.window": {"60"}, "write.requests": {"10"}, "write.window": {"60"}, "health.requests": {"120"}, "health.window": {"60"}, "strict.requests": {"10"}, "strict.window": {"60"}, "file_upload.requests": {"10"}, "file_upload.window": {"60"}, "global_burst": {"240"}, "auth_failures.requests": {"10"}, "auth_failures.window": {"60"}, "auth_failures.prefix_requests": {"10"}, "auth_failures.global_requests": {"10"}, "auth.login.requests": {"10"}, "auth.login.window": {"60"}, "auth.password_reset.requests": {"10"}, "auth.password_reset.window": {"60"}, "auth.registration.requests": {"10"}, "auth.registration.window": {"60"}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	res := httptest.NewRecorder()
	app.ServeHTTP(res, req)
	if res.Code != http.StatusSeeOther || !strings.Contains(res.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("invalid rate-limit form status=%d location=%q body=%s", res.Code, res.Header().Get("Location"), res.Body.String())
	}
}

func TestAdminRateLimitPageSavesCompleteSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	path := "/server/administration/security/ratelimit"
	router := chi.NewRouter()
	page := AdminSecuritySettingsPage(cfg, db, server.Assets, true)
	router.Get(path, page)
	router.Post(path, page)
	app := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	getResponse := httptest.NewRecorder()
	app.ServeHTTP(getResponse, get)
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(getResponse.Body.String())
	if len(csrf) != 2 || len(getResponse.Result().Cookies()) == 0 {
		t.Fatalf("rate-limit form missing CSRF token: %s", getResponse.Body.String())
	}
	values := url.Values{"csrf_token": {csrf[1]}, "read.requests": {"120"}, "read.window": {"60"}, "write.requests": {"10"}, "write.window": {"60"}, "health.requests": {"120"}, "health.window": {"60"}, "strict.requests": {"20"}, "strict.window": {"30"}, "file_upload.requests": {"10"}, "file_upload.window": {"60"}, "global_burst": {"240"}, "auth_failures.requests": {"5"}, "auth_failures.window": {"900"}, "auth_failures.prefix_requests": {"3"}, "auth_failures.global_requests": {"30"}, "auth.login.requests": {"5"}, "auth.login.window": {"900"}, "auth.password_reset.requests": {"3"}, "auth.password_reset.window": {"3600"}, "auth.registration.requests": {"10"}, "auth.registration.window": {"3600"}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	req.AddCookie(getResponse.Result().Cookies()[0])
	response := httptest.NewRecorder()
	app.ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=saved") || cfg.RateLimit.Strict.Requests != 20 || cfg.RateLimit.Auth.PasswordReset.Window.Seconds() != 3600 {
		t.Fatalf("rate-limit POST status=%d location=%q strict=%d reset-window=%s", response.Code, response.Header().Get("Location"), cfg.RateLimit.Strict.Requests, cfg.RateLimit.Auth.PasswordReset.Window)
	}
}
