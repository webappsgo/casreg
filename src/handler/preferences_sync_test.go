package handler

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

func TestPreferenceSyncCodeDecodesSupportedFormats(t *testing.T) {
	query := "lang=en&theme=light"
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	for name, input := range map[string]string{"query": query, "padded": code + "=", "unpadded": code, "url": "https://example.test/server/preferences/sync/import?" + query} {
		t.Run(name, func(t *testing.T) {
			got := decodePreferenceCode(input)
			if got.Get("theme") != "light" || got.Get("lang") != "en" {
				t.Fatalf("decoded values = %#v", got)
			}
		})
	}
}

func TestPreferenceImportDirectValuesOverrideCode(t *testing.T) {
	code := base64.RawURLEncoding.EncodeToString([]byte("theme=dark&lang=en"))
	query := url.Values{"code": {code}, "theme": {"light"}}
	got := importValues(query, nil)
	if got.Get("theme") != "light" || got.Get("lang") != "en" {
		t.Fatalf("values = %#v", got)
	}
}

func TestPreferenceValidationAndExcludedControls(t *testing.T) {
	for _, key := range []string{"cookie_consent", "ccpa_opt_out", config.InternalName + "_build", "session_token", "code", "csrf_token"} {
		if isPreferenceControl(key) {
			continue
		}
		if _, ok := validatePreference(&config.Config{}, key, "value"); ok {
			t.Errorf("excluded key %q accepted", key)
		}
	}
	for _, pair := range [][2]string{{"theme", "sepia"}, {"lang", "zz"}, {config.InternalName + "_pref_sort", "bad value"}} {
		if _, ok := validatePreference(&config.Config{}, pair[0], pair[1]); ok {
			t.Errorf("invalid %s=%q accepted", pair[0], pair[1])
		}
	}
}

func TestPreferenceImportConsentGateAndCookieAttributes(t *testing.T) {
	cfg := &config.Config{}
	request := httptest.NewRequest("GET", "http://registry.example.com/server/preferences/sync/import?theme=light", nil)
	response := httptest.NewRecorder()
	result := applyPreferenceValues(response, request, cfg, request.URL.Query())
	if !result.ConsentRequired || len(result.Applied) != 0 || !containsString(result.Ignored, "theme") {
		t.Fatalf("result = %#v", result)
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatal("preference cookie written without same-device consent")
	}

	request = httptest.NewRequest("GET", "https://registry.example.com/server/preferences/sync/import?theme=light", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	response = httptest.NewRecorder()
	result = applyPreferenceValues(response, request, cfg, request.URL.Query())
	cookies := response.Result().Cookies()
	if result.ConsentRequired || len(cookies) != 1 || cookies[0].Name != "theme" || cookies[0].Value != "light" {
		t.Fatalf("result/cookies = %#v / %#v", result, cookies)
	}
	if cookies[0].Path != "/" || cookies[0].MaxAge != 31536000 || !cookies[0].Secure || cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie attributes = %#v", cookies[0])
	}
}

func TestPreferenceImportIsAdditiveAndRedirectIsSafe(t *testing.T) {
	request := httptest.NewRequest("GET", "http://registry.example.com/server/preferences/sync/import?theme=light", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
	if got := readPreferenceSyncState(request, &config.Config{}); got.Lang != "en" {
		t.Fatalf("existing cookie not retained: %#v", got)
	}
	for _, target := range []string{"//evil.example.com", `/\evil`, "https://evil.example.com/", "/ok\r\nLocation: https://evil.example.com"} {
		if _, ok := safePreferenceTarget(target); ok {
			t.Errorf("unsafe redirect accepted: %q", target)
		}
	}
	for _, target := range []string{"/settings?tab=privacy", "/images/team/app"} {
		if _, ok := safePreferenceTarget(target); !ok {
			t.Errorf("safe redirect rejected: %q", target)
		}
	}
}

func TestPreferenceCodeLimit(t *testing.T) {
	long := strings.Repeat("a", 2049)
	query := url.Values{"code": {long}, "theme": {"light"}}
	got := importValues(query, nil)
	if got.Get("theme") != "light" || got.Get("code") != "" {
		t.Fatalf("values = %#v", got)
	}
}

func TestPreferenceSyncPageContainsInlineExportAndProtectedImportForm(t *testing.T) {
	cfg := &config.Config{I18n: config.I18nConfig{AvailableLanguages: []string{"en", "ar"}}}
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/preferences/sync?lang=ar", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	GuestPreferencesSync(cfg).ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{`<h1 class="page-title">Sync preferences</h1>`, `id="sync-url"`, `id="sync-code"`, `data-copy="sync-url"`, `data-copy="sync-code"`, `method="POST" action="/server/preferences/sync"`, `name="csrf_token"`, `name="code"`, `/static/js/app.js`} {
		if !strings.Contains(body, expected) {
			t.Errorf("sync page missing %q", expected)
		}
	}
	if !strings.Contains(body, `<html lang="ar" dir="rtl"`) {
		t.Fatal("sync page did not render the requested language and direction")
	}
	if strings.Contains(body, "<style") || strings.Contains(body, "onclick=") || strings.Contains(body, "<script>") {
		t.Fatal("sync page contains inline styling or executable code")
	}
}

func TestPreferenceSyncWebSubmissionsAlwaysRedirect(t *testing.T) {
	for name, form := range map[string]string{"empty": "", "invalid": "theme=sepia", "oversized-code": "code=" + strings.Repeat("x", 2049)} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader(form))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			GuestPreferencesSyncForm(&config.Config{}).ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("web sync response = %d, headers=%v", response.Code, response.Header())
			}
		})
	}
}

func TestPreferenceSyncRequiresCSRFBeforeAcceptingEmptySubmission(t *testing.T) {
	cfg := &config.Config{Security: config.SecurityConfig{CSRFSecret: "preference-test-secret"}}
	wrapped := middleware.Security(cfg)(GuestPreferencesSyncForm(cfg))

	missing := httptest.NewRecorder()
	missingRequest := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences/sync", strings.NewReader(""))
	missingRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrapped.ServeHTTP(missing, missingRequest)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "CSRF_FAILED") {
		t.Fatalf("empty submission without CSRF = %d %s", missing.Code, missing.Body.String())
	}

	token, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, form := range map[string]string{"empty": "csrf_token=" + url.QueryEscape(token), "invalid-code": "csrf_token=" + url.QueryEscape(token) + "&code=invalid"} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences/sync", strings.NewReader(form))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
			wrapped.ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther {
				t.Fatalf("valid-CSRF %s submission = %d %s", name, response.Code, response.Body.String())
			}
		})
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
