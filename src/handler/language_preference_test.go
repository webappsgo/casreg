package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestLanguagePreferenceCookieRequiresConsentAndSupportedLanguage(t *testing.T) {
	cfg := &config.Config{I18n: config.I18nConfig{AvailableLanguages: []string{"en", "ar"}}}
	wrapped := LanguagePreferenceCookie(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/help?lang=ar", nil)
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || len(response.Result().Cookies()) != 0 {
		t.Fatalf("language cookie without consent = %d %v", response.Code, response.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/help?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true}`)})
	response = httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	var languageCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" {
			languageCookie = cookie
		}
	}
	if languageCookie == nil || languageCookie.Value != "ar" || languageCookie.Path != "/" || languageCookie.MaxAge != 31536000 {
		t.Fatalf("supported language cookie = %#v", languageCookie)
	}

	request = httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/help?lang=invalid", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true}`)})
	response = httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatalf("unsupported language was persisted: %s", strings.TrimSpace(cookie.Value))
		}
	}
}
