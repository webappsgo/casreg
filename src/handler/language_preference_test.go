package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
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

func TestPrivacySignalsDisablePersonalizedThemeAndLanguage(t *testing.T) {
	cfg := &config.Config{I18n: config.I18nConfig{DefaultLanguage: "en"}}
	cfg.Web.Headers.HonorDNT = true
	user := &model.User{Theme: "light"}
	next := LanguageResolver(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := requestLanguage(r); got != "en" {
			t.Errorf("resolved language = %q, want configured default en", got)
		}
		if got := validThemeCookie(r); got != "dark" {
			t.Errorf("theme cookie preference = %q, want default dark", got)
		}
		if got := accountTheme(r, user); got != "dark" {
			t.Errorf("account theme preference = %q, want default dark", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name   string
		header string
		value  string
	}{
		{name: "opted-in DNT", header: "DNT", value: "1"},
		{name: "GPC", header: "Sec-GPC", value: "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Accept-Language", "fr")
			request.Header.Set(test.header, test.value)
			request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
			response := httptest.NewRecorder()
			PrivacySignalMiddleware(cfg, nil)(next).ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("response status = %d, want %d", response.Code, http.StatusNoContent)
			}
		})
	}
}
