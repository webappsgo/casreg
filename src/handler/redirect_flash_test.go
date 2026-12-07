package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestRedirectFlashIsOneUseAndSafe(t *testing.T) {
	wrapped := RedirectFlash(&config.Config{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/server/settings?notice=saved", http.StatusSeeOther)
			return
		}
		data := make(map[string]any)
		addRedirectFlash(data, r, "en")
		if message, ok := data["FlashMessage"].(string); ok {
			_, _ = w.Write([]byte(message))
		}
	}))

	post := httptest.NewRequest(http.MethodPost, "/server/settings", nil)
	redirect := httptest.NewRecorder()
	wrapped.ServeHTTP(redirect, post)
	if cookie := redirect.Result().Cookies(); len(cookie) != 1 || cookie[0].Name != "casreg_flash" || cookie[0].Value != "success" {
		t.Fatalf("redirect flash cookie = %#v", cookie)
	}

	get := httptest.NewRequest(http.MethodGet, "/server/settings", nil)
	get.AddCookie(&http.Cookie{Name: "casreg_flash", Value: "success"})
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, get)
	if !strings.Contains(response.Body.String(), "The action completed successfully.") {
		t.Fatalf("one-use message = %q", response.Body.String())
	}
	if cookie := response.Result().Cookies(); len(cookie) != 1 || cookie[0].Name != "casreg_flash" || cookie[0].MaxAge >= 0 {
		t.Fatalf("flash clearing cookie = %#v", cookie)
	}

	get = httptest.NewRequest(http.MethodGet, "/server/settings", nil)
	response = httptest.NewRecorder()
	wrapped.ServeHTTP(response, get)
	if response.Body.Len() != 0 {
		t.Fatalf("flash repeated without cookie: %q", response.Body.String())
	}
}
