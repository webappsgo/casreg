package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/webappsgo/casreg/src/config"
)

func TestErrorPageRendersThemedHTMLWithoutDetails(t *testing.T) {
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}, nil, os.DirFS(".."))
	request := httptest.NewRequest(http.MethodGet, "/missing", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response := httptest.NewRecorder()
	pages.ErrorPage(http.StatusNotFound).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Header().Get("Content-Type"), "text/html") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("error response metadata = %d %v", response.Code, response.Header())
	}
	body := response.Body.String()
	if !strings.Contains(body, `class="theme-light"`) || !strings.Contains(body, "404") || !strings.Contains(body, "Go home") || strings.Contains(body, "stack trace") {
		t.Fatalf("error page is not themed or disclosed details: %s", body)
	}
}

func TestEveryClientAndServerErrorStatusUsesTheSharedPageShell(t *testing.T) {
	pages := NewPublicPages(&config.Config{}, nil, os.DirFS(".."))
	for _, status := range []int{
		http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusRequestEntityTooLarge,
		http.StatusUnprocessableEntity,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	} {
		response := httptest.NewRecorder()
		pages.ErrorPage(status).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/failure", nil))
		body := response.Body.String()
		if response.Code != status || strings.Count(body, "<main") != 1 || strings.Count(body, "<h1") != 1 {
			t.Errorf("status %d response does not have one main and h1: status=%d", status, response.Code)
		}
		first := strings.Index(body, `class="skip-link"`)
		if first < 0 {
			t.Errorf("status %d response has no skip links", status)
			continue
		}
		rest := body[first+len(`class="skip-link"`):]
		second := strings.Index(rest, `class="skip-link"`)
		header := strings.Index(body, "<header")
		if second < 0 || header < 0 || first > header || first+len(`class="skip-link"`)+second > header {
			t.Errorf("status %d response does not place both skip links before the header", status)
		}
	}
}

func TestErrorPageUsesJSONEnvelopeForAPIRequests(t *testing.T) {
	pages := NewPublicPages(&config.Config{}, nil, fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte("{{define \"public\"}}unreachable{{end}}")}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/missing", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	pages.ErrorPage(http.StatusNotFound).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Body.String(), `"error": "NOT_FOUND"`) {
		t.Fatalf("API error response = %d %v %s", response.Code, response.Header(), response.Body.String())
	}
}

func TestErrorPageFallsBackWhenTemplateCannotLoad(t *testing.T) {
	pages := NewPublicPages(&config.Config{}, nil, fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte("{{define \"public\"}}")}})
	response := httptest.NewRecorder()
	pages.ErrorPage(http.StatusInternalServerError).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/broken", nil))
	if response.Code != http.StatusInternalServerError || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Body.String() != "500 Internal Server Error\n" {
		t.Fatalf("fallback response = %d %s", response.Code, response.Body.String())
	}
}
