package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoveryWithRendererUsesConfiguredErrorPage(t *testing.T) {
	renderedStatus := 0
	render := func(w http.ResponseWriter, _ *http.Request, status int) {
		renderedStatus = status
		w.WriteHeader(status)
		_, _ = w.Write([]byte("themed error"))
	}
	endpoint := RecoveryWithRenderer(render)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private detail") }))
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if renderedStatus != http.StatusInternalServerError || response.Code != http.StatusInternalServerError || response.Body.String() != "themed error" {
		t.Fatalf("recovered response = %d, renderer status %d, body %q", response.Code, renderedStatus, response.Body.String())
	}
}

func TestRecoveryWithRendererFallsBackWhenRendererPanics(t *testing.T) {
	render := func(http.ResponseWriter, *http.Request, int) { panic("template failure") }
	endpoint := RecoveryWithRenderer(render)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private detail") }))
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "Home") || strings.Contains(response.Body.String(), "private detail") {
		t.Fatalf("fallback response = %d %s", response.Code, response.Body.String())
	}
}
