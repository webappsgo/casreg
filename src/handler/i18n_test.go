package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestLocaleJSONHandlerServesEmbeddedLocales(t *testing.T) {
	router := chi.NewRouter()
	router.Handle("/locales/{lang}.json", LocaleJSON())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/locales/es.json", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || !strings.Contains(response.Body.String(), `"native_name": "Español"`) {
		t.Fatalf("Spanish locale response status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/locales/unsupported.json", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unsupported locale status=%d", response.Code)
	}

	request := httptest.NewRequest(http.MethodHead, "/locales/es.json", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("locale HEAD response status=%d body=%q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/locales/es.json", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("locale POST response status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
}
