package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestWriteSuccessUsesCanonicalIndentedJSON(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	writeSuccess(recorder, request, http.StatusOK, map[string]string{"name": "image"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if body := recorder.Body.String(); !strings.Contains(body, "\n  \"ok\": true,") || !strings.HasSuffix(body, "\n") {
		t.Fatalf("response is not indented JSON with a trailing newline: %q", body)
	}
}

func TestWriteErrorOmitsOptionalDetails(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	writeError(recorder, request, http.StatusNotFound, "NOT_FOUND", "Resource not found", nil)
	if strings.Contains(recorder.Body.String(), "details") {
		t.Fatalf("nil optional details were emitted: %s", recorder.Body.String())
	}
}

func TestWriteJSONOmitsBodyForHead(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodHead, "/api/v1/items", nil)
	writeSuccess(recorder, request, http.StatusOK, map[string]string{"name": "image"})
	if recorder.Body.Len() != 0 {
		t.Fatalf("HEAD response included a body: %q", recorder.Body.String())
	}
}

func TestAPIErrorUsesResolvedLanguage(t *testing.T) {
	cfg := &config.Config{I18n: config.I18nConfig{DefaultLanguage: "fr"}}
	handler := LanguageResolver(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/items", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var body apiResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusMethodNotAllowed || body.Message != "Cette méthode n’est pas autorisée." {
		t.Fatalf("translated API error = %d %q", response.Code, body.Message)
	}
}
