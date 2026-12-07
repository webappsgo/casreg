package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/server"
)

func TestBuildStampAppliesHTMLCachePolicyAndETag(t *testing.T) {
	server.SetBuildInfo("1.2.3", "abcdef012345")
	t.Cleanup(func() { server.SetBuildInfo("", "") })
	page := BuildStamp(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<h1>page</h1>"))
	}))
	first := httptest.NewRecorder()
	page.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if first.Header().Get("Cache-Control") != "no-store" || first.Header().Get("ETag") == "" || first.Header().Get("X-Build") != "1.2.3-abcdef0" {
		t.Fatalf("HTML cache headers = %v", first.Header())
	}
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("If-None-Match", first.Header().Get("ETag"))
	conditional := httptest.NewRecorder()
	page.ServeHTTP(conditional, request)
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("conditional HTML response = %d body %q", conditional.Code, conditional.Body.String())
	}
}

func TestBuildStampLeavesNonHTMLCacheHeadersAlone(t *testing.T) {
	page := BuildStamp(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	response := httptest.NewRecorder()
	page.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if response.Header().Get("Cache-Control") != "public, max-age=60" || response.Header().Get("ETag") != "" || response.Header().Get("X-Build") == "" {
		t.Fatalf("JSON cache headers changed: %v", response.Header())
	}
}
