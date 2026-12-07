package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

func TestPublicReportKindsMediaTypesAndSanitizedPayloads(t *testing.T) {
	for _, name := range []string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"} {
		if !supportedPublicReport(name) {
			t.Errorf("supported report %q rejected", name)
		}
	}
	if supportedPublicReport("unknown") {
		t.Fatal("unknown report type accepted")
	}
	credentialURL := (&url.URL{
		Scheme: "https", Host: "example.test", Path: "/app.js",
		User: url.UserPassword("user", "pass"), RawQuery: url.Values{"token": {"secret"}}.Encode(),
	}).String()
	errorPayload, err := json.Marshal(map[string]any{"message": " failed ", "source": credentialURL, "secret": "private"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, mediaType string
		want            bool
	}{
		{"csp", "application/csp-report", true},
		{"csp", "application/reports+json", true},
		{"error", "application/json", true},
		{"nel", "application/reports+json", true},
		{"nel", "application/json", false},
	} {
		if got := supportedReportMediaType(test.name, test.mediaType); got != test.want {
			t.Errorf("supportedReportMediaType(%q, %q)=%t, want %t", test.name, test.mediaType, got, test.want)
		}
	}

	for _, test := range []struct {
		name, mediaType, payload string
		wantField                string
	}{
		{"error", "application/json", string(errorPayload), `"message":"failed"`},
		{"csp", "application/csp-report", `{"csp-report":{"blocked-uri":"https://example.test/a.js?key=secret","script-sample":" x ","private":"no"}}`, `"blocked-uri":"https://example.test/a.js"`},
		{"crash", "application/reports+json", `[{"type":"crash","url":"https://example.test/page?password=secret","body":{"reason":"boom","private":"no"},"private":"no"}]`, `"reason":"boom"`},
	} {
		reports, err := decodePublicReports(test.name, test.mediaType, []byte(test.payload))
		if err != nil || len(reports) != 1 {
			t.Fatalf("decode %s: reports=%v error=%v", test.name, reports, err)
		}
		encoded, err := json.Marshal(reports[0])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(encoded), test.wantField) || strings.Contains(string(encoded), `"private"`) || strings.Contains(string(encoded), "secret") {
			t.Errorf("decoded report %s was not safely filtered: %s", test.name, encoded)
		}
	}
	if _, err := decodePublicReports("nel", "application/reports+json", []byte("{")); err == nil {
		t.Fatal("malformed reporting API payload accepted")
	}
	if _, err := decodePublicReports("error", "application/json", []byte("[]")); err == nil {
		t.Fatal("non-object error report accepted")
	}
}

func TestPublicReportSanitizersBoundNestedValuesAndSecrets(t *testing.T) {
	long := strings.Repeat("é", 250)
	stack := "goroutine 1: /home/private/project/handler.go:10: main /srv/app/server.go"
	input := map[string]any{
		"url":     "https://example.test/a?token=secret#fragment",
		"stack":   stack,
		"message": long,
		"count":   float64(3),
		"huge-key-that-is-longer-than-thirty-two-characters": float64(99),
		"enabled": true,
		"items":   []any{map[string]any{"source": "https://example.test/x?password=secret", "private": "removed"}, "skip"},
		"object":  map[string]any{"nested": "  value  "},
	}
	clean := allowReportFields(input, []string{"url", "stack", "message", "count", "huge-key-that-is-longer-than-thirty-two-characters", "enabled", "items", "object"})
	if clean["url"] != "https://example.test/a" || clean["count"] != float64(3) || clean["enabled"] != true || clean["huge-key-that-is-longer-than-thirty-two-characters"] != nil {
		t.Fatalf("unexpected scalar sanitization: %#v", clean)
	}
	if len([]rune(clean["message"].(string))) != 200 || strings.Contains(clean["stack"].(string), "/home/private") || strings.Contains(clean["stack"].(string), "/srv/app") {
		t.Fatalf("message or stack was not bounded: %#v", clean)
	}
	items := clean["items"].([]any)
	if len(items) != 1 || strings.Contains(items[0].(map[string]any)["source"].(string), "secret") {
		t.Fatalf("nested report values were not filtered: %#v", items)
	}
	if got := sanitizeReportURL("/path?token=secret"); got != "/path" {
		t.Fatalf("relative secret URL = %q", got)
	}
	if got := sanitizeReportValue("bad", []any{1, 2}); got == nil {
		t.Fatal("array sanitization returned nil")
	}
	if got := sanitizeReportValue("bad", struct{}{}); got != nil {
		t.Fatalf("unsupported report value = %#v, want nil", got)
	}
	if got := truncateRunes("ok", 2); got != "ok" || truncateRunes("long", 2) != "lo" {
		t.Fatal("rune truncation did not preserve values at the limit")
	}
}

func TestPublicReportsAPIValidationLoggingAndRateLimit(t *testing.T) {
	reportIPState.Lock()
	reportIPState.buckets = make(map[string]reportBucket)
	reportIPState.Unlock()
	defer func() {
		reportIPState.Lock()
		reportIPState.buckets = make(map[string]reportBucket)
		reportIPState.Unlock()
	}()
	var logs bytes.Buffer
	previousOutput := logrus.StandardLogger().Out
	logrus.SetOutput(&logs)
	defer logrus.SetOutput(previousOutput)

	router := chi.NewRouter()
	router.Handle("/reports/{name}", PublicReportsAPI(&config.Config{}))
	request := func(method, name, contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/reports/"+name, strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("User-Agent", "test-agent")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	if got := request(http.MethodGet, "error", "application/json", "{}"); got.Code != http.StatusMethodNotAllowed || got.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET report status=%d allow=%q", got.Code, got.Header().Get("Allow"))
	}
	if got := request(http.MethodPost, "unknown", "application/json", "{}"); got.Code != http.StatusNotFound {
		t.Fatalf("unknown report status=%d", got.Code)
	}
	if got := request(http.MethodPost, "error", "text/plain", "{}"); got.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported media type status=%d", got.Code)
	}
	malformed := request(http.MethodPost, "error", "application/json", "{")
	if malformed.Code != http.StatusNoContent || !strings.Contains(logs.String(), "malformed=true") {
		t.Fatalf("malformed report response=%d logs=%s", malformed.Code, logs.String())
	}
	logs.Reset()
	valid := request(http.MethodPost, "error", "application/json", `{"message":"safe","source":"https://example.test/a?token=secret","secret":"private"}`)
	if valid.Code != http.StatusNoContent || !strings.Contains(logs.String(), "safe") || strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "private") {
		t.Fatalf("valid report response=%d logs=%s", valid.Code, logs.String())
	}

	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		if !allowPublicReport("rate-test", now) {
			t.Fatalf("request %d was unexpectedly rate limited", i)
		}
	}
	if allowPublicReport("rate-test", now) {
		t.Fatal("report bucket accepted more than its initial burst")
	}
	if !allowPublicReport("rate-test", now.Add(time.Second)) {
		t.Fatal("report bucket did not refill at the configured rate")
	}
	if !allowPublicReport("", now) {
		t.Fatal("empty client address bucket was rejected")
	}
}
