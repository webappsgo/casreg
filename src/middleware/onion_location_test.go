package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestOnionLocationOnlyAdvertisesOnClearnetHTMLDocuments(t *testing.T) {
	address := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion"
	for _, test := range []struct {
		name       string
		path       string
		accept     string
		fetchDest  string
		onion      bool
		status     int
		expose     bool
		wantHeader string
	}{
		{name: "html", path: "/page?q=x", accept: "text/html", status: http.StatusOK, expose: true, wantHeader: "http://" + address + "/page?q=x"},
		{name: "api", path: "/api/v1/data", accept: "application/json", status: http.StatusOK, expose: true},
		{name: "asset", path: "/app.js", accept: "text/html", fetchDest: "script", status: http.StatusOK, expose: true},
		{name: "redirect", path: "/page", accept: "text/html", status: http.StatusSeeOther, expose: true},
		{name: "onion request", path: "/page", accept: "text/html", onion: true, status: http.StatusOK, expose: true},
		{name: "hidden", path: "/page", accept: "text/html", status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{Tor: config.TorConfig{Expose: test.expose}}}
			handler := TorRequest(func() string { return address })(OnionLocation(cfg, func() string { return address })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte("page"))
			})))
			request := httptest.NewRequest(http.MethodGet, "http://registry.example.com"+test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("Sec-Fetch-Dest", test.fetchDest)
			if test.onion {
				request.Host = address
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Onion-Location"); got != test.wantHeader {
				t.Fatalf("Onion-Location = %q, want %q", got, test.wantHeader)
			}
		})
	}
}
