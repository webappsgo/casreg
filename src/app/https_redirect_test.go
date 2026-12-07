package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestDualPortHTTPRedirectUsesValidatedHostAndKeepsRequest(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com,images.example.com")
	for _, test := range []struct {
		name string
		host string
		port int
		want string
	}{
		{name: "configured host", host: "images.example.com:8080", port: 443, want: "https://images.example.com/a/b?x=1"},
		{name: "untrusted host falls back", host: "attacker.example.com", port: 9443, want: "https://primary.example.com:9443/a/b?x=1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("redirect request reached HTTP handler") })
			handler := dualPortHTTPRedirect(&config.Config{Server: config.ServerConfig{HTTPSPort: test.port}}, next)
			request := httptest.NewRequest(http.MethodPost, "http://"+test.host+"/a/b?x=1", nil)
			request.RemoteAddr = "192.0.2.20:1234"
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusPermanentRedirect {
				t.Fatalf("redirect status = %d, want %d", response.Code, http.StatusPermanentRedirect)
			}
			if got := response.Header().Get("Location"); got != test.want {
				t.Fatalf("redirect location = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDualPortHTTPRedirectServesExceptionsOverHTTP(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	for _, test := range []struct {
		name string
		host string
		path string
		peer string
	}{
		{name: "ACME challenge", host: "primary.example.com", path: "/.well-known/acme-challenge/token", peer: "192.0.2.20:1234"},
		{name: "loopback health check", host: "primary.example.com", path: "/healthz", peer: "127.0.0.1:1234"},
		{name: "Tor overlay", host: "service.onion", path: "/", peer: "192.0.2.20:1234"},
		{name: "I2P overlay", host: "service.b32.i2p", path: "/", peer: "192.0.2.20:1234"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := dualPortHTTPRedirect(&config.Config{Server: config.ServerConfig{HTTPSPort: 443}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+test.path, nil)
			request.RemoteAddr = test.peer
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("exception status = %d, want %d", response.Code, http.StatusNoContent)
			}
		})
	}
}
