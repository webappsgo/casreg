package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestProxyHeadersRejectUntrustedForwardedHeaders(t *testing.T) {
	cfg := &config.Config{}
	handler := ProxyHeaders(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Context().Value(clientIPContextKey{}); got != "198.51.100.8" {
			t.Errorf("resolved IP = %v, want TCP peer", got)
		}
		if got := ClientIP(r); got != "198.51.100.8" {
			t.Errorf("client IP = %q, want TCP peer", got)
		}
		if IsTrustedPeer(r, cfg) || OriginalPeerIP(r) != "198.51.100.8" {
			t.Errorf("untrusted TCP peer was incorrectly trusted: peer=%q", OriginalPeerIP(r))
		}
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.8:4312"
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	handler.ServeHTTP(httptest.NewRecorder(), request)
}

func TestProxyHeadersWalkTrustedForwardedChainFromRight(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.TrustedIPs = []string{"192.0.2.0/24"}
	handler := ProxyHeaders(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Context().Value(clientIPContextKey{}); got != "203.0.113.9" {
			t.Errorf("resolved IP = %v, want leftmost untrusted client", got)
		}
		if got := ClientIP(r); got != "203.0.113.9" {
			t.Errorf("client IP = %q, want leftmost untrusted client", got)
		}
		if !IsTrustedPeer(r, cfg) || OriginalPeerIP(r) != "192.0.2.10" {
			t.Errorf("trusted TCP peer was not preserved: peer=%q", OriginalPeerIP(r))
		}
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.10:443"
	request.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.9, 192.0.2.11")
	handler.ServeHTTP(httptest.NewRecorder(), request)
}

func TestClientIPRequiresProxyMiddlewareContext(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.8:4312"
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := ClientIP(request); got != "" {
		t.Fatalf("client IP without proxy middleware context = %q, want empty", got)
	}
}

func TestPrivatePeerIsNotAutomaticallyTrusted(t *testing.T) {
	cfg := &config.Config{}
	handler := ProxyHeaders(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Context().Value(clientIPContextKey{}); got != "10.20.30.40" {
			t.Errorf("resolved IP = %v, want private TCP peer", got)
		}
		if IsTrustedPeer(r, cfg) {
			t.Errorf("private TCP peer was trusted without configuration")
		}
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.20.30.40:443"
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	handler.ServeHTTP(httptest.NewRecorder(), request)
}

func TestParseIPNormalizesTransportSyntax(t *testing.T) {
	for input, expected := range map[string]string{
		"[2001:db8::1]:8443": "2001:db8::1",
		"::ffff:192.0.2.4":   "192.0.2.4",
		"fe80::1%eth0":       "fe80::1",
	} {
		if got := parseIP(input); got != expected {
			t.Errorf("parseIP(%q) = %q, want %q", input, got, expected)
		}
	}
}
