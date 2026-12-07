package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestOwnOriginDoesNotTrustRequestHost(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest("GET", "http://attacker.example.com/", nil)
	if IsOwnOrigin(request, &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}, nil, "http://attacker.example.com") {
		t.Fatal("accepted an attacker origin matching the untrusted request Host")
	}
}

func TestOwnOriginAcceptsConfiguredPublicOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest("GET", "http://attacker.example.com/", nil)
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com", Port: 8080}}
	if !IsOwnOrigin(request, cfg, nil, "https://registry.example.com") {
		t.Fatal("rejected the configured public origin")
	}
}

func TestOwnOriginUsesNodeIdentityOnlyWithoutExplicitOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest("GET", "http://attacker.example.com/", nil)
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	if !IsOwnOrigin(request, cfg, nil, "http://localhost:8080") {
		t.Fatal("rejected node localhost origin on its listener port")
	}
	if IsOwnOrigin(request, cfg, nil, "http://attacker.example.com:8080") {
		t.Fatal("accepted arbitrary request Host as a node origin")
	}
}
