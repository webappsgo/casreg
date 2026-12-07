package app

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestCheckLocalServerHealthUsesPrefixedAPIEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/registry/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	cfg.Server.BaseURL = "/registry"
	if err := checkLocalServerHealth(context.Background(), cfg, []net.Listener{server.Listener}); err != nil {
		t.Fatalf("health self-check: %v", err)
	}
}

func TestCheckLocalServerHealthRejectsUnhealthyResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	err := checkLocalServerHealth(context.Background(), cfg, []net.Listener{server.Listener})
	if err == nil || !strings.Contains(err.Error(), `health status "degraded"`) {
		t.Fatalf("health self-check error = %v", err)
	}
}

func TestCheckLocalServerHealthHonorsCanceledContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkLocalServerHealth(ctx, cfg, []net.Listener{server.Listener}); err == nil {
		t.Fatal("health self-check succeeded with a canceled context")
	}
}

func TestLocalHealthEndpointUsesLoopbackPrefixAndTLS(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v2"
	cfg.Server.BaseURL = "registry"
	cfg.Server.HTTPSPort = 8443
	endpoint, err := localHealthEndpoint(cfg, &net.TCPAddr{IP: net.IPv4zero, Port: 8443}, 0, 1)
	if err != nil {
		t.Fatalf("local health endpoint: %v", err)
	}
	want := "https://127.0.0.1:8443/registry/api/v2/server/healthz"
	if endpoint != want {
		t.Fatalf("endpoint = %q, want %q", endpoint, want)
	}
}
