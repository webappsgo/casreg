package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/securitydata"
)

func TestAdminBlocklistSourceCreatePersistsAfterValidation(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), Security: config.SecurityConfig{Blocklists: config.BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject"}}}
	manager, err := securitydata.NewBlocklistManager(t.TempDir(), cfg.Security.Blocklists, cfg.Security.TrustedIPs)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/sources", strings.NewReader(`{"id":"example","type":"ip","url":"https://lists.example.com/list.txt"}`))
	recorder := httptest.NewRecorder()
	AdminBlocklistsAPI(cfg, manager, "source-create")(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("expected source creation status %d, got %d: %s", http.StatusCreated, recorder.Code, recorder.Body.String())
	}
	if len(cfg.Security.Blocklists.ExtraSources) != 1 || cfg.Security.Blocklists.ExtraSources[0].ID != "example" {
		t.Fatalf("source was not published to runtime config: %+v", cfg.Security.Blocklists.ExtraSources)
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.yml")); err != nil {
		t.Fatalf("security settings were not persisted: %v", err)
	}
}

func TestGeoIPWebFormSavesPresetAndPolicyTogether(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), GeoIP: config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"}}
	manager, err := securitydata.NewGeoIPManager(t.TempDir(), cfg.GeoIP)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"deny_countries": {"CA, US"}, "allow_countries": {""},
		"unknown_behavior": {"allow"}, "tor_behavior": {"allow"},
		"content_restrictions": {"CA=repository:42"}, "presets": {""},
		"preset_name": {"north_america"}, "preset_source": {"deny"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/geoip", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := applyGeoIPForm(httptest.NewRecorder(), cfg, manager, request, ""); err != nil {
		t.Fatalf("save GeoIP web policy: %v", err)
	}
	if got := strings.Join(cfg.GeoIP.Presets["north_america"], ","); got != "CA,US" {
		t.Fatalf("preset does not contain the submitted selection: %q", got)
	}
	if cfg.GeoIP.ContentRestrictions["CA"][0] != "repository:42" {
		t.Fatalf("content restriction was not saved: %+v", cfg.GeoIP.ContentRestrictions)
	}
}

func TestAdminNetworkAPIReadsAndPersistsListenerPolicy(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{
		Host: "0.0.0.0", Port: 8080, HTTPSPort: 8443, TLSMinVersion: "1.3",
		TrustedProxies: config.TrustedProxiesConfig{Additional: []string{"192.0.2.1/32"}, ClientIPHeader: "auto"},
		Tor:            config.TorConfig{Expose: true}, I2P: config.I2PConfig{Enabled: true, Expose: true},
	}}
	response := httptest.NewRecorder()
	AdminNetworkAPI(cfg)(response, httptest.NewRequest(http.MethodGet, "/network", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"protocol": "https"`) || !strings.Contains(response.Body.String(), `"enabled": true`) {
		t.Fatalf("network overview status=%d body=%s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, "/network", strings.NewReader(`{"address":"127.0.0.1","port":8081,"trusted_proxies":{"additional":["192.0.2.9/24","2001:db8::1"],"client_ip_header":"X-Client-IP"}}`))
	response = httptest.NewRecorder()
	AdminNetworkAPI(cfg)(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required": true`) {
		t.Fatalf("network update status=%d body=%s", response.Code, response.Body.String())
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 8081 || cfg.Server.TrustedProxies.ClientIPHeader != "X-Client-IP" || strings.Join(cfg.Server.TrustedProxies.Additional, ",") != "192.0.2.0/24,2001:db8::1/128" {
		t.Fatalf("network config was not normalized and published: %+v", cfg.Server)
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.yml")); err != nil {
		t.Fatalf("network config was not persisted: %v", err)
	}
	bad := httptest.NewRequest(http.MethodPatch, "/network", strings.NewReader(`{"port":8443}`))
	response = httptest.NewRecorder()
	AdminNetworkAPI(cfg)(response, bad)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HTTPS port collision status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminGeoIPAPIReadsUpdatesAndRejectsInvalidPolicy(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), GeoIP: config.GeoIPConfig{UnknownBehavior: "block", TorBehavior: "allow"}}
	manager, err := securitydata.NewGeoIPManager(t.TempDir(), cfg.GeoIP)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	AdminGeoIPAPI(cfg, manager, "policy")(response, httptest.NewRequest(http.MethodGet, "/geoip", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"databases"`) {
		t.Fatalf("GeoIP read status=%d body=%s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, "/geoip", strings.NewReader(`{"deny_countries":["CA"],"allow_countries":[],"unknown_behavior":"block"}`))
	response = httptest.NewRecorder()
	AdminGeoIPAPI(cfg, manager, "policy")(response, request)
	if response.Code != http.StatusOK || len(cfg.GeoIP.DenyCountries) != 1 || cfg.GeoIP.DenyCountries[0] != "CA" {
		t.Fatalf("GeoIP update status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.GeoIP)
	}
	bad := httptest.NewRequest(http.MethodPatch, "/geoip", strings.NewReader(`{"unknown_behavior":"sometimes"}`))
	response = httptest.NewRecorder()
	AdminGeoIPAPI(cfg, manager, "policy")(response, bad)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid GeoIP policy status=%d body=%s", response.Code, response.Body.String())
	}
	started := false
	request = httptest.NewRequest(http.MethodPost, "/geoip/update", strings.NewReader(""))
	response = httptest.NewRecorder()
	AdminGeoIPAPI(cfg, manager, "update", func(_ context.Context) error { started = true; return nil })(response, request)
	if response.Code != http.StatusAccepted || !started {
		t.Fatalf("GeoIP update task status=%d started=%t body=%s", response.Code, started, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/geoip/update", strings.NewReader(""))
	response = httptest.NewRecorder()
	AdminGeoIPAPI(cfg, manager, "update", func(_ context.Context) error { return errors.New("unavailable") })(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("GeoIP unavailable task status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminBlocklistsListsUpdatesChecksAndDeletesSources(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), Security: config.SecurityConfig{Blocklists: config.BlocklistsConfig{
		Enabled: true, AutoUpdate: false, Action: "reject", ExtraSources: []config.BlocklistSourceConfig{{ID: "example", Type: "ip", URL: "https://lists.example.com/list.txt", Format: "auto", Enabled: true}},
	}}}
	manager, err := securitydata.NewBlocklistManager(t.TempDir(), cfg.Security.Blocklists, cfg.Security.TrustedIPs)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"list", "stats"} {
		response := httptest.NewRecorder()
		AdminBlocklistsAPI(cfg, manager, action)(response, httptest.NewRequest(http.MethodGet, "/blocklists", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("blocklist %s status=%d body=%s", action, response.Code, response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodPatch, "/blocklists/settings", strings.NewReader(`{"action":"drop","log_blocked":true}`))
	response := httptest.NewRecorder()
	AdminBlocklistsAPI(cfg, manager, "settings")(response, request)
	if response.Code != http.StatusOK || cfg.Security.Blocklists.Action != "drop" || !cfg.Security.Blocklists.LogBlocked {
		t.Fatalf("blocklist settings status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.Security.Blocklists)
	}
	request = httptest.NewRequest(http.MethodPatch, "/blocklists/sources/example", strings.NewReader(`{"enabled":false}`))
	request = withNetworkRouteParam(request, "id", "example")
	response = httptest.NewRecorder()
	AdminBlocklistsAPI(cfg, manager, "source-update")(response, request)
	if response.Code != http.StatusOK || cfg.Security.Blocklists.ExtraSources[0].Enabled {
		t.Fatalf("source update status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.Security.Blocklists.ExtraSources)
	}
	request = httptest.NewRequest(http.MethodGet, "/blocklists/check/not-an-ip", nil)
	request = withNetworkRouteParam(request, "ip", "not-an-ip")
	response = httptest.NewRecorder()
	AdminBlocklistsAPI(cfg, manager, "check")(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid IP check status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/blocklists/sources/example", nil)
	request = withNetworkRouteParam(request, "id", "example")
	response = httptest.NewRecorder()
	AdminBlocklistsAPI(cfg, manager, "source-delete")(response, request)
	if response.Code != http.StatusNoContent || len(cfg.Security.Blocklists.ExtraSources) != 0 {
		t.Fatalf("source delete status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.Security.Blocklists.ExtraSources)
	}
}

func withNetworkRouteParam(request *http.Request, key, value string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add(key, value)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}
