package handler

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/server/metrics"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

type healthStorage struct{}

func TestHealthJSONUsesCanonicalFieldOrder(t *testing.T) {
	document := healthDocument{
		Project: map[string]string{"description": "description", "tagline": "tagline", "name": "name"},
		Status:  "healthy",
		Build:   map[string]string{"date": "date", "commit": "commit"},
		Cluster: map[string]any{"role": "member", "enabled": true, "node_count": 2, "primary": "https://primary.test", "nodes": []string{"https://primary.test"}, "status": "connected"},
		Features: map[string]any{
			"custom_feature": true,
			"tor":            map[string]any{"hostname": "example.onion", "status": "healthy", "state": "running", "running": true, "enabled": true},
			"i2p":            map[string]any{"provider": "i2pd", "hostname": "example.b32.i2p", "status": "healthy", "state": "running", "running": true, "enabled": true},
			"geoip":          "active",
			"cache":          map[string]any{"fallback": false},
		},
		Checks:     map[string]string{"geoip_country": "ok", "i2p": "ok", "tor": "ok", "scheduler": "ok", "disk": "ok", "cache": "ok", "database": "ok"},
		CheckOrder: []string{"database", "cache", "disk", "scheduler", "tor", "i2p", "geoip_country"},
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	assertJSONKeyOrder(t, body, `"project":{`, `"status":"healthy"`, `"version":""`, `"go_version":""`, `"build":{`, `"uptime":""`, `"mode":""`, `"timestamp":""`, `"cluster":{`, `"features":{`, `"checks":{`, `"stats":{`)
	assertJSONKeyOrder(t, body, `"project":{"name":"name"`, `"tagline":"tagline"`, `"description":"description"`)
	assertJSONKeyOrder(t, body, `"build":{"commit":"commit"`, `"date":"date"`)
	assertJSONKeyOrder(t, body, `"cluster":{"enabled":true`, `"status":"connected"`, `"primary":"https://primary.test"`, `"nodes":[`, `"node_count":2`, `"role":"member"`)
	featuresIndex := strings.Index(body, `"features":`)
	if featuresIndex < 0 {
		t.Fatal("health JSON omitted features")
	}
	assertJSONKeyOrder(t, body[featuresIndex:], `"features":{"tor":{"enabled":true`, `"running":true`, `"state":"running"`, `"status":"healthy"`, `"hostname":"example.onion"}`, `"i2p":{"enabled":true`)
	assertJSONKeyOrder(t, body, `"checks":{"database":"ok"`, `"cache":"ok"`, `"disk":"ok"`, `"scheduler":"ok"`, `"tor":"ok"`, `"i2p":"ok"`, `"geoip_country":"ok"`)
}

func TestHealthChecksOrderUsesDatasetRegistrationOrder(t *testing.T) {
	checks := map[string]string{
		"database": "ok", "cache": "ok", "disk": "ok", "scheduler": "ok",
		"tor": "ok", "i2p": "ok", "geoip_country": "degraded",
		"geoip_city_ipv4": "ok", "blocklist_firehol_level1": "ok",
	}
	order := healthChecksOrder(checks, []string{"database", "cache", "disk", "scheduler", "tor", "i2p", "geoip_city_ipv4", "geoip_country", "blocklist_firehol_level1"})
	if got, want := strings.Join(order, ","), "database,cache,disk,scheduler,tor,i2p,geoip_city_ipv4,geoip_country,blocklist_firehol_level1"; got != want {
		t.Fatalf("health check order = %q, want %q", got, want)
	}
	if got := healthCheckLabel("en", "blocklist_custom_source"); got != "Check: blocklist_custom_source" {
		t.Fatalf("unknown health check label = %q", got)
	}
}

func assertJSONKeyOrder(t *testing.T, body string, parts ...string) {
	t.Helper()
	previous := -1
	for _, part := range parts {
		part = strings.ReplaceAll(part, `\"`, `"`)
		index := strings.Index(body, part)
		if index <= previous {
			t.Fatalf("JSON fields do not follow canonical order near %q in %s", part, body)
		}
		previous = index
	}
}

func (healthStorage) Get(string, string, string) (io.ReadCloser, error) { return nil, nil }
func (healthStorage) Put(string, string, io.Reader, int64) (string, error) {
	return "", nil
}

func TestHealthHandlerUsesLiveRequestCounters(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	stats := metrics.NewStats()
	templates := fstest.MapFS{"server/template/page/healthz.tmpl": &fstest.MapFile{Data: []byte("<title>{{.Mode}}</title>")}}
	page := HealthHandler("1", "abc", "date", time.Now(), db, healthStorage{}, templates, "development", stats)
	tracked := stats.Middleware(page)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	tracked.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"mode": "development"`) || !strings.Contains(body, `"requests_total": 0`) || !strings.Contains(body, `"requests_24h": 0`) || !strings.Contains(body, `"active_connections": 1`) {
		t.Fatalf("health response did not reflect runtime state: %d %s", response.Code, body)
	}
	if got := stats.Snapshot(time.Now()).ActiveConnections; got != 0 {
		t.Fatalf("active requests after response = %d, want 0", got)
	}
}

type staticHealthRuntime struct {
	state HealthRuntimeSnapshot
}

func (provider staticHealthRuntime) Snapshot() HealthRuntimeSnapshot {
	return provider.state
}

func TestHealthAPITextIncludesDynamicChecksInRegisteredOrder(t *testing.T) {
	provider := staticHealthRuntime{state: HealthRuntimeSnapshot{
		Status:     "degraded",
		Checks:     map[string]string{"geoip_country": "degraded", "blocklist_custom_feed": "ok"},
		CheckOrder: []string{"geoip_country", "blocklist_custom_feed"},
	}}
	page := HealthHandlerWithRuntimeProvider("1", "abc", "date", time.Now(), nil, healthStorage{}, fstest.MapFS{}, "production", "casreg", "", provider)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	body := response.Body.String()
	first := strings.Index(body, "checks.geoip_country: degraded")
	second := strings.Index(body, "checks.blocklist_custom_feed: ok")
	if first < 0 || second < 0 || first >= second {
		t.Fatalf("dynamic API health checks are absent or unordered: %s", body)
	}
}

func TestHealthFormatsIncludeOrderedProjectStatistics(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	stats := metrics.NewStats()
	if err := stats.RegisterStat("widgets_total", func() uint64 { return 4 }); err != nil {
		t.Fatal(err)
	}
	page := HealthHandler("1", "abc", "date", time.Now(), db, healthStorage{}, os.DirFS(".."), "development", stats)
	tracked := stats.Middleware(page)
	cases := []struct {
		name   string
		path   string
		accept string
		want   []string
	}{
		{name: "JSON", path: "/api/v1/server/healthz", accept: "application/json", want: []string{`"requests_total": 0`, `"requests_24h": 0`, `"active_connections": 1`, `"widgets_total": 4`}},
		{name: "API text", path: "/api/v1/server/healthz.txt", accept: "text/plain", want: []string{"stats.requests_total: 0", "stats.requests_24h: 0", "stats.active_connections: 1", "stats.widgets_total: 4"}},
		{name: "frontend text", path: "/server/healthz?lang=ar", accept: "text/plain", want: []string{"إجمالي الطلبات:", "إحصائية: widgets_total: 4"}},
		{name: "HTML", path: "/server/healthz?lang=ar", accept: "text/html", want: []string{`lang="ar" dir="rtl"`, "إجمالي الطلبات", "إحصائية: widgets_total"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			tracked.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				t.Fatalf("health response status=%d body=%s", response.Code, body)
			}
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("health %s response lacks %q: %s", test.name, want, body)
				}
			}
			if test.name == "JSON" {
				activeIndex := strings.Index(body, `"active_connections"`)
				projectIndex := strings.Index(body, `"widgets_total"`)
				if activeIndex < 0 || projectIndex <= activeIndex {
					t.Errorf("JSON did not preserve core then registration order: %s", body)
				}
			}
		})
	}
}

func TestHealthHandlerUsesCachedRuntimeSnapshot(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	templates := fstest.MapFS{"server/template/page/healthz.tmpl": &fstest.MapFile{Data: []byte("<title>{{.Status}}</title>")}}
	provider := staticHealthRuntime{state: HealthRuntimeSnapshot{
		Status:         "maintenance",
		PendingRestart: true,
		RestartReason:  []string{"server.mode"},
		Maintenance:    map[string]any{"reason": "database", "message": "Waiting for database"},
		Cluster:        map[string]any{"enabled": false},
		Features: map[string]any{
			"geoip": "active",
			"cache": map[string]any{"fallback": true},
		},
		Checks: map[string]string{"database": "error", "cache": "error", "disk": "ok", "scheduler": "ok"},
	}}
	handler := HealthHandlerWithRuntimeProvider("1", "abc", "date", time.Now(), db, healthStorage{}, templates, "production", "casreg", "", provider)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	for _, field := range []string{`"status": "maintenance"`, `"pending_restart": true`, `"restart_reason": [`, `"maintenance": {`, `"geoip": "active"`, `"fallback": true`, `"database": "error"`} {
		if !strings.Contains(body, field) {
			t.Errorf("health response does not contain cached field %s: %s", field, body)
		}
	}
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance status code = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestHealthHandlerReportsTorHealthWithoutProviderErrors(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	features := map[string]any{
		"tor": map[string]any{"enabled": true, "running": false, "state": "error", "status": "unavailable", "hostname": ""},
	}
	provider := staticHealthRuntime{state: HealthRuntimeSnapshot{Status: "degraded", Features: features, Checks: map[string]string{"tor": "degraded"}}}
	page := HealthHandlerWithRuntimeProvider("1", "abc", "date", time.Now(), db, healthStorage{}, fstest.MapFS{"server/template/page/healthz.tmpl": &fstest.MapFile{Data: []byte("<title>{{.Status}}</title>")}}, "production", "casreg", "", provider)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{`"status": "degraded"`, `"status": "unavailable"`, `"tor": "degraded"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("Tor health response missing %q: %s", expected, body)
		}
	}
	for _, private := range []string{"/data/tor", "permission denied", "exit status"} {
		if strings.Contains(body, private) {
			t.Errorf("Tor provider detail leaked into health response: %s", body)
		}
	}
}

func TestHealthTorHostnameIsExposedOnlyWithCopyControlWhenEnabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	hostname := strings.Repeat("a", 56) + ".onion"
	features := map[string]any{"tor": map[string]any{"enabled": true, "running": true, "state": "running", "status": "healthy", "hostname": hostname}}
	provider := staticHealthRuntime{state: HealthRuntimeSnapshot{Status: "healthy", Features: features, Checks: map[string]string{"tor": "ok"}}}
	for _, exposed := range []bool{false, true} {
		t.Run(map[bool]string{false: "hidden", true: "exposed"}[exposed], func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{Tor: config.TorConfig{Expose: exposed}}}
			templates := fs.FS(os.DirFS(".."))
			page := HealthHandlerWithRuntimeProviderAndConfig(cfg, "1", "abc", "date", time.Now(), db, healthStorage{}, templates, "production", "casreg", "", provider)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			page.ServeHTTP(response, request)
			if exposed && !strings.Contains(response.Body.String(), hostname) {
				t.Fatalf("exposed health response omitted onion hostname: %s", response.Body.String())
			}
			if !exposed && strings.Contains(response.Body.String(), hostname) {
				t.Fatalf("unexposed health response disclosed onion hostname: %s", response.Body.String())
			}
			if exposed {
				htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
				htmlRequest.Header.Set("Accept", "text/html")
				htmlResponse := httptest.NewRecorder()
				page.ServeHTTP(htmlResponse, htmlRequest)
				for _, expected := range []string{`id="tor-onion-address"`, `data-copy="tor-onion-address"`, `aria-live="polite"`, hostname} {
					if !strings.Contains(htmlResponse.Body.String(), expected) {
						t.Errorf("health HTML omitted %q: %s", expected, htmlResponse.Body.String())
					}
				}
			}
		})
	}
}

func TestHealthI2PHostnameIsExposedOnlyWithCopyControlWhenEnabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	hostname := strings.Repeat("a", 52) + ".b32.i2p"
	features := map[string]any{"i2p": map[string]any{"enabled": true, "running": true, "state": "running", "status": "healthy", "hostname": hostname, "provider": "i2pd"}}
	provider := staticHealthRuntime{state: HealthRuntimeSnapshot{Status: "healthy", Features: features, Checks: map[string]string{"i2p": "ok"}}}
	for _, exposed := range []bool{false, true} {
		t.Run(map[bool]string{false: "hidden", true: "exposed"}[exposed], func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{I2P: config.I2PConfig{Expose: exposed}}}
			page := HealthHandlerWithRuntimeProviderAndConfig(cfg, "1", "abc", "date", time.Now(), db, healthStorage{}, os.DirFS(".."), "production", "casreg", "", provider)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			page.ServeHTTP(response, request)
			if exposed && !strings.Contains(response.Body.String(), hostname) {
				t.Fatalf("exposed health response omitted I2P hostname: %s", response.Body.String())
			}
			if !exposed && strings.Contains(response.Body.String(), hostname) {
				t.Fatalf("unexposed health response disclosed I2P hostname: %s", response.Body.String())
			}
			if exposed {
				htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
				htmlRequest.Header.Set("Accept", "text/html")
				htmlResponse := httptest.NewRecorder()
				page.ServeHTTP(htmlResponse, htmlRequest)
				for _, expected := range []string{`data-copy="i2p-b32-address"`, `aria-live="polite"`, hostname} {
					if !strings.Contains(htmlResponse.Body.String(), expected) {
						t.Errorf("health HTML omitted %q: %s", expected, htmlResponse.Body.String())
					}
				}
			}
		})
	}
}

func (healthStorage) Delete(string, string, string) error         { return nil }
func (healthStorage) Exists(string, string, string) (bool, error) { return true, nil }
func (healthStorage) List(string, string) ([]string, error)       { return nil, nil }

var _ storage.Storage = healthStorage{}

func TestHealthHandlerNegotiatesSafeFormats(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	templates := server.Assets
	handler := HealthHandler("1.2.3", "abc1234", "2026-11-30T00:00:00Z", time.Now().Add(-time.Hour), db, healthStorage{}, templates, "production")
	for _, test := range []struct {
		name         string
		path         string
		accept       string
		userAgent    string
		setUserAgent bool
		content      string
		contains     string
		mustNotHave  string
	}{
		{name: "browser", path: "/server/healthz", accept: "text/html", content: "text/html", contains: "Service status", mustNotHave: "config_dir"},
		{name: "API JSON", path: "/api/v1/server/healthz", accept: "application/json", content: "application/json", contains: `"status": "healthy"`, mustNotHave: "database_url"},
		{name: "API text", path: "/api/v1/server/healthz.txt", content: "text/plain", contains: "project.name: casreg", mustNotHave: "database_url"},
		{name: "API curl defaults to text", path: "/api/v1/server/healthz", userAgent: "curl/8.0", setUserAgent: true, content: "text/plain", contains: "project.name: casreg"},
		{name: "API JSON overrides curl", path: "/api/v1/server/healthz", accept: "application/json", userAgent: "curl/8.0", setUserAgent: true, content: "application/json", contains: `"status": "healthy"`},
		{name: "API JSON wins conflicting Accept", path: "/api/v1/server/healthz", accept: "text/plain, application/json", content: "application/json", contains: `"status": "healthy"`},
		{name: "API text file overrides JSON", path: "/api/v1/server/healthz.txt", accept: "application/json", content: "text/plain", contains: "project.name: casreg"},
		{name: "API missing user agent defaults to JSON", path: "/api/v1/server/healthz", content: "application/json", contains: `"status": "healthy"`},
		{name: "API empty user agent defaults to JSON", path: "/api/v1/server/healthz", setUserAgent: true, content: "application/json", contains: `"status": "healthy"`},
		{name: "frontend text", path: "/server/healthz", accept: "text/plain", content: "text/plain", contains: "Status\n  healthy", mustNotHave: "project.name:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			if test.setUserAgent {
				request.Header.Set("User-Agent", test.userAgent)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
			}
			if got := recorder.Header().Get("Content-Type"); !strings.Contains(got, test.content) {
				t.Fatalf("Content-Type = %q", got)
			}
			body := recorder.Body.String()
			if !strings.Contains(body, test.contains) || test.mustNotHave != "" && strings.Contains(body, test.mustNotHave) {
				t.Fatalf("unexpected health response: %s", body)
			}
		})
	}
}

func TestHealthHandlerReportsConfigDegradedReasonsAcrossFormats(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		set    func(*config.Config)
		reason string
		label  string
	}{
		{name: "invalid operator token", set: func(cfg *config.Config) { cfg.OperatorTokenInvalid = true }, reason: "server_token_invalid", label: "The server operator token is invalid."},
		{name: "unreadable secrets", set: func(cfg *config.Config) { cfg.SecretsUnreadable = true }, reason: "secrets_unreadable", label: "The secrets file could not be read."},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			test.set(cfg)
			handler := HealthHandlerWithBrandingAndConfig(cfg, "1", "abc", "date", time.Now(), db, healthStorage{}, server.Assets, "production", "casreg", "")
			for _, format := range []struct {
				name, path, accept, expected string
			}{
				{name: "JSON", path: "/api/v1/server/healthz", accept: "application/json", expected: "\"degraded_reasons\": [\n    \"" + test.reason + "\"\n  ]"},
				{name: "API text", path: "/api/v1/server/healthz.txt", expected: "status: degraded\ndegraded_reasons: " + test.reason},
				{name: "frontend text", path: "/server/healthz", accept: "text/plain", expected: "Status\n  degraded\n  degraded_reasons: " + test.reason},
				{name: "HTML", path: "/server/healthz", accept: "text/html", expected: test.label},
			} {
				t.Run(format.name, func(t *testing.T) {
					request := httptest.NewRequest(http.MethodGet, format.path, nil)
					if format.accept != "" {
						request.Header.Set("Accept", format.accept)
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					if response.Code != http.StatusOK {
						t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
					}
					if !strings.Contains(response.Body.String(), format.expected) {
						t.Errorf("response missing %q: %s", format.expected, response.Body.String())
					}
					if strings.Contains(response.Body.String(), "operator-token-secret") || strings.Contains(response.Body.String(), "secrets-file-secret") {
						t.Errorf("health response exposed secret values: %s", response.Body.String())
					}
				})
			}
		})
	}
}

func TestHealthHandlerReportsUnavailableAndHandlesHead(t *testing.T) {
	templates := server.Assets
	handler := HealthHandler("1", "abc", "date", time.Now(), nil, nil, templates, "production")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"status": "unhealthy"`) || !strings.Contains(response.Body.String(), `"database": "error"`) {
		t.Fatalf("unavailable health state incorrect: %d %s", response.Code, response.Body.String())
	}

	head := httptest.NewRequest(http.MethodHead, "/server/healthz", nil)
	head.Header.Set("Accept", "text/html")
	headResponse := httptest.NewRecorder()
	handler.ServeHTTP(headResponse, head)
	if headResponse.Code != http.StatusServiceUnavailable || headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD response incorrect: %d %q", headResponse.Code, headResponse.Body.String())
	}

	broken := HealthHandler("1", "abc", "date", time.Now(), nil, nil, fstest.MapFS{}, "production")
	brokenResponse := httptest.NewRecorder()
	brokenRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	brokenRequest.Header.Set("Accept", "text/html")
	broken.ServeHTTP(brokenResponse, brokenRequest)
	if brokenResponse.Code != http.StatusInternalServerError {
		t.Fatalf("template error status = %d", brokenResponse.Code)
	}
}

func TestHealthHandlerReportsClosedDatabaseAndDefaultsNegotiation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	templates := fstest.MapFS{"server/template/page/healthz.tmpl": &fstest.MapFile{Data: []byte("<title>{{.Status}}</title>")}}
	page := HealthHandler("1", "abc", "date", time.Now(), db, healthStorage{}, templates, "production")

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"database": "error"`) {
		t.Fatalf("closed database health response = %d %s", response.Code, response.Body.String())
	}

	defaultNegotiation := httptest.NewRecorder()
	page.ServeHTTP(defaultNegotiation, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if defaultNegotiation.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(defaultNegotiation.Body.String(), `"database": "error"`) {
		t.Fatalf("default API negotiation response = %v %s", defaultNegotiation.Header(), defaultNegotiation.Body.String())
	}
}

func TestHealthFormattingAndStaticAssets(t *testing.T) {
	if got := compactUptime(26*time.Hour + 4*time.Minute); got != "1d 2h 4m" {
		t.Fatalf("compact uptime = %q", got)
	}
	if got := compactUptime(3 * time.Second); got != "3s" {
		t.Fatalf("short uptime = %q", got)
	}
	if got := parseCompactUptime("1d 2h 4m"); got != 26*time.Hour+4*time.Minute {
		t.Fatalf("parsed uptime = %s", got)
	}
	if got := parseCompactUptime("5s"); got != 5*time.Second {
		t.Fatalf("parsed seconds = %s", got)
	}
	if got := parseCompactUptime("bad 0s -1m 3x"); got != 0 {
		t.Fatalf("invalid uptime components = %s", got)
	}
	if got := compactUptime(0); got != "0s" {
		t.Fatalf("zero uptime = %q", got)
	}
	if got := humanDuration(60 * time.Second); got != "1 minutes" {
		t.Fatalf("minute boundary duration = %q", got)
	}
	if got := humanDuration(15 * time.Second); got != "15 seconds" {
		t.Fatalf("human duration = %q", got)
	}
	if got := humanDuration(26*time.Hour + 4*time.Minute); got != "1 days 2 hours 4 minutes" {
		t.Fatalf("long human duration = %q", got)
	}
	if got := formatCount(1234567); got != "1,234,567" {
		t.Fatalf("formatted count = %q", got)
	}
	if boolStatus(true) != "active" || boolStatus(false) != "disabled" {
		t.Fatal("bool status conversion failed")
	}

	assets := fstest.MapFS{"css/site.css": &fstest.MapFile{Data: []byte("body{color:white}")}, "private/child": &fstest.MapFile{Data: []byte("hidden")}}
	server.SetBuildInfo("1.2.3", "abcdef012345")
	t.Cleanup(func() { server.SetBuildInfo("", "") })
	handler := StaticHandler(assets)
	for _, test := range []struct {
		path   string
		status int
	}{{"/static/css/site.css", http.StatusOK}, {"/static/private", http.StatusNotFound}, {"/static/missing", http.StatusNotFound}, {"/static/../private", http.StatusNotFound}} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.status {
			t.Errorf("%s status = %d, want %d", test.path, response.Code, test.status)
		}
		if test.path == "/static/css/site.css" && (response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("ETag") == "") {
			t.Errorf("asset security/cache headers missing: %v", response.Header())
		}
	}
	versioned := httptest.NewRecorder()
	handler.ServeHTTP(versioned, httptest.NewRequest(http.MethodGet, "/static/css/site.css?v=1.2.3-abcdef0", nil))
	if versioned.Code != http.StatusOK || versioned.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("matching asset stamp cache policy = %d %q", versioned.Code, versioned.Header().Get("Cache-Control"))
	}
	stale := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/static/css/site.css", nil)
	request.Header.Set("If-None-Match", versioned.Header().Get("ETag"))
	handler.ServeHTTP(stale, request)
	if stale.Code != http.StatusNotModified {
		t.Fatalf("matching stale asset ETag status = %d, want 304", stale.Code)
	}
}
