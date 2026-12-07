package handler

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestOIDCConfigurationAndIdentityValidation(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, test := range []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{name: "nil configuration"},
		{name: "missing key", cfg: &config.Config{}},
		{name: "valid key", cfg: &config.Config{Security: config.SecurityConfig{EncryptionKey: validKey}}, want: true},
		{name: "invalid encoding", cfg: &config.Config{Security: config.SecurityConfig{EncryptionKey: "invalid"}}},
	} {
		_, err := externalAuthKey(test.cfg)
		if (err == nil) != test.want {
			t.Errorf("externalAuthKey %s error=%v, want valid=%t", test.name, err, test.want)
		}
	}
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com", BaseURL: "/registry/"}}
	if got, err := externalAuthAbsoluteURL(nil, cfg, "/callback"); err != nil || got != "https://registry.example.com/registry/callback" {
		t.Fatalf("absolute callback URL=%q error=%v", got, err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil)
	if got, err := externalAuthAbsoluteURL(request, cfg, "/callback"); err != nil || got != "http://registry.example.com/registry/callback" {
		t.Fatalf("request-aware callback URL=%q error=%v", got, err)
	}
	if _, err := externalAuthAbsoluteURL(nil, nil, "/callback"); err == nil {
		t.Fatal("nil configuration produced a callback URL")
	}
	if _, err := externalAuthAbsoluteURL(nil, cfg, "callback"); err == nil {
		t.Fatal("relative callback path produced an absolute URL")
	}

	provider := config.OIDCProviderConfig{ClaimsMapping: map[string]string{"username": "login", "groups": "roles"}}
	claims := map[string]any{"sub": "subject-1", "login": " alice ", "email": "alice@example.test", "name": "Alice", "roles": []any{"admins", 12, "users", ""}}
	identity, err := oidcIdentity(provider, "work", claims, true, false)
	if err != nil || identity.ProviderType != "oidc" || identity.ProviderName != "work" || identity.AccountType != "user" || identity.Username != "alice" || len(identity.Groups) != 2 {
		t.Fatalf("user identity=%+v error=%v", identity, err)
	}
	identity, err = oidcIdentity(provider, "work", claims, false, true)
	if err != nil || identity.AccountType != "server_admin" {
		t.Fatalf("admin identity=%+v error=%v", identity, err)
	}
	for _, invalid := range []struct {
		claims       map[string]any
		users, admin bool
	}{
		{claims: map[string]any{"login": "alice"}, users: true},
		{claims: map[string]any{"sub": "id"}, users: true},
		{claims: map[string]any{"sub": "id", "login": "alice"}},
	} {
		if _, err := oidcIdentity(provider, "work", invalid.claims, invalid.users, invalid.admin); err == nil {
			t.Errorf("invalid claims accepted: %+v", invalid.claims)
		}
	}
	if got := oidcGroups(config.OIDCProviderConfig{}, map[string]any{"groups": "admins"}); len(got) != 1 || got[0] != "admins" {
		t.Fatalf("string group claim=%v", got)
	}
	if got := oidcGroups(config.OIDCProviderConfig{}, map[string]any{"groups": []string{"users"}}); len(got) != 1 || got[0] != "users" {
		t.Fatalf("string-slice group claim=%v", got)
	}
	if got := oidcGroups(config.OIDCProviderConfig{}, map[string]any{}); len(got) != 0 {
		t.Fatalf("missing group claim=%v", got)
	}
}

func TestOIDCHandlersRejectUnavailableProvidersAndInvalidTransactions(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.OIDC.Enabled = true
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", Enabled: true, Issuer: "https://issuer.example.com", ClientID: "client"}}
	cfg.Server.PublicOrigin = "https://registry.example.com"
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Handle("/api/oidc/{provider}/start", OIDCAPIStart(cfg, db))
	router.Handle("/server/auth/oidc/{provider}", OIDCBrowserStart(cfg, db))
	router.Handle("/server/auth/oidc/{provider}/callback", OIDCBrowserCallback(cfg, db))
	router.Handle("/api/oidc/{provider}/exchange", OIDCAPIExchange(cfg, db))
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	if got := request(http.MethodPost, "/api/oidc/work/start", "{}"); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("start method status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/api/oidc/missing/start", ""); got.Code != http.StatusNotFound {
		t.Fatalf("unknown API provider status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/api/oidc/work/start", ""); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("API start without encryption key status=%d", got.Code)
	}
	if got := request(http.MethodPost, "/api/oidc/work/exchange", "{}"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid exchange status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/api/oidc/work/exchange", ""); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("exchange method status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/server/auth/oidc/missing", ""); got.Code != http.StatusNotFound {
		t.Fatalf("unknown browser provider status=%d", got.Code)
	}
	if got := request(http.MethodPost, "/server/auth/oidc/work", ""); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("browser start method status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/server/auth/oidc/work", ""); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("browser start without encryption key status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/server/auth/oidc/work/callback?state=missing&code=code", ""); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("callback without encryption key status=%d", got.Code)
	}
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if got := request(http.MethodGet, "/server/auth/oidc/work/callback?state=missing&code=code", ""); got.Code != http.StatusBadRequest {
		t.Fatalf("callback with unknown state status=%d", got.Code)
	}
}
