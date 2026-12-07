package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestLDAPAuthProvidersListsOnlyEnabledProviders(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.LDAP.Enabled = true
	cfg.Auth.LDAP.Providers = []config.LDAPProviderConfig{
		{Name: "disabled", DisplayName: "Disabled", Enabled: false},
		{Name: "directory", DisplayName: "Corporate Directory", Enabled: true},
		{Name: "", DisplayName: "Unnamed", Enabled: true},
	}
	response := httptest.NewRecorder()
	LDAPAuthProviders(cfg)(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/ldap", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s; want 200", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Providers []externalAuthProviderSummary `json:"providers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || len(envelope.Data.Providers) != 1 || envelope.Data.Providers[0] != (externalAuthProviderSummary{ID: "directory", DisplayName: "Corporate Directory"}) {
		t.Fatalf("provider list=%+v, ok=%t; want only the enabled named provider", envelope.Data.Providers, envelope.OK)
	}
}

func TestSAMLAuthProvidersRequiresEnabledFamily(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "sso", DisplayName: "SSO", Enabled: true}}
	response := httptest.NewRecorder()
	SAMLAuthProviders(cfg)(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/saml", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s; want 200", response.Code, response.Body.String())
	}
	var envelope struct {
		Data struct {
			Providers []externalAuthProviderSummary `json:"providers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Data.Providers) != 0 {
		t.Fatalf("disabled SAML family returned providers: %+v", envelope.Data.Providers)
	}
}

func TestExternalAuthProviderListRejectsUnsupportedMethods(t *testing.T) {
	response := httptest.NewRecorder()
	LDAPAuthProviders(&config.Config{})(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/ldap", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("status=%d Allow=%q; want 405 GET, HEAD", response.Code, response.Header().Get("Allow"))
	}
}
