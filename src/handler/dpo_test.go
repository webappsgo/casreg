package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
)

func TestDPOPageUsesConfiguredContactFallback(t *testing.T) {
	assets := server.Assets
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "Registry"},
		Contact: config.ContactConfig{
			General: config.ContactPointConfig{Name: "Support", Email: "general@example.test"},
			DPO:     config.ContactPointConfig{Name: "Privacy Officer"},
		},
		Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"},
	}
	request := httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	response := httptest.NewRecorder()
	DPOPage(cfg, assets, false).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Privacy Officer") || !strings.Contains(response.Body.String(), "mailto:general@example.test") || !strings.Contains(response.Body.String(), `class="site-header"`) || !strings.Contains(response.Body.String(), `class="page-title"`) {
		t.Fatalf("configured fallback missing: %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "/server/contact") {
		t.Fatal("DPO page must not link to the report form")
	}
}

func TestDPOPageWithoutContactLinksOnlySecurityAndPrivacy(t *testing.T) {
	assets := server.Assets
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}
	response := httptest.NewRecorder()
	DPOPage(cfg, assets, false).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/dpo", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "/server/security") || !strings.Contains(body, "/server/privacy") || strings.Contains(body, "/server/contact") {
		t.Fatalf("unexpected no-contact page: %d %s", response.Code, body)
	}
}

func TestDPOAPIIncludesAbsolutePrivacyURLAndEmptyContact(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com", BaseURL: "/registry"}}
	response := httptest.NewRecorder()
	DPOPage(cfg, nil, true).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/api/v1/server/dpo", nil))
	var envelope struct {
		OK   bool              `json:"ok"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !envelope.OK || envelope.Data["email"] != "" || envelope.Data["name"] != "" || envelope.Data["privacy_url"] != "https://registry.example.com/registry/server/privacy" {
		t.Fatalf("unexpected DPO API response: %d %s", response.Code, response.Body.String())
	}
}

func TestDPOAPIUsesMachineFallbackWhenAvailable(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.Config{}
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/v1/server/dpo", nil)
	response := httptest.NewRecorder()
	DPOPage(cfg, nil, true).ServeHTTP(response, request)
	var envelope struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	want := any(nil)
	if fallback := fallbackPublicHost(); fallback != "" {
		want = "http://" + fallback + "/server/privacy"
	}
	if response.Code != http.StatusOK || !envelope.OK || envelope.Data["privacy_url"] != want {
		t.Fatalf("DPO API did not use the shared origin fallback: got=%v want=%v response=%d %s", envelope.Data["privacy_url"], want, response.Code, response.Body.String())
	}
}

func TestDPOPageHeadDoesNotWriteBody(t *testing.T) {
	assets := server.Assets
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}}
	response := httptest.NewRecorder()
	DPOPage(cfg, assets, false).ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/server/dpo", nil))
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("HEAD response wrote body: %d %q", response.Code, response.Body.String())
	}
}
