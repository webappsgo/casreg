package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

func TestSafeExternalAuthProviderNeverReturnsSecretValues(t *testing.T) {
	provider := map[string]any{
		"name":               "corporate",
		"client_secret":      "oidc-private-value",
		"bind_password":      "ldap-private-value",
		"sp_private_key_pem": "saml-private-value",
	}
	safe := safeAuthProvider(provider)
	safeFields, ok := safe.(map[string]any)
	if !ok {
		t.Fatalf("safe provider type = %T, want map[string]any", safe)
	}
	encoded, err := json.Marshal(safe)
	if err != nil {
		t.Fatalf("marshal safe provider: %v", err)
	}
	for _, secret := range []string{"oidc-private-value", "ldap-private-value", "saml-private-value"} {
		if string(encoded) == secret || containsText(string(encoded), secret) {
			t.Fatalf("safe provider exposed secret %q: %s", secret, encoded)
		}
	}
	for _, field := range []string{"client_secret_configured", "bind_password_configured", "sp_private_key_pem_configured"} {
		if safeFields[field] != true {
			t.Errorf("%s = %v, want true", field, safeFields[field])
		}
	}
}

func containsText(value, fragment string) bool {
	for i := 0; i+len(fragment) <= len(value); i++ {
		if value[i:i+len(fragment)] == fragment {
			return true
		}
	}
	return false
}

func TestAdminExternalAuthPagesRenderSharedShellWithoutSecrets(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{
		Name: "work", DisplayName: "Work Login", Enabled: true,
		Issuer: "https://issuer.example.com", ClientID: "public-client",
		ClientSecret: "private-client-secret",
	}}
	router := chi.NewRouter()
	assets := os.DirFS("..")
	router.Get("/server/{admin_path}/security/auth/oidc", AdminExternalAuthPage(cfg, db, assets, "oidc", "list"))
	router.Get("/server/{admin_path}/security/auth/oidc/new", AdminExternalAuthPage(cfg, db, assets, "oidc", "new"))
	router.Get("/server/{admin_path}/security/auth/oidc/{provider}", AdminExternalAuthPage(cfg, db, assets, "oidc", "detail"))
	page := protectedAdminPage(cfg, db, router)

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration/security/auth/oidc", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated page status=%d location=%q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}

	for _, test := range []struct {
		path string
		want []string
		omit []string
	}{
		{
			path: "/server/administration/security/auth/oidc",
			want: []string{"Work Login", `class="admin-footer site-footer"`, `id="navigation"`},
			omit: []string{"private-client-secret"},
		},
		{
			path: "/server/administration/security/auth/oidc/new",
			want: []string{`action="/server/administration/security/auth/oidc/new"`, `name="name"`, `type="password" name="client_secret" value=""`},
			omit: []string{"private-client-secret"},
		},
		{
			path: "/server/administration/security/auth/oidc/work?error=invalid",
			want: []string{`action="/server/administration/security/auth/oidc/work"`, "Work Login", `name="client_secret" value=""`, "The submitted provider settings are invalid."},
			omit: []string{"private-client-secret"},
		},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
			response := httptest.NewRecorder()
			page.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				t.Fatalf("page status=%d body=%s", response.Code, body)
			}
			if response.Header().Get("Cache-Control") != "private, no-store" {
				t.Errorf("Cache-Control=%q, want private, no-store", response.Header().Get("Cache-Control"))
			}
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("page is missing %q", want)
				}
			}
			for _, omit := range test.omit {
				if strings.Contains(body, omit) {
					t.Errorf("page exposed %q", omit)
				}
			}
		})
	}
}

func TestAdminExternalAuthWebActionRequiresAdminAndRedirectsInvalidForms(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", DisplayName: "Work Login", Issuer: "https://issuer.example.com", ClientID: "public-client"}}
	router := chi.NewRouter()
	router.Post("/server/{admin_path}/security/auth/oidc/{provider}", AdminExternalAuthWebAction(cfg, db, "update", "oidc"))
	page := protectedAdminPage(cfg, db, router)

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/server/administration/security/auth/oidc/work", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated action status=%d location=%q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}

	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"claims_mapping": {"{invalid-json"}, "csrf_token": {csrf}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth/oidc/work", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/auth/oidc/work?error=invalid" {
		t.Fatalf("invalid form status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}
