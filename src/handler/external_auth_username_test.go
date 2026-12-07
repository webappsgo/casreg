package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
)

func TestRenderExternalUsernameUsesLocalizedPublicShell(t *testing.T) {
	page, err := parsePublicShellPage(server.Assets, "external_username.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/auth/external/username", nil)
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	cfg := &config.Config{}
	cfg.I18n.DefaultLanguage = "en"

	renderExternalUsername(response, request, cfg, page, "alice", "auth.pages.external_username_unavailable", 422)

	body := response.Body.String()
	for _, want := range []string{
		`<html lang="es" dir="ltr"`,
		`<main id="main-content" class="site-main">`,
		`action="/server/auth/external/username"`,
		`value="alice"`,
		"Ese nombre de usuario no está disponible. Elige otro.",
		`name="csrf_token"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized username page is missing %q", want)
		}
	}
	if response.Code != 422 {
		t.Fatalf("status = %d, want 422", response.Code)
	}
}

func TestRenderExternalAuthCompleteUsesLocalizedPublicShell(t *testing.T) {
	page, err := parsePublicShellPage(server.Assets, "external_username.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/auth/external/username", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	renderExternalAuthComplete(response, request, &config.Config{}, page)

	body := response.Body.String()
	for _, want := range []string{
		`<html lang="fr" dir="ltr"`,
		`<main id="main-content" class="site-main">`,
		"Connexion terminée",
		"Votre compte est prêt. Vous pouvez retourner à l’application.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized completion page is missing %q", want)
		}
	}
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
}

func TestLDAPBrowserLoginUsesLocalizedPublicShell(t *testing.T) {
	cfg := &config.Config{}
	cfg.I18n.DefaultLanguage = "en"
	cfg.Auth.LDAP.Enabled = true
	cfg.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "work", DisplayName: "Work Directory", Enabled: true}}
	router := chi.NewRouter()
	router.Get("/server/auth/ldap/{provider}", LDAPBrowserLogin(cfg, nil))
	request := httptest.NewRequest("GET", "/server/auth/ldap/work", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	body := response.Body.String()
	for _, want := range []string{
		`<html lang="fr" dir="ltr"`,
		`<main id="main-content" class="site-main">`,
		"Connexion à l’annuaire",
		"Work Directory",
		`action="/server/auth/ldap/work"`,
		`name="csrf_token"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized LDAP login page is missing %q", want)
		}
	}
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
}
