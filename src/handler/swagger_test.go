package handler

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/src/server"
)

func TestSwaggerExplorerUsesSharedShellAndSpecFallback(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	response := httptest.NewRecorder()
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Example"}}
	NewPublicPages(cfg, nil, server.Assets).SwaggerExplorer("/api/v1/server/swagger").ServeHTTP(response, request)

	body := response.Body.String()
	for _, fragment := range []string{
		`class="theme-auto"`,
		`/static/vendor/swagger/swagger-ui.css`,
		`/static/css/swagger-theme.css`,
		`/static/js/app.js`,
		`data-spec-url="/api/v1/server/swagger"`,
		`href="/api/v1/server/swagger"`,
		`class="site-header"`,
		`class="site-footer"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("Swagger page is missing %q", fragment)
		}
	}
	if strings.Contains(body, `<script>`) || strings.Contains(body, ` style=`) {
		t.Fatal("Swagger page contains inline executable code or styles")
	}
}

func TestSwaggerTextFallbackListsRegisteredOperationsWithoutScripts(t *testing.T) {
	routes := route.NewRouteRegistry(nil)
	registry := NewAPIOperationRegistry("v1")
	routes.Add(chi.NewRouter(), route.Route{Method: http.MethodGet, Path: "/api/v1/registries", Kind: route.KindAPI, Summary: "List registries", Listed: true, Handler: http.NotFoundHandler()})
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "/registry"}}, nil, server.Assets)
	pages.SetAPIOperationRegistry(registry)
	response := httptest.NewRecorder()
	pages.SwaggerExplorer("/api/v1/server/swagger").ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/registry/server/docs/swagger?text=1", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "List registries") || !strings.Contains(body, "/api/v1/registries") || strings.Contains(body, "swagger-ui-bundle.js") {
		t.Fatalf("text fallback did not render registered operations without scripts: %d %s", response.Code, body)
	}
}

func TestSwaggerExplorerRestrictsMethods(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/docs/swagger", nil)
	NewPublicPages(&config.Config{}, nil, server.Assets).SwaggerExplorer("/api/swagger").ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST response = %d, Allow %q; want 405 and GET, HEAD", response.Code, response.Header().Get("Allow"))
	}
}

func TestSwaggerStaticAssetsAreServedLocally(t *testing.T) {
	assets, err := fs.Sub(server.Assets, "server/static")
	if err != nil {
		t.Fatal(err)
	}
	handler := StaticHandler(assets)
	for _, asset := range []struct {
		path     string
		contains string
	}{
		{"/static/vendor/swagger/swagger-ui.css", ".swagger-ui"},
		{"/static/vendor/swagger/swagger-ui-bundle.js", "SwaggerUIBundle"},
		{"/static/vendor/swagger/swagger-ui-standalone-preset.js", "StandaloneLayout"},
		{"/static/js/docs-swagger.js", "persistAuthorization: false"},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, asset.path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", asset.path, response.Code)
			continue
		}
		if !strings.Contains(response.Body.String(), asset.contains) {
			t.Errorf("GET %s body does not contain %q", asset.path, asset.contains)
		}
		if response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s lacks nosniff header", asset.path)
		}
	}
}

func TestSwaggerThemeCSSUsesSharedPalettes(t *testing.T) {
	response := httptest.NewRecorder()
	SwaggerThemeCSSHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/swagger-theme.css", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "#282a36") || !strings.Contains(response.Body.String(), "#ffffff") {
		t.Fatalf("generated Swagger theme = %d %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "min-height: var(--tap-target)") || strings.Contains(response.Body.String(), "min-block-size") {
		t.Fatal("generated Swagger theme violates the physical sizing property contract")
	}
}
