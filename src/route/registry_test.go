package route

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRouteRegistryConditionsAndClassification(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"feature.enabled": true})
	router := chi.NewRouter()
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if registry.Add(router, Route{Method: http.MethodGet, Path: "/api/v1/disabled", MountedWhen: "feature.disabled", Handler: page}) {
		t.Fatal("disabled route was mounted")
	}
	if len(registry.Routes()) != 0 {
		t.Fatalf("disabled route entered registry: %+v", registry.Routes())
	}
	if declared := registry.Declarations(); len(declared) != 2 || declared[0].MountedWhen != "feature.disabled" || declared[1].Method != http.MethodHead || declared[1].MountedWhen != "feature.disabled" {
		t.Fatalf("disabled route was not retained as a declaration: %+v", declared)
	}
	for _, item := range []Route{
		{Method: http.MethodGet, Path: "/api/v1/items", MountedWhen: "feature.enabled", Handler: page},
		{Method: http.MethodGet, Path: "/", Handler: page},
		{Method: http.MethodGet, Path: "/metrics", Handler: page},
	} {
		if !registry.Add(router, item) {
			t.Fatalf("route was not mounted: %+v", item)
		}
	}
	registered := registry.Routes()
	if len(registered) != 6 || registered[0].Kind != KindAPI || registered[1].Method != http.MethodHead || registered[2].Kind != KindPage || registered[3].Method != http.MethodHead || registered[3].Kind != KindPage || registered[4].Kind != KindInternal || !registered[4].Internal || registered[5].Method != http.MethodHead || registered[5].Kind != KindInternal {
		t.Fatalf("route classes are incorrect: %+v", registered)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/items", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("enabled route response=%d", response.Code)
	}
	headResponse := httptest.NewRecorder()
	router.ServeHTTP(headResponse, httptest.NewRequest(http.MethodHead, "/", nil))
	if headResponse.Code != http.StatusNoContent || headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD page response=%d body=%q, want 204 with no body", headResponse.Code, headResponse.Body.String())
	}
}

func TestExternalAuthRoutesUseProviderFamilyConditions(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{"/api/v1/server/auth/oidc/{provider}", "auth.oidc.enabled"},
		{"/server/auth/ldap/{provider}", "auth.ldap.enabled"},
		{"/server/auth/saml/{provider}/acs", "auth.saml.enabled"},
	} {
		if got := MountedCondition(test.path); got != test.want {
			t.Errorf("MountedCondition(%q) = %q, want %q", test.path, got, test.want)
		}
	}
}

func TestSetAPIContractUpdatesMountedAndDeclaredRouteMetadata(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := chi.NewRouter()
	response := struct {
		Name string `json:"name"`
	}{}
	if !registry.Add(router, Route{Method: http.MethodGet, Path: "/api/v1/items", Handler: http.NotFoundHandler()}) {
		t.Fatal("API route was not mounted")
	}
	query := Parameter{Name: "limit", Type: "integer", Description: "Maximum result count."}
	if !registry.SetAPIContract(http.MethodGet, "/api/v1/items", response, query) {
		t.Fatal("API route contract was not attached")
	}
	for _, routes := range [][]Route{registry.Routes(), registry.Declarations()} {
		if len(routes) != 2 || routes[0].Response == nil || len(routes[0].QueryParameters) != 1 || routes[0].QueryParameters[0] != query || routes[1].Method != http.MethodHead {
			t.Fatalf("route contract metadata = %+v", routes)
		}
	}
}

func TestRegistrarGetSetsExplicitAPIAuthorization(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := Wrap(registry, chi.NewRouter())
	router.Get("/api/v1/public", http.NotFound)
	router.WithAuth("bearer").Get("/api/v1/private", http.NotFound)

	authByPath := make(map[string]string)
	for _, declaration := range registry.Declarations() {
		if declaration.Method == http.MethodGet {
			authByPath[declaration.Path] = declaration.Auth
		}
	}
	if authByPath["/api/v1/public"] != "none" {
		t.Errorf("public GET auth = %q, want none", authByPath["/api/v1/public"])
	}
	if authByPath["/api/v1/private"] != "bearer" {
		t.Errorf("scoped GET auth = %q, want bearer", authByPath["/api/v1/private"])
	}
}

func TestAdminDownloadRoutesAreNotClassifiedAsHTMLPages(t *testing.T) {
	for _, path := range []string{
		"/locales/en.json",
		"/server/administration/logs/access/download",
		"/server/administration/security/blocked-ips/export",
		"/server/administration/compliance/breaches/123/report",
		"/server/administration/compliance/report/123",
		"/orgs/example/security/audit/export/01J00000000000000000000000",
	} {
		if got := Classify(path); got != KindDownload {
			t.Errorf("Classify(%q) = %q, want %q", path, got, KindDownload)
		}
	}
}

func TestAdminMetricsDashboardIsPageClass(t *testing.T) {
	for _, path := range []string{"/server/administration/metrics", "/server/control-room/metrics"} {
		if got := Classify(path); got != KindPage {
			t.Errorf("Classify(%q) = %q, want %q", path, got, KindPage)
		}
	}
	for _, path := range []string{"/server/metrics", "/server/metrics/prometheus", "/metrics"} {
		if got := Classify(path); got != KindInternal {
			t.Errorf("Classify(%q) = %q, want %q", path, got, KindInternal)
		}
	}
}

func TestDownloadGetMountsHead(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := Wrap(registry, chi.NewRouter())
	router.Get("/server/administration/compliance/report/{report_id}", http.NotFound)
	methods := map[string]bool{}
	for _, declaration := range registry.Declarations() {
		methods[declaration.Method] = true
	}
	if !methods[http.MethodGet] || !methods[http.MethodHead] {
		t.Fatalf("download methods = %#v, want GET and HEAD", methods)
	}
}

func TestFaviconIsAnInternalStaticRoute(t *testing.T) {
	if got := Classify("/favicon.ico"); got != KindInternal {
		t.Fatalf("Classify(/favicon.ico) = %q, want %q", got, KindInternal)
	}
}

func TestPreferenceImportRouteIsAnInternalAction(t *testing.T) {
	if got := Classify("/server/preferences/sync/import"); got != KindInternal {
		t.Fatalf("Classify(/server/preferences/sync/import) = %q, want %q", got, KindInternal)
	}
}

func TestVersionedAPIRoutesRemainAPIsWhenTheirPathsContainDownloadWords(t *testing.T) {
	for _, path := range []string{
		"/api/v1/server/administration/security/auth/saml/provider/metadata",
		"/api/v1/server/administration/compliance/breaches/123/report",
		"/api/v1/server/administration/compliance/report/123",
	} {
		if got := Classify(path); got != KindAPI {
			t.Errorf("Classify(%q) = %q, want %q", path, got, KindAPI)
		}
	}
	if got := Classify("/api/metrics"); got != KindInternal {
		t.Errorf("Classify(/api/metrics) = %q, want %q", got, KindInternal)
	}
}

func TestNotificationWebSocketRoutesAreNotClassifiedAsPages(t *testing.T) {
	for _, test := range []struct {
		path string
		kind Kind
	}{
		{path: "/users/notifications/ws", kind: KindInternal},
		{path: "/server/administration/admin/notifications/ws", kind: KindInternal},
		{path: "/api/v1/users/notifications/ws", kind: KindAPI},
		{path: "/api/v1/server/administration/admin/notifications/ws", kind: KindAPI},
		{path: "/mcp", kind: KindAPI},
	} {
		if got := Classify(test.path); got != test.kind {
			t.Errorf("Classify(%q) = %q, want %q", test.path, got, test.kind)
		}
	}
	registry := NewRouteRegistry(nil, "administration")
	if !registry.Add(chi.NewRouter(), Route{Method: http.MethodGet, Path: "/api/v1/server/administration/admin/notifications/ws", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}) {
		t.Fatal("admin WebSocket API route was not registered")
	}
	registered := registry.Routes()
	if len(registered) != 2 || registered[0].Auth != "bearer" || !registered[0].Listed || registered[1].Method != http.MethodHead {
		t.Fatalf("WebSocket API metadata = %+v, want listed Bearer GET and HEAD routes", registered)
	}
}

func TestRegistrarKeepsNestedMiddlewareAndFullRoutePaths(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := Wrap(registry, chi.NewRouter())
	router.Route("/api/v1", func(api chi.Router) {
		api.With(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Group", "preserved")
				next.ServeHTTP(w, r)
			})
		}).Get("/items", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/items", nil))
	if response.Code != http.StatusNoContent || response.Header().Get("X-Group") != "preserved" {
		t.Fatalf("nested route response=%d headers=%v", response.Code, response.Header())
	}
	registered := registry.Routes()
	if len(registered) != 2 || registered[0].Path != "/api/v1/items" || registered[0].Kind != KindAPI || registered[0].Method != http.MethodGet || registered[1].Method != http.MethodHead {
		t.Fatalf("route declaration path/class/method mismatch: %+v", registered)
	}
}

func TestRegistrarAPIGetInfersHead(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := Wrap(registry, chi.NewRouter())
	router.Get("/api/v1/items", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/api/v1/items", nil))
	if response.Code != http.StatusOK || response.Body.Len() != 0 || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("API HEAD response = %d, headers=%v, body=%q", response.Code, response.Header(), response.Body.String())
	}
	methods := map[string]bool{}
	for _, declaration := range registry.Declarations() {
		methods[declaration.Method] = true
	}
	if !methods[http.MethodGet] || !methods[http.MethodHead] {
		t.Fatalf("API route methods = %v, want GET and HEAD", methods)
	}
}

func TestPageRegistryCompositionNavigationAndSitemapExclusions(t *testing.T) {
	global := NewPageRegistry()
	help := NewPageRegistry()
	preferences := NewPageRegistry()
	if !help.Register(Page{Path: "/server/help/mcp", TitleKey: "help.mcp.title", DescriptionKey: "help.mcp.description", Title: "Connect an assistant", Description: "MCP connection help", Hub: "help", Order: 2}) || !help.Register(Page{Path: "/server/help/engines", TitleKey: "help.engines.title", DescriptionKey: "help.engines.description", Title: "Engines", Description: "Engine help", Hub: "help", Order: 1}) {
		t.Fatal("could not register help pages")
	}
	if !preferences.Register(Page{Path: "/server/preferences/sync", TitleKey: "preferences.sync.title", DescriptionKey: "preferences.sync.description", Title: "Sync", Description: "Sync preferences", Hub: "preferences", Order: 1}) {
		t.Fatal("could not register preferences page")
	}
	if !global.Register(Page{Path: "/", TitleKey: "home.title", DescriptionKey: "home.description", Title: "Home", Description: "Home page", Order: 1, IncludeInSitemap: true}) {
		t.Fatal("could not register global page")
	}
	global.Compose(help)
	global.Compose(preferences)
	helpPages := global.Pages("help")
	if len(helpPages) != 2 || helpPages[0].Path != "/server/help/engines" || helpPages[1].Path != "/server/help/mcp" {
		t.Fatalf("help pages are not ordered: %+v", helpPages)
	}
	if _, ok := global.Page("/server/preferences/sync"); !ok {
		t.Fatal("composed preferences page was not discoverable")
	}
	if !global.SitemapExcluded("/server/preferences/sync") || global.SitemapExcluded("/") {
		t.Fatal("sitemap exclusion metadata was not applied")
	}
	if pages := global.SitemapPages(); len(pages) != 1 || pages[0].Path != "/" {
		t.Fatalf("sitemap page set is incorrect: %+v", pages)
	}
}

func TestDefaultPageRegistryMetadataIsCompleteAndOrdered(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"overlay.tor": true})
	if err := registry.Pages().ValidateMetadata(); err != nil {
		t.Fatalf("default page metadata is invalid: %v", err)
	}
	pages := registry.Pages().DeclaredPages()
	if len(pages) < 40 {
		t.Fatalf("default page inventory is incomplete: got %d pages", len(pages))
	}
	for _, path := range []string{"/", "/search", "/images/{registry}/*", "/server/administration/ssl", "/server/administration/url", "/server/administration/logs", "/server/administration/logs/audit", "/server/administration/logs/{type}", "/server/administration/{username}/preferences", "/server/help/mcp", "/server/preferences/sync"} {
		if _, ok := registry.Pages().DeclaredPage(path); !ok {
			t.Errorf("required page %q is absent from the page registry", path)
		}
	}
}

func TestValidatePageRoutesAcceptsEveryRegisteredPage(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"healthz.root.enabled": true, "overlay.tor": true, "organizations.enabled": true})
	router := Wrap(registry, chi.NewRouter())
	for _, page := range registry.Pages().Pages("") {
		if !registry.Add(router, Route{Method: http.MethodGet, Path: page.Path, Handler: http.NotFoundHandler()}) {
			t.Fatalf("registered page route %q was not mounted", page.Path)
		}
	}
	if err := registry.ValidatePageRoutes(); err != nil {
		t.Fatalf("complete registered page set failed validation: %v", err)
	}
}

func TestPageRegistryRejectsIncompleteMetadataAndUnknownConditions(t *testing.T) {
	registry := NewPageRegistry()
	if registry.Register(Page{Path: "/missing-order", TitleKey: "page.title", DescriptionKey: "page.description", Title: "Page", Description: "Page without an order"}) {
		t.Fatal("page without an order was registered")
	}
	if !registry.Register(Page{Path: "/conditional", TitleKey: "page.title", DescriptionKey: "page.description", Title: "Page", Description: "Conditional page", Order: 1, Enabled: "missing.feature"}) {
		t.Fatal("page with an enable predicate was not registered")
	}
	if err := registry.ValidateMetadata(); err == nil {
		t.Fatal("page with an unknown enable predicate passed validation")
	}
}

func TestRegisteredPageMetadataAttachesToPageRouteOnly(t *testing.T) {
	registry := NewRouteRegistry(nil)
	router := Wrap(registry, chi.NewRouter())
	endpoint := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if !registry.Pages().Register(Page{Path: "/server/help/troubleshooting", TitleKey: "help.troubleshooting.title", DescriptionKey: "help.troubleshooting.description", Title: "Troubleshooting", Description: "Resolve common issues.", Hub: "help", Order: 20}) {
		t.Fatal("could not register help page metadata")
	}
	router.Get("/server/help/mcp", endpoint)
	router.Get("/server/help/troubleshooting", endpoint)
	router.Get("/server/preferences/sync/import", endpoint)
	routes := make([]Route, 0, 3)
	for _, item := range registry.Routes() {
		if item.Method == http.MethodGet {
			routes = append(routes, item)
		}
	}
	if len(routes) != 3 || routes[0].Page == nil || routes[0].Page.Title != "Connect an assistant" || routes[1].Page == nil || routes[1].Page.Hub != "help" || routes[2].Kind != KindInternal || routes[2].Page != nil {
		t.Fatalf("page route metadata mismatch: %+v", routes)
	}
	if pages := registry.Pages().Pages("help"); len(pages) != 2 {
		t.Fatalf("help registry has %d direct child pages", len(pages))
	}
}

func TestServerPageRoutesRequireMetadata(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"overlay.tor": false})
	router := Wrap(registry, chi.NewRouter())
	router.Get("/server/unlisted", http.NotFoundHandler().ServeHTTP)
	if err := registry.ValidatePageRoutes(); err == nil || !strings.Contains(err.Error(), "/server/unlisted") {
		t.Fatalf("unregistered server page passed conformance: %v", err)
	}
}

func TestPublicPageRoutesRequireMetadata(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"overlay.tor": false})
	router := Wrap(registry, chi.NewRouter())
	if !registry.Add(router, Route{Method: http.MethodGet, Path: "/unlisted-public-page", Handler: http.NotFoundHandler()}) {
		t.Fatal("public page route was not mounted")
	}
	if err := registry.ValidatePageRoutes(); err == nil || !strings.Contains(err.Error(), "/unlisted-public-page") {
		t.Fatalf("unregistered public page passed conformance: %v", err)
	}
}

func TestDisabledPagePredicateOmitsRouteAndHubLink(t *testing.T) {
	registry := NewRouteRegistry(map[string]bool{"feature.enabled": false})
	page := Page{Path: "/server/help/feature", TitleKey: "help.feature.title", DescriptionKey: "help.feature.description", Title: "Feature", Description: "Feature help.", Hub: "help", Order: 20, Enabled: "feature.enabled"}
	if !registry.Pages().Register(page) {
		t.Fatal("could not register conditional page")
	}
	router := Wrap(registry, chi.NewRouter())
	registry.Add(router, Route{Method: http.MethodGet, Path: page.Path, Kind: KindPage, Handler: http.NotFoundHandler()})
	declarations := registry.Declarations()
	if len(registry.Routes()) != 0 || len(declarations) != 2 || declarations[0].Page == nil || declarations[0].MountedWhen != "feature.enabled" || declarations[1].Method != http.MethodHead || declarations[1].MountedWhen != "feature.enabled" || len(registry.Pages().Pages("help")) != 1 {
		t.Fatalf("disabled page state: active=%+v declarations=%+v pages=%+v", registry.Routes(), registry.Declarations(), registry.Pages().Pages("help"))
	}
	if _, ok := registry.Pages().DeclaredPage(page.Path); !ok {
		t.Fatal("disabled page declaration was not retained for route metadata")
	}
	if _, ok := registry.Pages().Page(page.Path); ok {
		t.Fatal("disabled page was returned as active")
	}
}

func TestConditionalChildPageRetainsMetadataButRespectsCondition(t *testing.T) {
	parent, child := NewPageRegistry(), NewPageRegistry()
	page := Page{Path: "/server/help/conditional", TitleKey: "help.conditional.title", DescriptionKey: "help.conditional.description", Title: "Conditional", Description: "Conditional help.", Hub: "help", Order: 20, Enabled: "feature.enabled"}
	if !child.Register(page) {
		t.Fatal("could not register child page")
	}
	parent.Compose(child)
	parent.SetConditions(map[string]bool{"feature.enabled": false})
	if _, ok := parent.DeclaredPage(page.Path); !ok {
		t.Fatal("conditional page metadata was not discoverable")
	}
	if _, ok := parent.Page(page.Path); ok {
		t.Fatal("disabled conditional page was exposed")
	}
}

func TestRouteRegistryUsesConfiguredAdminPathForPageMetadata(t *testing.T) {
	registry := NewRouteRegistry(nil, "control-room")
	if _, ok := registry.Pages().DeclaredPage("/server/control-room/users"); !ok {
		t.Fatal("configured admin page path was not registered")
	}
	if _, ok := registry.Pages().DeclaredPage("/server/administration/users"); ok {
		t.Fatal("default admin page path remained registered")
	}
}
