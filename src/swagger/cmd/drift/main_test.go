package main

import (
	"os"
	"testing"
)

func TestProjectSpecIncludesNetworkAdminWebAction(t *testing.T) {
	spec, err := os.ReadFile("../../../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	routes := templatePageRoutes(string(spec), "administration", nil, "")
	if _, exists := routes["POST /server/administration/network"]; !exists {
		t.Fatalf("project AI.md network web action was not parsed; found %d page/action routes", len(routes))
	}
}

func TestIdeaAPIRoutesReadsMethodAndPathColumns(t *testing.T) {
	contents := `
### API routes

| Purpose | Path | Method | GraphQL field |
|---------|------|--------|---------------|
| Read | /api/{api_version}/registries/{registry} | GET | registry |
| Write | /api/{api_version}/registries | POST | - |
| Compat | /v2/ | GET | Compatibility |
`
	routes, err := ideaAPIRoutes(contents, "v1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 3 {
		t.Fatalf("parsed API routes = %#v", routes)
	}
	for _, expected := range []string{"GET /api/v1/registries/{}", "HEAD /api/v1/registries/{}", "POST /api/v1/registries"} {
		if _, exists := routes[expected]; !exists {
			t.Errorf("parsed routes are missing %q", expected)
		}
	}
}

func TestIdeaGraphQLFieldsReadsNamesAndSkipsReasons(t *testing.T) {
	contents := `
### API routes

| Method | Path | GraphQL field |
|--------|------|---------------|
| GET | /api/v1/items | items |
| GET | /api/v1/me | Authenticated |
| POST | /api/v1/items | - |
`
	fields, err := ideaGraphQLFields(contents)
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 1 || fields[0] != "items" {
		t.Fatalf("GraphQL fields = %v, want [items]", fields)
	}
}

func TestOpenAPIRoutesFromDocumentReadsHTTPMethods(t *testing.T) {
	document := map[string]any{"paths": map[string]map[string]any{
		"/api/v1/items": {"get": map[string]any{}, "post": map[string]any{}, "parameters": []any{}},
	}}
	routes := openAPIRoutesFromDocument(document)
	if len(routes) != 2 {
		t.Fatalf("OpenAPI routes = %v, want GET and POST", routes)
	}
	for _, method := range []string{"GET", "POST"} {
		if _, exists := routes[method+" /api/v1/items"]; !exists {
			t.Errorf("OpenAPI route %q missing", method)
		}
	}
}

func TestTableAPIRoutesReadsInventoriesAcrossSections(t *testing.T) {
	contents := `
### First inventory
| Method | Path | Description |
|--------|------|-------------|
| GET | /api/{api_version}/one | Read |

### Second inventory
| Path | Methods | Description |
|------|---------|-------------|
| /api/{api_version}/two | GET/POST | Read or write |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"GET /api/v1/one", "GET /api/v1/two", "POST /api/v1/two"} {
		if _, exists := routes[expected]; !exists {
			t.Errorf("route inventories are missing %q", expected)
		}
	}
}

func TestTableAPIRoutesAcceptsAPIRouteHeader(t *testing.T) {
	contents := `
| API Route | Method | Auth | Description |
|-----------|--------|------|-------------|
| /api/{api_version} | GET | None | API root |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"GET /api/v1", "GET /api/v1/"} {
		if _, exists := routes[expected]; !exists {
			t.Errorf("route inventory is missing %q", expected)
		}
	}
}

func TestTableAPIRoutesRejectsMethodCellWithAdditionalText(t *testing.T) {
	contents := `
| Path | Method | Auth | Description |
|------|--------|------|-------------|
| /api/{api_version}/server/graphql | POST, GET (GET for queries only) | None | GraphQL |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", nil)
	if err == nil {
		t.Fatalf("method cell with additional text was accepted: %#v", routes)
	}
}

func TestTableAPIRoutesExpandsCommaSeparatedAliases(t *testing.T) {
	contents := `
| Path | Method | Description |
|------|--------|-------------|
| /api/swagger, /api/{api_version}/server/swagger | GET | OpenAPI |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"GET /api/swagger", "GET /api/v1/server/swagger"} {
		if _, exists := routes[expected]; !exists {
			t.Errorf("route inventory is missing %q", expected)
		}
	}
}

func TestTableAPIRoutesExpandsOptionalServiceSegment(t *testing.T) {
	contents := `
| Path | Method | Description |
|------|--------|-------------|
| /api/metrics[/{service}] | GET | Metrics alias |
| /api/{api_version}/items | GET | Public items |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("route inventory = %#v, want public items GET and HEAD routes", routes)
	}
	for _, expected := range []string{"GET /api/v1/items", "HEAD /api/v1/items"} {
		if _, exists := routes[expected]; !exists {
			t.Fatalf("public items route %q missing from inventory: %#v", expected, routes)
		}
	}
}

func TestTableAPIRoutesHonorsOptionalPartsFromSpec(t *testing.T) {
	contents := `
# PART 35: Organizations
| Path | Method | Description |
|------|--------|-------------|
| /api/{api_version}/orgs | GET | Organizations |
# PART 36: Custom Domains
| Path | Method | Description |
|------|--------|-------------|
| /api/{api_version}/users/domains | GET | Domains |
`
	routes, err := tableAPIRoutes(contents, "v1", "admin", map[int]bool{35: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("routes = %#v, want enabled PART 35 only", routes)
	}
	for _, expected := range []string{"GET /api/v1/orgs", "HEAD /api/v1/orgs"} {
		if _, ok := routes[expected]; !ok {
			t.Fatalf("enabled organization route %q missing: %#v", expected, routes)
		}
	}
}

func TestTemplateRoutesHonorDeclaredFeatureCapabilities(t *testing.T) {
	contents := `
| Endpoint | Method | Description |
|----------|--------|-------------|
| /api/{api_version}/users/{username}/repos | GET | User repositories; ` + "`user_public_repositories`" + ` is declared in IDEA.md |
| /api/{api_version}/users/{username}/followers | GET | Followers; ` + "`user_social_graph`" + ` is declared in IDEA.md |
`
	routes, err := tableAPIRoutesForProject(contents, "v1", "admin", nil, "project_name: casreg")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("undeclared optional capabilities were mounted: %#v", routes)
	}
}

func TestEnabledOptionalParts(t *testing.T) {
	got := enabledOptionalParts("- PART 34: Multi-User — enabled\n- PART 35: Organizations — enabled\n- PART 36: Custom Domains — optional")
	if !got[34] || !got[35] || got[36] {
		t.Fatalf("enabled optional parts = %#v", got)
	}
}

func TestRouteKeyMatchesEquivalentPathParameterNames(t *testing.T) {
	first := routeKey("GET", "/api/v1/users/{username}/tokens/{token_id}")
	second := routeKey("GET", "/api/v1/users/{user}/tokens/{id}")
	if first != second {
		t.Fatalf("equivalent parameter paths differ: %q != %q", first, second)
	}
}

func TestIdeaPageRoutesRequiresAndReadsInventory(t *testing.T) {
	if _, err := ideaPageRoutes("# Product", "administration"); err == nil {
		t.Fatal("missing IDEA.md page route subsection was accepted")
	}
	contents := `
### Page routes

| Description | Path | Method | Paired API route |
|-------------|------|--------|------------------|
| Login | ` + "`/server/{admin_path}/login`" + ` | ` + "`GET`" + ` | — |
| Login metadata | ` + "`/server/{admin_path}/login`" + ` | ` + "`HEAD`" + ` | — |
| Login action | ` + "`/server/{admin_path}/login`" + ` | ` + "`POST`" + ` | — |
`
	routes, err := ideaPageRoutes(contents, "administration")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"GET /server/administration/login",
		"HEAD /server/administration/login",
		"POST /server/administration/login",
	} {
		if _, ok := routes[expected]; !ok {
			t.Errorf("IDEA.md page inventory is missing %q", expected)
		}
	}
}

func TestTemplatePageRoutesReadsPagesAndWebActions(t *testing.T) {
	contents := `
| Path | Method | Description |
|------|--------|-------------|
| ` + "`/server/{admin_path}/settings`" + ` | GET/HEAD | Settings page |
| ` + "`/api/{api_version}/server/settings`" + ` | GET | API only |
| ` + "`/debug/routes`" + ` | GET | Internal only |

| Web action | Form fields | Paired API route |
|------------|-------------|-----------------|
| ` + "`POST /server/{admin_path}/settings`" + ` | name | PATCH /api/v1/settings |

` + "```text\n| Path | Method | Description |\n|---|---|---|\n| `/server/not-a-route` | GET | Example in code |\n```" + `
`
	got := templatePageRoutes(contents, "administration", nil, "")
	for _, expected := range []string{
		"GET /server/administration/settings", "HEAD /server/administration/settings",
		"POST /server/administration/settings", "GET /debug/routes", "HEAD /debug/routes",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("template page route inventory is missing %q", expected)
		}
	}
	if len(got) != 5 {
		t.Fatalf("template page routes = %#v, want page, internal, and action routes", got)
	}
}

func TestTemplatePageRoutesAcceptsWebActionHeaderVariants(t *testing.T) {
	contents := "| Web action (form POST and redirect) | Fields | Paired API route |\n" +
		"|-----------------------------------|--------|------------------|\n" +
		"| `POST /server/administration/pages/about/preview` | content | N/A |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	if _, ok := got["POST /server/administration/pages/about/preview"]; !ok {
		t.Fatalf("web action header variant was not parsed: %#v", got)
	}
}

func TestTemplatePageRoutesSkipsPrefixDeclarations(t *testing.T) {
	contents := "| Path | Method | Description |\n|---|---|---|\n| `/server/{admin_path}/*` | ALL | Admin page prefix |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	if len(got) != 0 {
		t.Fatalf("prefix declaration expanded as a concrete route: %#v", got)
	}
}

func TestAdminMetricsPageInventoryIsPageClass(t *testing.T) {
	contents := "| Route | Method | Page | Description |\n" +
		"|-------|--------|------|-------------|\n" +
		"| `/server/{admin_path}/metrics` | GET | Metrics | Metrics dashboard |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	if len(got) != 2 {
		t.Fatalf("admin metrics page routes = %#v, want GET and implicit HEAD", got)
	}
	for _, method := range []string{"GET", "HEAD"} {
		if _, exists := got[method+" /server/administration/metrics"]; !exists {
			t.Fatalf("admin metrics page %s was omitted: %#v", method, got)
		}
	}
}

func TestIdeaBillingDetectionIgnoresSupportCategory(t *testing.T) {
	idea := "## Business logic\nSupport category: billing-inquiry\n"
	if ideaDeclaresBilling(idea) {
		t.Fatal("billing support category enabled the billing feature")
	}
}

func TestOrganizationBillingPageRequiresProjectPageContract(t *testing.T) {
	template := "## PART 35: ORGANIZATIONS\n## Frontend page list\n" +
		"| Path | Description |\n|------|-------------|\n" +
		"| `/orgs/{slug}/billing` | Organization billing page |\n"
	idea := "## Business logic\nBilling inquiry support tickets are supported.\n### Page routes\n| Path | Method | Description |\n|------|--------|-------------|\n"
	if got := templateMethodlessPageRoutes(template, "administration", map[int]bool{35: true}, idea); len(got) != 0 {
		t.Fatalf("organization billing page was required without an IDEA route contract: %#v", got)
	}
	idea += "| `/orgs/{slug}/billing` | GET | Organization billing page |\n"
	got := templateMethodlessPageRoutes(template, "administration", map[int]bool{35: true}, idea)
	if _, exists := got["GET /orgs/{}/billing"]; !exists {
		t.Fatalf("organization billing page was not enabled by its IDEA route contract: %#v", got)
	}
}

func TestOptionalWellKnownDetectionDoesNotConfuseSSOFederationWithProtocolSupport(t *testing.T) {
	idea := "SSO federation: OIDC/OAuth2 (GitHub, Google), LDAP/Active Directory"
	for _, path := range []string{"nodeinfo", "oauth-protected-resource", "openid-configuration"} {
		if templateIdeaEnablesWellKnown(idea, "/.well-known/"+path) {
			t.Errorf("SSO client feature enabled unrelated well-known provider endpoint %q", path)
		}
	}
	for path, declaration := range map[string]string{
		"nodeinfo":                 "The project implements NodeInfo",
		"oauth-protected-resource": "The project enables OAuth for MCP",
		"openid-configuration":     "The service acts as an OIDC provider",
	} {
		if !templateIdeaEnablesWellKnown(declaration, "/.well-known/"+path) {
			t.Errorf("explicit well-known feature %q was not enabled", path)
		}
	}
}

func TestProjectPageInventoryHonorsConfiguredFeatureConditions(t *testing.T) {
	contents := "## Frontend page list\n" +
		"| Path | Description |\n" +
		"|------|-------------|\n" +
		"| `/debug/routes` | Debug route |\n" +
		"| `/orgs` | Organizations |\n" +
		"| `/server/auth/oidc/{provider}` | OIDC login |\n" +
		"| `/.well-known/security.txt` | Required |\n" +
		"| `/.well-known/assetlinks.json` | Android links |\n"
	conditions := map[string]bool{
		"debug.enabled": false, "organizations.enabled": false,
		"users.enabled": false, "auth.oidc.enabled": false,
	}
	got := templateMethodlessPageRoutes(contents, "administration", nil, "", conditions)
	if _, exists := got["GET /.well-known/security.txt"]; !exists {
		t.Fatal("required security.txt was filtered out")
	}
	for _, unexpected := range []string{"GET /debug/routes", "GET /orgs", "GET /server/auth/oidc/{}", "GET /.well-known/assetlinks.json"} {
		if _, exists := got[unexpected]; exists {
			t.Errorf("disabled feature route %q remained in inventory", unexpected)
		}
	}
}

func TestTemplateMethodlessPageRoutesReadsWebInventoryAndSkipsDescriptiveTables(t *testing.T) {
	contents := `
## Frontend page list

### Public
| Route | Description |
|-------|-------------|
| ` + "`/`" + ` | Home page |
| ` + "`/server/{admin_path}/about`" + ` | About page |
| ` + "`/api/v1/items`" + ` | API route, excluded from page inventory |

### Auth
| Path | Description |
|------|-------------|
| ` + "`/server/auth/login`" + ` | Login page |

## Filesystem paths
| Path | Purpose |
|------|---------|
| ` + "`/etc/casreg/server.yml`" + ` | Configuration file |

## Response by Client Type
| Route | Browser | API |
|-------|---------|-----|
| ` + "`/server/not-an-inventory`" + ` | HTML | JSON |
`
	got := templateMethodlessPageRoutes(contents, "administration", nil, "")
	for _, expected := range []string{
		"GET /", "HEAD /",
		"GET /server/administration/about", "HEAD /server/administration/about",
		"GET /server/auth/login", "HEAD /server/auth/login",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("methodless page inventory is missing %q", expected)
		}
	}
	for _, unexpected := range []string{
		"GET /api/v1/items", "GET /etc/casreg/server.yml", "GET /server/not-an-inventory",
	} {
		if _, ok := got[unexpected]; ok {
			t.Errorf("non-page route table added %q", unexpected)
		}
	}
}

func TestTemplateMethodlessPageRoutesDefersToExplicitActionMethods(t *testing.T) {
	contents := "\n## Auth Routes\n" +
		"| Route | Method | Description |\n|-------|--------|-------------|\n" +
		"| `/server/auth/logout` | POST | GET answers 405; there is no GET route |\n" +
		"| `/server/auth/saml/{provider}/acs` | POST | POST only; not a page |\n\n" +
		"## Frontend page list\n### Auth\n| Path | Description |\n|------|-------------|\n" +
		"| `/server/auth/logout` | Logout (POST only; GET answers 405) |\n" +
		"| `/server/auth/saml/{provider}/acs` | Assertion Consumer Service (POST only; not a page) |\n" +
		"### Organization Audit\n| Path | Description |\n|------|-------------|\n" +
		"| `/orgs/{slug}/security/audit/export` | GET renders the page and offers an export form |\n"
	got := templateMethodlessPageRoutes(contents, "administration", nil, "")
	for _, unexpected := range []string{
		"GET /server/auth/logout", "HEAD /server/auth/logout",
		"GET /server/auth/saml/{}/acs", "HEAD /server/auth/saml/{}/acs",
	} {
		if _, ok := got[unexpected]; ok {
			t.Errorf("methodless inventory overrode an explicit action: %q", unexpected)
		}
	}
	for _, expected := range []string{
		"GET /orgs/{}/security/audit/export", "HEAD /orgs/{}/security/audit/export",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("methodless page inventory is missing %q", expected)
		}
	}
}

func TestTemplateMethodlessPageRoutesIgnoresGenericWebRoutesOverview(t *testing.T) {
	contents := "## Web Routes\n" +
		"| Path | Description |\n|------|-------------|\n" +
		"| `/server/not-an-inventory` | Overview only |\n" +
		"## Static Files\n" +
		"| File | Purpose | Generated |\n|------|---------|-----------|\n" +
		"| `/favicon.ico` | Browser icon | Embedded |\n"
	got := templateMethodlessPageRoutes(contents, "administration", nil, "")
	if len(got) != 2 {
		t.Fatalf("methodless inventory = %#v, want only GET and HEAD for favicon", got)
	}
	for _, expected := range []string{"GET /favicon.ico", "HEAD /favicon.ico"} {
		if _, ok := got[expected]; !ok {
			t.Errorf("static file inventory is missing %q", expected)
		}
	}
}

func TestTemplateMethodlessPageRoutesReadsNestedWebRouteInventories(t *testing.T) {
	contents := "## Web Routes\n" +
		"### Auth (`/server/auth/`)\n" +
		"| Path | Description |\n|------|-------------|\n" +
		"| /server/auth/login | Login form |\n" +
		"| `/server/auth/logout` | Logout (POST only; a GET answers 405) |\n" +
		"### Users (`/users/`)\n" +
		"| Path | Description |\n|------|-------------|\n" +
		"| `/users` | Current user's profile |\n"
	got := templateMethodlessPageRoutes(contents, "administration", nil, "")
	for _, expected := range []string{
		"GET /server/auth/login", "HEAD /server/auth/login",
		"GET /users", "HEAD /users",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("nested web route inventory is missing %q", expected)
		}
	}
	for _, unexpected := range []string{"GET /server/auth/logout", "HEAD /server/auth/logout"} {
		if _, ok := got[unexpected]; ok {
			t.Errorf("POST-only action was added as a page: %q", unexpected)
		}
	}
}

func TestTemplateMethodlessPageRoutesReadsServerFrontendRoutes(t *testing.T) {
	contents := "## /server/ Frontend Routes\n" +
		"| Route | Description |\n|-------|-------------|\n" +
		"| `/server/about` | About page (HTML) |\n" +
		"| `/server` | Redirect to `/server/about` (301) |\n" +
		"## Web Routes\n" +
		"| Path | Description |\n|------|-------------|\n" +
		"| `/server/not-an-inventory` | Descriptive overview row |\n"
	got := templateMethodlessPageRoutes(contents, "administration", nil, "")
	for _, expected := range []string{
		"GET /server/about", "HEAD /server/about",
		"GET /server", "HEAD /server",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("frontend route list is missing %q", expected)
		}
	}
	for _, unexpected := range []string{"GET /server/not-an-inventory", "HEAD /server/not-an-inventory"} {
		if _, ok := got[unexpected]; ok {
			t.Errorf("generic web routes overview added %q", unexpected)
		}
	}
}

func TestTemplateMethodlessPageRoutesReadsAIWebRoutes(t *testing.T) {
	contents, err := os.ReadFile("../../../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	got := templateMethodlessPageRoutes(string(contents), "administration", nil, "")
	for _, expected := range []string{
		"GET /", "HEAD /",
		"GET /server/auth/login", "HEAD /server/auth/login",
		"GET /users", "HEAD /users",
		"GET /server/administration/admins/invite", "HEAD /server/administration/admins/invite",
		"GET /server/administration/web/robots", "HEAD /server/administration/web/robots",
		"GET /server/administration/setup", "HEAD /server/administration/setup",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("AI.md methodless web route inventory is missing %q", expected)
		}
	}
	spec, err := os.ReadFile("../../../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	idea, err := os.ReadFile("../../../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	projectRoutes, err := pageRouteInventoriesForProject(string(contents), string(idea), "administration", enabledOptionalParts(string(spec)))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"GET /", "HEAD /", "GET /server/auth/login", "HEAD /server/auth/login"} {
		if _, ok := projectRoutes[expected]; !ok {
			t.Errorf("combined AI.md and IDEA.md inventory is missing %q", expected)
		}
	}
}

func TestTemplatePageRoutesExpandsNamedValuesAndFeatureConditions(t *testing.T) {
	contents := `
| Route | Method | Page | Description |
|-------|--------|------|-------------|
| ` + "`/server/{admin_path}/security/auth/{kind}`" + ` | GET | Providers | One kind (` + "`{kind}`" + ` is oidc, ldap or saml) |
| ` + "`/server/{admin_path}/security/auth/{kind}/{provider}`" + ` | GET | Provider | One provider (` + "`{kind}`" + ` as above: three rows) |
| ` + "`/server/{admin_path}/pages/{page}`" + ` | GET | Content | ` + "`{page}`" + ` is about, privacy, contact, help or terms |
| ` + "`/server/{admin_path}/billing`" + ` | GET | Billing | Plans and invoices (when billing is enabled) |
| ` + "`/server/{admin_path}/agents`" + ` | GET | Agents | Management only when the project has an agent component |
`
	got := templatePageRoutes(contents, "administration", nil, "## Business logic\nRegistry image features")
	for _, expected := range []string{
		"GET /server/administration/security/auth/oidc",
		"HEAD /server/administration/security/auth/oidc",
		"GET /server/administration/security/auth/ldap",
		"GET /server/administration/security/auth/saml",
		"GET /server/administration/security/auth/oidc/{}",
		"GET /server/administration/security/auth/ldap/{}",
		"GET /server/administration/security/auth/saml/{}",
		"GET /server/administration/pages/about",
		"GET /server/administration/pages/terms",
	} {
		if _, ok := got[expected]; !ok {
			t.Errorf("expanded page inventory is missing %q", expected)
		}
	}
	for _, unexpected := range []string{"GET /server/administration/billing", "GET /server/administration/agents"} {
		if _, ok := got[unexpected]; ok {
			t.Errorf("disabled optional feature added %q", unexpected)
		}
	}
}

func TestTemplatePageRoutesExpandsWebActionPageValues(t *testing.T) {
	contents := "| Web action | Form fields | Paired API route |\n" +
		"|------------|-------------|------------------|\n" +
		"| `POST /server/{admin_path}/pages/{page}/delete` | confirm; `{page}` is about, privacy, contact, help or terms | DELETE API |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
		expected := "POST /server/administration/pages/" + page + "/delete"
		if _, exists := got[expected]; !exists {
			t.Errorf("web action expansion is missing %q", expected)
		}
	}
}

func TestTemplatePageRoutesExpandsPageActionsWithoutInlineValueList(t *testing.T) {
	contents := "| Web action | Form fields | Paired API route |\n" +
		"|------------|-------------|------------------|\n" +
		"| `POST /server/{admin_path}/pages/{page}/delete` | confirm | DELETE API |\n" +
		"| `POST /server/{admin_path}/pages/{page}/preview` | content | POST API |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
		for _, action := range []string{"delete", "preview"} {
			expected := "POST /server/administration/pages/" + page + "/" + action
			if _, exists := got[expected]; !exists {
				t.Errorf("page action expansion is missing %q", expected)
			}
		}
	}
	if _, exists := got["POST /server/administration/pages/{}/delete"]; exists {
		t.Fatal("page delete route was left as a generic placeholder")
	}
}

func TestTemplatePageRoutesUsesRuntimeUserFeatureCondition(t *testing.T) {
	contents := "### Required Admin Pages\n" +
		"| Route | Method | Page | Description |\n|-------|--------|------|-------------|\n" +
		"| `/server/{admin_path}/users` | GET | Users | User account management (when multi-user is enabled) |\n\n" +
		"### Admin web actions\n" +
		"| Web action | Form fields | Paired API route |\n|------------|-------------|------------------|\n" +
		"| `POST /server/{admin_path}/users` | fields | POST API (when multi-user is enabled) |\n"
	enabled := templatePageRoutesForProject(contents, "administration", nil, "project_name: casreg", map[string]bool{"users.enabled": true})
	for _, expected := range []string{
		"GET /server/administration/users",
		"POST /server/administration/users",
	} {
		if _, exists := enabled[expected]; !exists {
			t.Errorf("enabled multi-user inventory is missing %q", expected)
		}
	}
	disabled := templatePageRoutesForProject(contents, "administration", nil, "project_name: casreg", map[string]bool{"users.enabled": false})
	if len(disabled) != 0 {
		t.Fatalf("disabled multi-user inventory = %#v, want no routes", disabled)
	}
}

func TestTemplatePageRoutesExpandsDomainSpecificPlaceholders(t *testing.T) {
	contents := "### Admin web actions\n" +
		"| Web action | Form fields | Paired API route |\n|------------|-------------|------------------|\n" +
		"| `POST /server/{admin_path}/security/locked-accounts/{kind}/{id}/unlock` | none | DELETE API |\n" +
		"### Compliance web actions\n" +
		"| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `/server/{admin_path}/compliance/breaches/{breach_id}/{action}` | POST | `{action}` is `investigate`, `contain`, `notify` or `resolve` |\n" +
		"| `/users/tokens/{token_id}/{action}` | POST | User token actions |\n"
	got := templatePageRoutes(contents, "administration", nil, "")
	for _, expected := range []string{
		"POST /server/administration/security/locked-accounts/{}/{}/unlock",
		"POST /server/administration/compliance/breaches/{}/investigate",
		"POST /server/administration/compliance/breaches/{}/contain",
		"POST /server/administration/compliance/breaches/{}/notify",
		"POST /server/administration/compliance/breaches/{}/resolve",
	} {
		if _, exists := got[expected]; !exists {
			t.Errorf("domain-specific expansion is missing %q", expected)
		}
	}
	for _, unexpected := range []string{
		"POST /server/administration/security/locked-accounts/oidc/{}/unlock",
		"POST /server/administration/security/locked-accounts/ldap/{}/unlock",
		"POST /server/administration/security/locked-accounts/saml/{}/unlock",
		"POST /server/administration/compliance/breaches/{}/{}",
		"POST /users/tokens/{}/contain",
		"POST /users/tokens/{}/investigate",
		"POST /users/tokens/{}/notify",
		"POST /users/tokens/{}/resolve",
	} {
		if _, exists := got[unexpected]; exists {
			t.Errorf("unexpanded or unrelated placeholder route was produced: %q", unexpected)
		}
	}
	if _, exists := got["POST /users/tokens/{}/{}"]; !exists {
		t.Fatal("generic token action route was not preserved")
	}
}

func TestPageRegistryInventoryExcludesActionsAndDownloads(t *testing.T) {
	routes := map[string]struct{}{
		"GET /server/about":                       {},
		"HEAD /server/about":                      {},
		"GET /server/preferences/sync/import":     {},
		"GET /server/admin/logs/type/download":    {},
		"GET /api/v1/server/saml/metadata":        {},
		"GET /server/admin/security/reports/{id}": {},
	}
	got := pageRegistryInventoriesForProject(routes)
	for _, expected := range []string{"GET /server/about", "GET /server/admin/security/reports/{}"} {
		if _, ok := got[expected]; !ok {
			t.Errorf("PageRegistry inventory is missing %q", expected)
		}
	}
	if len(got) != 2 {
		t.Fatalf("PageRegistry inventory = %#v, want two rendered pages", got)
	}
}
