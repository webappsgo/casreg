package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/route"
)

func TestAPIOperationRegistryUsesVersionedRoutes(t *testing.T) {
	routes := route.NewRouteRegistry(nil)
	router := route.Wrap(routes, chi.NewRouter())
	router.Get("/api/v1", http.NotFound)
	router.Get("/api/v1/", http.NotFound)
	router.Get("/api/v1/registries/{name}", http.NotFound)
	router.Post("/api/v1/registries", http.NotFound)
	router.Get("/api/v1/server/mcp", http.NotFound)
	router.Get("/api/v2/registries", http.NotFound)

	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatalf("refresh registry: %v", err)
	}
	operations := registry.Operations()
	if len(operations) != 4 {
		t.Fatalf("operation count = %d, want 4", len(operations))
	}
	if got := len(registry.RouteDeclarations()); got != 11 {
		t.Fatalf("router API declaration count = %d, want 11 including implicit HEAD, unversioned, other-version, and transport routes", got)
	}
	if operations[0].ID == "" || operations[1].ID == "" || operations[0].ID[0] < 'a' || operations[0].ID[0] > 'z' {
		t.Fatalf("registry returned an invalid camelCase operation identifier: %+v", operations)
	}
	if _, ok := registry.Operation(operations[0].ID); !ok {
		t.Fatalf("operation lookup failed for %q", operations[0].ID)
	}
	document := registry.OpenAPI("casreg API", "1.0", "https://registry.example.com/api/v1")
	paths, ok := document["paths"].(map[string]map[string]any)
	if !ok || len(paths) != 4 {
		t.Fatalf("OpenAPI paths = %#v, want four versioned operations", document["paths"])
	}
	if _, ok := registry.Operation("getApiV1"); !ok {
		t.Fatal("versioned API root was not registered")
	}
	redirect := paths["/api/v1/"]["get"].(map[string]any)["responses"].(map[string]any)
	if _, ok := redirect["301"]; !ok {
		t.Fatalf("trailing-slash API root responses = %#v", redirect)
	}
}

func TestAPIOperationInputSchemaIncludesPathAndBody(t *testing.T) {
	schema := operationInputSchema(http.MethodPost, []string{"registry", "repository"}, []route.Parameter{{Name: "page", Type: "integer", Description: "Page number"}})
	properties := schema["properties"].(map[string]any)
	for _, field := range []string{"registry", "repository", "query", "body"} {
		if _, ok := properties[field]; !ok {
			t.Errorf("input schema is missing %q", field)
		}
	}
	query := properties["query"].(map[string]any)
	queryFields := query["properties"].(map[string]any)
	if queryFields["page"].(map[string]any)["type"] != "integer" {
		t.Fatalf("query parameter schema = %#v", queryFields)
	}
}

func TestOpenAPIUsesDeclaredQueryAndTypedResponseContract(t *testing.T) {
	type item struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	routes := route.NewRouteRegistry(nil)
	routes.Add(chi.NewRouter(), route.Route{Method: http.MethodGet, Path: "/api/v1/items", Kind: route.KindAPI, Handler: http.NotFoundHandler()})
	if !routes.SetAPIContract(http.MethodGet, "/api/v1/items", []item{}, route.Parameter{Name: "page", Type: "integer", Description: "Result page."}) {
		t.Fatal("route response contract was not attached")
	}
	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	paths := registry.OpenAPI("API", "1", "")["paths"].(map[string]map[string]any)
	operation := paths["/api/v1/items"]["get"].(map[string]any)
	parameters := operation["parameters"].([]map[string]any)
	if len(parameters) != 1 || parameters[0]["name"] != "page" || parameters[0]["in"] != "query" {
		t.Fatalf("OpenAPI query parameter = %#v", parameters)
	}
	responses := operation["responses"].(map[string]any)
	content := responses["200"].(map[string]any)["content"].(map[string]any)
	schema := content["application/json"].(map[string]any)["schema"].(map[string]any)
	data := schema["properties"].(map[string]any)["data"].(map[string]any)
	if data["type"] != "array" || data["items"].(map[string]any)["properties"].(map[string]any)["name"] == nil {
		t.Fatalf("typed API response schema = %#v", data)
	}
}

func TestTypedResponseSchemaFlattensEmbeddedModelsAndTypesHealthMaps(t *testing.T) {
	registrySchema := schemaForValue(model.Registry{})
	properties := registrySchema["properties"].(map[string]any)
	for _, field := range []string{"id", "created_at", "updated_at", "name", "owner_id"} {
		if _, ok := properties[field]; !ok {
			t.Errorf("registry schema is missing flattened field %q", field)
		}
	}
	if _, ok := properties["Base"]; ok {
		t.Fatal("registry schema exposed the embedded Base struct as a nested object")
	}
	healthSchema := schemaForValue(HealthDataContract{})
	healthProperties := healthSchema["properties"].(map[string]any)
	features := healthProperties["features"].(map[string]any)
	values := features["additionalProperties"].(map[string]any)
	if len(values["oneOf"].([]any)) != 3 {
		t.Fatalf("health feature value schema = %#v", values)
	}
}

func TestSearchAPIRejectsInvalidPublicQueryBeforeDatabaseAccess(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=valid&type=unknown", nil)
	(&PublicPages{}).SearchAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid search response status = %d", response.Code)
	}
}

func TestOpenAPISpecIsServedAsAnOpenAPIJSONDocument(t *testing.T) {
	routes := route.NewRouteRegistry(nil)
	router := route.Wrap(routes, chi.NewRouter())
	router.Get("/api/v1/registries", http.NotFound)
	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	OpenAPISpec(registry, "casreg API", "1.0", nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/vnd.oai.openapi+json; version=3.1; charset=utf-8" {
		t.Fatalf("OpenAPI response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document["openapi"] != "3.1.0" || document["data"] != nil {
		t.Fatalf("response is not a root OpenAPI document: %#v", document)
	}
}

func TestOpenAPISupersetCarriesMountConditionAndServedSpecFiltersIt(t *testing.T) {
	routes := route.NewRouteRegistry(map[string]bool{"feature.enabled": false})
	router := route.Wrap(routes, chi.NewRouter())
	routes.Add(router, route.Route{Method: http.MethodGet, Path: "/api/v1/optional", Kind: route.KindAPI, Summary: "Optional operation", MountedWhen: "feature.enabled", Handler: http.NotFoundHandler()})
	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	if len(registry.Operations()) != 0 || len(registry.SupersetOperations()) != 1 {
		t.Fatalf("active=%+v superset=%+v", registry.Operations(), registry.SupersetOperations())
	}
	superset := registry.OpenAPISuperset("casreg API", "1.0", "")
	paths := superset["paths"].(map[string]map[string]any)
	get := paths["/api/v1/optional"]["get"].(map[string]any)
	if get["x-mounted-when"] != "feature.enabled" {
		t.Fatalf("mount condition metadata = %#v", get["x-mounted-when"])
	}
	served := registry.OpenAPI("casreg API", "1.0", "")
	if len(served["paths"].(map[string]map[string]any)) != 0 {
		t.Fatalf("disabled operation appeared in served spec: %#v", served["paths"])
	}
}

func TestOpenAPIUsesDeclaredRequestAndResponseModels(t *testing.T) {
	type createRequest struct {
		Name string `json:"name"`
	}
	type createResponse struct {
		ID uint `json:"id"`
	}
	routes := route.NewRouteRegistry(nil)
	router := chi.NewRouter()
	routes.Add(router, route.Route{
		Method:   http.MethodPost,
		Path:     "/api/v1/widgets",
		Kind:     route.KindAPI,
		Auth:     "none",
		Request:  createRequest{},
		Response: createResponse{},
		Handler:  http.NotFoundHandler(),
	})
	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	operation, ok := registry.Operation("postApiV1Widgets")
	if !ok {
		t.Fatalf("declared operation was not registered: %+v", registry.Operations())
	}
	body := operation.InputSchema["properties"].(map[string]any)["body"].(map[string]any)
	if body["properties"].(map[string]any)["name"].(map[string]any)["type"] != "string" {
		t.Fatalf("request model was not reflected in MCP input schema: %#v", operation.InputSchema)
	}
	document := registry.OpenAPI("casreg API", "1.0", "")
	paths := document["paths"].(map[string]map[string]any)
	post := paths["/api/v1/widgets"]["post"].(map[string]any)
	if _, ok := post["security"].([]any); !ok {
		t.Fatalf("public operation did not override global bearer security: %#v", post["security"])
	}
	request := post["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if request["properties"].(map[string]any)["name"].(map[string]any)["type"] != "string" {
		t.Fatalf("OpenAPI request schema does not match declared model: %#v", request)
	}
	responses := post["responses"].(map[string]any)
	response := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	data := response["properties"].(map[string]any)["data"].(map[string]any)
	if data["properties"].(map[string]any)["id"].(map[string]any)["format"] != "int32" {
		t.Fatalf("OpenAPI response schema does not match declared model: %#v", response)
	}
}

func TestOperatorRoutesAreListedAndInternalRoutesAreExcludedFromOpenAPI(t *testing.T) {
	routes := route.NewRouteRegistry(nil, "control")
	router := route.Wrap(routes, chi.NewRouter())
	endpoint := http.NotFoundHandler()
	router.Get("/api/v1/server/control/users", http.NotFound)
	router.Get("/api/v1/server/healthz", http.NotFound)
	routes.Add(router, route.Route{Method: http.MethodGet, Path: "/api/v1/server/metrics", Kind: route.KindInternal, Handler: endpoint})
	registry := NewAPIOperationRegistry("v1")
	if err := registry.RefreshRegistry(routes); err != nil {
		t.Fatal(err)
	}
	if len(registry.Operations()) != 2 {
		t.Fatalf("operations=%+v", registry.Operations())
	}
	document := registry.OpenAPI("casreg API", "1.0", "")
	paths := document["paths"].(map[string]map[string]any)
	operatorPath, ok := paths["/api/v1/server/control/users"]
	if !ok {
		t.Fatal("operator-only route was omitted from OpenAPI")
	}
	if _, ok := operatorPath["get"].(map[string]any)["security"]; !ok {
		t.Fatal("operator-only route does not document bearer authentication")
	}
	operatorDeclared := false
	for _, declaration := range registry.RouteDeclarations() {
		if declaration.Path == "/api/v1/server/control/users" && declaration.Method == http.MethodGet {
			operatorDeclared = true
		}
	}
	if !operatorDeclared {
		t.Fatal("operator-only route is missing from the router route declarations")
	}
	if _, ok := paths["/api/v1/server/metrics"]; ok {
		t.Fatal("internal metrics route was listed in OpenAPI")
	}
	if _, ok := paths["/api/v1/server/healthz"]; !ok {
		t.Fatal("public health API route was omitted from OpenAPI")
	}
}
