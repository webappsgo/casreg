package handler

import (
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/src/swagger"
)

// APIOperation describes a versioned API operation shared by generated docs and MCP.
type APIOperation struct {
	ID              string            `json:"operationId"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	Description     string            `json:"description"`
	InputSchema     map[string]any    `json:"inputSchema"`
	Parameters      []string          `json:"parameters,omitempty"`
	QueryParameters []route.Parameter `json:"queryParameters,omitempty"`
	MountedWhen     string            `json:"x-mounted-when,omitempty"`
	Auth            string            `json:"auth,omitempty"`
	Listed          bool              `json:"listed"`
	Internal        bool              `json:"internal,omitempty"`
	Request         any               `json:"-"`
	Response        any               `json:"-"`
	Primary         string            `json:"primary,omitempty"`
	Message         string            `json:"message,omitempty"`
	Binary          string            `json:"binary,omitempty"`
	Handler         http.Handler      `json:"-"`
}

type OpenAPISchemaProvider interface {
	OpenAPISchema() map[string]any
}

// APIOperationRegistry is derived from declared API routes.
type APIOperationRegistry struct {
	mu         sync.RWMutex
	apiVersion string
	operations []APIOperation
	superset   []APIOperation
	routes     []route.Route
}

// NewAPIOperationRegistry creates a registry for the configured API version.
func NewAPIOperationRegistry(apiVersion string) *APIOperationRegistry {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	return &APIOperationRegistry{apiVersion: apiVersion}
}

// RefreshRegistry builds API operations from the declarations used to mount routes.
func (r *APIOperationRegistry) RefreshRegistry(registry *route.RouteRegistry) error {
	if r == nil || registry == nil {
		return fmt.Errorf("API operation registry requires route declarations")
	}
	declarations := registry.Declarations()
	var operations, superset []APIOperation
	for _, declaration := range declarations {
		method := strings.ToUpper(declaration.Method)
		prefix := "/api/" + r.apiVersion + "/"
		root := strings.TrimSuffix(prefix, "/")
		if declaration.Kind != route.KindAPI || declaration.Path != root && !strings.HasPrefix(declaration.Path, prefix) || method == http.MethodHead || method == http.MethodOptions || method == "ALL" || strings.Contains(declaration.Path, "*") || excludedFromOpenAPI(declaration.Path) {
			continue
		}
		parameters := routeParameters(declaration.Path)
		description := declaration.Summary
		if description == "" {
			description = method + " " + declaration.Path
		}
		operationID := declaration.OperationID
		if operationID == "" {
			operationID = apiOperationID(method, declaration.Path)
		}
		inputSchema := operationInputSchema(method, parameters, declaration.QueryParameters)
		if requestSchema := schemaForValue(declaration.Request); requestSchema != nil {
			properties := inputSchema["properties"].(map[string]any)
			properties["body"] = requestSchema
		}
		operation := APIOperation{ID: operationID, Method: method, Path: declaration.Path, Description: description, InputSchema: inputSchema, Parameters: parameters, QueryParameters: append([]route.Parameter(nil), declaration.QueryParameters...), MountedWhen: declaration.MountedWhen, Auth: declaration.Auth, Listed: declaration.Listed, Internal: declaration.Internal, Request: declaration.Request, Response: declaration.Response, Primary: declaration.Primary, Message: declaration.Message, Binary: declaration.Binary, Handler: declaration.Handler}
		superset = append(superset, operation)
		if registry.IsMountedWhenEnabled(declaration.MountedWhen) {
			operations = append(operations, operation)
		}
	}
	sortOperations(operations)
	sortOperations(superset)
	if err := validateOperationIDs(operations); err != nil {
		return err
	}
	if err := validateOperationIDs(superset); err != nil {
		return err
	}
	r.mu.Lock()
	r.operations = operations
	r.superset = superset
	r.routes = declarations
	r.mu.Unlock()
	return nil
}

// RouteDeclarations returns a copy of all routes registered through the shared
// router registry, including routes intentionally omitted from OpenAPI.
func (r *APIOperationRegistry) RouteDeclarations() []route.Route {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]route.Route(nil), r.routes...)
}

func sortOperations(operations []APIOperation) {
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path == operations[j].Path {
			return operations[i].Method < operations[j].Method
		}
		return operations[i].Path < operations[j].Path
	})
}

func validateOperationIDs(operations []APIOperation) error {
	seen := make(map[string]APIOperation, len(operations))
	for _, operation := range operations {
		if previous, exists := seen[operation.ID]; exists {
			return fmt.Errorf("duplicate API operation identifier %q for %s %s and %s %s", operation.ID, previous.Method, previous.Path, operation.Method, operation.Path)
		}
		seen[operation.ID] = operation
	}
	return nil
}

// Operations returns a stable copy of the registered API operations.
func (r *APIOperationRegistry) Operations() []APIOperation {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]APIOperation(nil), r.operations...)
}

func (r *APIOperationRegistry) SupersetOperations() []APIOperation {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]APIOperation(nil), r.superset...)
}

// Operation returns one registered operation by its OpenAPI operationId.
func (r *APIOperationRegistry) Operation(name string) (APIOperation, bool) {
	for _, operation := range r.Operations() {
		if operation.ID == name {
			return operation, true
		}
	}
	return APIOperation{}, false
}

// OpenAPI returns a JSON OpenAPI document from the same route-derived registry.
func (r *APIOperationRegistry) OpenAPI(title, version, serverURL string) map[string]any {
	return openAPIDocument(r.Operations(), title, version, serverURL)
}

func (r *APIOperationRegistry) OpenAPISuperset(title, version, serverURL string) map[string]any {
	return openAPIDocument(r.SupersetOperations(), title, version, serverURL)
}

func openAPIDocument(operations []APIOperation, title, version, serverURL string) map[string]any {
	paths := make(map[string]map[string]any)
	for _, operation := range operations {
		if !operation.Listed || operation.Internal || excludedFromOpenAPI(operation.Path) {
			continue
		}
		pathItem := paths[operation.Path]
		if pathItem == nil {
			pathItem = make(map[string]any)
			paths[operation.Path] = pathItem
		}
		parameters := make([]map[string]any, 0, len(operation.Parameters))
		for _, name := range operation.Parameters {
			parameters = append(parameters, map[string]any{"name": name, "in": "path", "required": true, "schema": map[string]string{"type": "string"}})
		}
		for _, parameter := range operation.QueryParameters {
			schemaType := parameter.Type
			if schemaType == "" {
				schemaType = "string"
			}
			parameters = append(parameters, map[string]any{
				"name": parameter.Name, "in": "query", "required": parameter.Required,
				"description": parameter.Description, "schema": map[string]string{"type": schemaType},
			})
		}
		document := map[string]any{
			"operationId": operation.ID,
			"summary":     operation.Description,
			"description": operation.Description,
			"parameters":  parameters,
			"responses":   openAPIResponses(operation),
		}
		if operation.MountedWhen != "" {
			document["x-mounted-when"] = operation.MountedWhen
		}
		if operation.Request != nil || (operation.Method != http.MethodGet && operation.Method != http.MethodDelete) {
			schema := schemaForValue(operation.Request)
			if schema == nil {
				schema = map[string]any{"type": "object", "additionalProperties": true}
			}
			document["requestBody"] = map[string]any{"required": operation.Request != nil, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		}
		if operation.Auth == "none" {
			document["security"] = []any{}
		} else if operation.Auth != "" {
			document["security"] = []map[string][]string{{"bearerAuth": {}}}
		}
		if operation.Primary != "" {
			document["x-text-primary"] = operation.Primary
		}
		if operation.Message != "" {
			document["x-text-message"] = operation.Message
		}
		pathItem[strings.ToLower(operation.Method)] = document
	}
	document := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]string{"title": title, "version": version},
		"paths":   paths,
		"components": map[string]any{"securitySchemes": map[string]any{
			"bearerAuth": map[string]string{"type": "http", "scheme": "bearer"},
		}},
		"security": []map[string][]string{{"bearerAuth": {}}},
	}
	if serverURL != "" {
		document["servers"] = []map[string]string{{"url": serverURL}}
	}
	return document
}

func openAPIResponses(operation APIOperation) map[string]any {
	if strings.HasSuffix(operation.Path, "/") {
		return map[string]any{"301": map[string]any{
			"description": "Redirect to the path without a trailing slash",
			"headers":     map[string]any{"Location": map[string]any{"schema": map[string]string{"type": "string"}}},
		}}
	}
	content := map[string]any{}
	if operation.Binary != "" {
		content[operation.Binary] = map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}
	} else if schema := schemaForValue(operation.Response); schema != nil {
		content["application/json"] = map[string]any{"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ok":   map[string]any{"type": "boolean"},
				"data": schema,
			},
			"required": []string{"ok", "data"},
		}}
	} else {
		content["application/json"] = map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": true}}
	}
	return map[string]any{
		"200": map[string]any{"description": "Successful API response", "content": content},
		"400": map[string]any{"description": "The request is invalid"},
		"401": map[string]any{"description": "Authentication is required"},
	}
}

func schemaForValue(value any) map[string]any {
	if value == nil {
		return nil
	}
	if provider, ok := value.(OpenAPISchemaProvider); ok {
		return provider.OpenAPISchema()
	}
	typeOf := reflect.TypeOf(value)
	for typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf == reflect.TypeOf(time.Time{}) {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	switch typeOf.Kind() {
	case reflect.Struct:
		return schemaForStruct(typeOf)
	default:
		return schemaForType(typeOf)
	}
}

func schemaForStruct(typeOf reflect.Type) map[string]any {
	properties := make(map[string]any)
	required := make([]string, 0)
	for index := 0; index < typeOf.NumField(); index++ {
		field := typeOf.Field(index)
		if !field.IsExported() {
			continue
		}
		fieldType := field.Type
		for fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		if field.Anonymous && fieldType.Kind() == reflect.Struct {
			embedded := schemaForStruct(fieldType)
			for name, property := range embedded["properties"].(map[string]any) {
				properties[name] = property
			}
			if embeddedRequired, ok := embedded["required"].([]string); ok {
				required = append(required, embeddedRequired...)
			}
			continue
		}
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		properties[name] = schemaForType(field.Type)
		if !strings.Contains(options, "omitempty") && field.Type.Kind() != reflect.Pointer {
			required = append(required, name)
		}
	}
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func schemaForType(typeOf reflect.Type) map[string]any {
	if typeOf.Kind() != reflect.Pointer {
		if provider, ok := reflect.New(typeOf).Interface().(OpenAPISchemaProvider); ok {
			return provider.OpenAPISchema()
		}
	}
	for typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf == reflect.TypeOf(time.Time{}) {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	switch typeOf.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return map[string]any{"type": "integer", "format": "int32"}
	case reflect.Int64, reflect.Uint64:
		return map[string]any{"type": "integer", "format": "int64"}
	case reflect.Float32:
		return map[string]any{"type": "number", "format": "float"}
	case reflect.Float64:
		return map[string]any{"type": "number", "format": "double"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Slice, reflect.Array:
		if typeOf.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "format": "byte"}
		}
		return map[string]any{"type": "array", "items": schemaForType(typeOf.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": schemaForType(typeOf.Elem())}
	case reflect.Struct:
		return schemaForValue(reflect.New(typeOf).Elem().Interface())
	default:
		return map[string]any{}
	}
}

// OpenAPISpec serves the generated OpenAPI JSON document.
func OpenAPISpec(registry *APIOperationRegistry, title, version string, origin func(*http.Request) string) http.HandlerFunc {
	return OpenAPISupersetSpec(swagger.OpenAPISnapshot(), registry, origin)
}

// OpenAPISupersetSpec serves the committed snapshot after filtering operations
// that are not mounted in this router instance.
func OpenAPISupersetSpec(snapshot []byte, registry *APIOperationRegistry, origin func(*http.Request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var serverURL string
		if origin != nil {
			serverURL = origin(r)
		}
		operationIDs := make([]string, 0)
		for _, operation := range registry.Operations() {
			operationIDs = append(operationIDs, operation.ID)
		}
		document, err := swagger.FilterMountedOperations(snapshot, operationIDs, serverURL)
		if err != nil {
			http.Error(w, "OpenAPI document is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oai.openapi+json; version=3.1; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodHead {
			_, _ = w.Write(document)
		}
	}
}

// LLMSDiscovery serves endpoints generated from the same operation registry.
func LLMSDiscovery(pages *PublicPages, registry *APIOperationRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := pages.buildURL(r, "")
		var body strings.Builder
		fmt.Fprintf(&body, "# %s\n> %s\n\n", pages.applicationName(), pages.cfg.Application.Description)
		fmt.Fprintf(&body, "## API\nBase URL: %s/api/%s\nAuthentication: Bearer token for authenticated operations; public image reads do not require an account.\nMCP: %s/mcp (Streamable HTTP; same Bearer token as the API)\n\n", base, pages.cfg.Server.APIVersion, base)
		body.WriteString("## Endpoints\n")
		for _, operation := range registry.Operations() {
			if !operation.Listed || operation.Internal {
				continue
			}
			fmt.Fprintf(&body, "- %s %s - %s\n", operation.Method, operation.Path, operation.Description)
		}
		fmt.Fprintf(&body, "\n## Capabilities\n- Public OCI image discovery and pull\n- Incus image discovery and transfer when enabled\n- Organization and repository management through the versioned API\n- Supply-chain metadata and support workflows\n\n## Security\n%s\n", pages.buildURL(r, "/server/security"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body.String()))
		}
	}
}

func excludedFromOpenAPI(route string) bool {
	for _, fragment := range []string{"/server/mcp", "/server/swagger", "/server/graphql"} {
		if strings.Contains(route, fragment) {
			return true
		}
	}
	return false
}

func apiOperationID(method, path string) string {
	return route.OperationID(method, path)
}

func routeParameters(route string) []string {
	var parameters []string
	for _, part := range strings.Split(route, "/") {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parameters = append(parameters, strings.Trim(part, "{}"))
		}
	}
	return parameters
}

func operationInputSchema(method string, pathParameters []string, queryParameters []route.Parameter) map[string]any {
	properties := make(map[string]any, len(pathParameters)+2)
	required := append([]string(nil), pathParameters...)
	for _, parameter := range pathParameters {
		properties[parameter] = map[string]string{"type": "string"}
	}
	queryProperties := make(map[string]any, len(queryParameters))
	queryRequired := make([]string, 0, len(queryParameters))
	for _, parameter := range queryParameters {
		parameterType := parameter.Type
		if parameterType == "" {
			parameterType = "string"
		}
		queryProperties[parameter.Name] = map[string]any{"type": parameterType, "description": parameter.Description}
		if parameter.Required {
			queryRequired = append(queryRequired, parameter.Name)
		}
	}
	properties["query"] = map[string]any{"type": "object", "properties": queryProperties, "required": queryRequired, "additionalProperties": false}
	if method != http.MethodGet && method != http.MethodDelete {
		properties["body"] = map[string]any{"type": "object", "additionalProperties": true}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}
