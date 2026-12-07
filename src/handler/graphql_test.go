package handler

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gql "github.com/graphql-go/graphql"
	"github.com/webappsgo/casreg/src/config"
	publicgraphql "github.com/webappsgo/casreg/src/graphql"
	"github.com/webappsgo/casreg/src/server"
)

func TestGraphQLAPIExecutesPublicQueriesAndRejectsMutation(t *testing.T) {
	schema, err := publicgraphql.NewSchema(publicgraphql.Resolvers{
		"about": func(_ context.Context, _ map[string]any) (any, error) { return map[string]any{"title": "Public"}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := GraphQLAPI(schema)

	request := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ about { title } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("query status = %d, want 200", response.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["data"] == nil || body["errors"] != nil {
		t.Fatalf("unexpected GraphQL response: %s", response.Body.String())
	}

	mutation := httptest.NewRequest(http.MethodGet, "/api/graphql?query=mutation%20%7B%20about%20%7B%20title%20%7D%20%7D", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, mutation)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "BAD_REQUEST") {
		t.Fatalf("mutation response = %d %s", response.Code, response.Body.String())
	}
}

func TestGraphQLAPIIncludesRESTErrorExtensions(t *testing.T) {
	schema, err := publicgraphql.NewSchema(publicgraphql.Resolvers{
		"about": func(context.Context, map[string]any) (any, error) {
			return nil, publicgraphql.APIError{Message: "The resource is unavailable.", Code: "NOT_FOUND", Status: http.StatusNotFound}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ about { title } }"}`))
	request.Header.Set("Content-Type", "application/json")
	GraphQLAPI(schema).ServeHTTP(response, request)
	var body struct {
		Errors []struct {
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(body.Errors) != 1 || body.Errors[0].Extensions["code"] != "NOT_FOUND" || body.Errors[0].Extensions["status"] != float64(http.StatusNotFound) {
		t.Fatalf("GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestGraphQLAPISelectsAndCachesSchemaByRequestLanguage(t *testing.T) {
	var languages []string
	handler := GraphQLAPIWithSchemaFactory(func(language string) (gql.Schema, error) {
		languages = append(languages, language)
		return publicgraphql.NewSchemaForLanguage(language, nil, true)
	}, "en")
	for _, target := range []string{"/api/graphql?query=%7Babout%7Btitle%7D%7D&lang=fr", "/api/graphql?query=%7Babout%7Btitle%7D%7D&lang=fr"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GraphQL %s response = %d %s", target, response.Code, response.Body.String())
		}
	}
	if len(languages) != 1 || languages[0] != "fr" {
		t.Fatalf("schema factory languages = %v, want one cached French schema", languages)
	}
}

func TestGraphQLAPIRequiresGETQueryAndBoundsBody(t *testing.T) {
	schema, err := publicgraphql.NewSchema(publicgraphql.Resolvers{})
	if err != nil {
		t.Fatal(err)
	}
	handler := GraphQLAPI(schema)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/graphql", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "read-only GraphQL queries") {
		t.Fatalf("missing query response = %d %s", response.Code, response.Body.String())
	}

	body := `{"query":"` + strings.Repeat("x", publicgraphql.MaxQueryBytes) + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized request status = %d, want 400", response.Code)
	}
	oversized := `{"query":"` + strings.Repeat("x", graphqlBodyLimit) + `"}`
	request = httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(oversized))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), "REQUEST_TOO_LARGE") {
		t.Fatalf("body size limit response = %d %s", response.Code, response.Body.String())
	}
}

func TestGraphiQLPageUsesThemeTokensAndExternalAssets(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response := httptest.NewRecorder()
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Example"}}
	NewPublicPages(cfg, nil, server.Assets).GraphQLExplorer("/api/graphql").ServeHTTP(response, request)
	body := response.Body.String()
	for _, fragment := range []string{`class="theme-light"`, `/static/css/graphql-theme.css`, `/static/js/app.js`, `href="/api/graphql"`, `class="site-header"`, `class="site-footer"`} {
		if !strings.Contains(body, fragment) {
			t.Errorf("GraphiQL page is missing %q", fragment)
		}
	}
	if strings.Contains(body, `<script>`) || strings.Contains(body, ` style=`) {
		t.Fatal("GraphiQL page contains inline executable code or styles")
	}
	appJS, err := fs.ReadFile(server.Assets, "server/static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range []string{"vendor/react/react.production.min.js", "vendor/react-dom/react-dom.production.min.js", "vendor/graphiql/graphiql.min.js", "js/docs-graphiql.js"} {
		if !strings.Contains(string(appJS), asset) {
			t.Errorf("shared script loader does not load %q", asset)
		}
	}
}

func TestGraphQLTextFallbackSubmitsToBaseURLPrefixedEndpoint(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/registry"}}
	response := httptest.NewRecorder()
	NewPublicPages(cfg, nil, server.Assets).GraphQLExplorer("/api/graphql").ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/registry/server/docs/graphql?text=1", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `action="/registry/api/graphql"`) || strings.Contains(body, "graphiql.min.js") {
		t.Fatalf("GraphQL text fallback = %d %s", response.Code, body)
	}
}
