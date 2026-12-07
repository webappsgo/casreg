package graphql

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gql "github.com/graphql-go/graphql"
	"github.com/webappsgo/casreg/src/common/theme"
)

type graphqlTestContextKey string

func TestCheckComplexityEnforcesQueryOperationAndLimits(t *testing.T) {
	deepQuery := "{ health { status"
	for range MaxDepth {
		deepQuery += " { project"
	}
	deepQuery += strings.Repeat(" }", MaxDepth+2)
	fieldQuery := "{ " + strings.TrimSpace(strings.Repeat("about { title } ", MaxFields+1)) + " }"
	tests := []struct {
		name    string
		query   string
		wantErr bool
	}{
		{name: "simple query", query: "{ about { title } }"},
		{name: "fragment selection", query: "query { ...Public } fragment Public on Query { about { title } }"},
		{name: "mutation is rejected", query: "mutation { about { title } }", wantErr: true},
		{name: "field limit", query: fieldQuery, wantErr: true},
		{name: "depth limit", query: deepQuery, wantErr: true},
		{name: "query byte limit", query: strings.Repeat(" ", MaxQueryBytes+1), wantErr: true},
		{name: "syntax error", query: "{ about { title }", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := CheckComplexity(test.query)
			if (err != nil) != test.wantErr {
				t.Fatalf("CheckComplexity() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestCheckComplexityAllowsBoundedNamedIntrospection(t *testing.T) {
	fields := strings.TrimSpace(strings.Repeat("name ", MaxFields+1))
	introspection := "query IntrospectionQuery { __schema { types { " + fields + " } } }"
	if _, err := CheckComplexity(introspection); err != nil {
		t.Fatalf("bounded GraphiQL introspection query rejected: %v", err)
	}
	ordinary := "query PublicQuery { __schema { types { " + fields + " } } }"
	if _, err := CheckComplexity(ordinary); err == nil {
		t.Fatal("ordinary query bypassed the selected field limit by using introspection fields")
	}
	oversized := "query IntrospectionQuery { __schema { types { " + strings.TrimSpace(strings.Repeat("name ", MaxIntrospectionFields+1)) + " } } }"
	if _, err := CheckComplexity(oversized); err == nil {
		t.Fatal("introspection query exceeded the introspection field limit")
	}
}

func TestSchemaResolversReceiveOnlyPublicDataAndNormalizeHealth(t *testing.T) {
	called := false
	schema, err := NewSchema(Resolvers{
		"health": func(ctx context.Context, _ map[string]any) (any, error) {
			called = true
			if ctx.Value(graphqlTestContextKey("credential")) != nil {
				t.Fatal("resolver context contains request credentials")
			}
			return map[string]any{
				"status": "healthy",
				"checks": map[string]string{"database_check": "healthy"},
				"stats":  map[string]int{"registered_users": 3},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestContext := context.WithValue(context.Background(), graphqlTestContextKey("credential"), "sensitive")
	result := gql.Do(gql.Params{Schema: schema, RequestString: "{ health { status checks { name status } stats { name value } } }", Context: requestContext})
	if len(result.Errors) != 0 {
		t.Fatalf("GraphQL errors = %v", result.Errors)
	}
	if !called {
		t.Fatal("health resolver was not called")
	}
	data := result.Data.(map[string]any)
	health := data["health"].(map[string]any)
	checks := health["checks"].([]any)
	stats := health["stats"].([]any)
	if len(checks) != 1 || checks[0].(map[string]any)["name"] != "database_check" {
		t.Fatalf("normalized checks = %#v", checks)
	}
	if len(stats) != 1 || stats[0].(map[string]any)["name"] != "registered_users" {
		t.Fatalf("normalized stats = %#v", stats)
	}
}

func TestSchemaPreservesRESTErrorExtensions(t *testing.T) {
	schema, err := NewSchema(Resolvers{
		"about": func(context.Context, map[string]any) (any, error) {
			return nil, APIError{Message: "The resource is unavailable.", Code: "NOT_FOUND", Status: 404}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := gql.Do(gql.Params{Schema: schema, RequestString: "{ about { title } }"})
	if len(result.Errors) != 1 {
		t.Fatalf("GraphQL errors = %#v, want one error", result.Errors)
	}
	if result.Errors[0].Extensions["code"] != "NOT_FOUND" || result.Errors[0].Extensions["status"] != 404 {
		t.Fatalf("GraphQL error extensions = %#v", result.Errors[0].Extensions)
	}
}

func TestSchemaNormalizesDiscoveryMapsToOrderedEntries(t *testing.T) {
	schema, err := NewSchema(Resolvers{
		"apiRoot": func(context.Context, map[string]any) (any, error) {
			return map[string]any{
				"name": "casreg", "version": "1.0.0",
				"api":            map[string]string{"current_version": "v1"},
				"urls":           []string{"https://registry.example.com"},
				"cli_versions":   map[string]string{"zeta": "2", "alpha": "1"},
				"agent_versions": map[string]string{},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := gql.Do(gql.Params{Schema: schema, RequestString: "{ apiRoot { name api { currentVersion } cliVersions { key value } } }"})
	if len(result.Errors) != 0 {
		t.Fatalf("GraphQL errors = %v", result.Errors)
	}
	root := result.Data.(map[string]any)["apiRoot"].(map[string]any)
	if root["name"] != "casreg" || root["api"].(map[string]any)["currentVersion"] != "v1" {
		t.Fatalf("normalized API root = %#v", root)
	}
	entries := root["cliVersions"].([]any)
	if len(entries) != 2 || entries[0].(map[string]any)["key"] != "alpha" || entries[1].(map[string]any)["key"] != "zeta" {
		t.Fatalf("ordered version entries = %#v", entries)
	}
}

func TestSchemaSnapshotContainsQueryOnlyPublicFields(t *testing.T) {
	for _, field := range []string{"type Query", "health: Health", "about: PublicPage", "apiV1UsersByUsername(username: String!)", "apiV1OrgsBySlug(slug: String!)", "apiV1SupportDocs(category: String, q: String, state: String): [SupportArticle!]!", "apiV1Search(architecture: String, os: String, page: Int, perPage: Int, q: String, type: String): [PublicImage!]!", "apiV1DiscoveryMostPulled(page: Int, perPage: Int): [PublicImage!]!", "apiV1RegistriesByRegistry(registry: String!): PublicRegistry"} {
		if !strings.Contains(SchemaSnapshot(), field) {
			t.Errorf("schema snapshot is missing %q", field)
		}
	}
	if strings.Contains(SchemaSnapshot(), "type Mutation") {
		t.Fatal("query-only schema snapshot contains a mutation root")
	}
	if strings.Contains(SchemaSnapshot(), "scalar JSON") || strings.Contains(SchemaSnapshot(), ": JSON") {
		t.Fatal("GraphQL schema contains an untyped JSON scalar")
	}
	if len(SchemaSnapshot()) == 0 {
		t.Fatal("schema snapshot is empty")
	}
}

func TestSchemaOmitsOrganizationFieldsWhenFeatureIsDisabled(t *testing.T) {
	schema, err := NewSchemaWithOrganizations(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	sdl, err := GenerateSchemaSDL(schema)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"apiV1OrgsBySlug(slug:", "apiV1OrgsBySlugMembers(slug:", "apiV1OrgsBySlugRegistries(slug:"} {
		if strings.Contains(sdl, field) {
			t.Errorf("disabled GraphQL schema still exposes %q", field)
		}
	}
}

func TestSchemaDescriptionsAreLocalizedAndSchemasDoNotShareTypes(t *testing.T) {
	english, err := NewSchemaForLanguage("en", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	french, err := NewSchemaForLanguage("fr", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	englishDescription := english.QueryType().Fields()["about"].Description
	frenchDescription := french.QueryType().Fields()["about"].Description
	if englishDescription == frenchDescription || !strings.Contains(frenchDescription, "champ") {
		t.Fatalf("localized field descriptions: English=%q French=%q", englishDescription, frenchDescription)
	}
	englishPage := english.Type("PublicPage").(*gql.Object)
	frenchPage := french.Type("PublicPage").(*gql.Object)
	if englishPage.Description() == frenchPage.Description() || !strings.Contains(frenchPage.Fields()["title"].Description, "champ") {
		t.Fatalf("localized type/field descriptions: English=%q French=%q", englishPage.Description(), frenchPage.Fields()["title"].Description)
	}
}

func TestSchemaSnapshotMatchesCodeGeneratedSDL(t *testing.T) {
	schema, err := NewSchema(nil)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := GenerateSchemaSDL(schema)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(filepath.Join("schema.graphql"))
	if err != nil {
		t.Fatal(err)
	}
	if string(snapshot) != generated {
		t.Fatal("committed GraphQL schema snapshot differs from generated SDL")
	}
}

func TestPublicContextRetainsCancellationButDropsValues(t *testing.T) {
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), graphqlTestContextKey("credential"), "sensitive"))
	defer cancel()
	ctx := PublicContext(parent)
	if ctx.Value(graphqlTestContextKey("credential")) != nil {
		t.Fatal("anonymous context exposed a parent value")
	}
	cancel()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("anonymous context did not preserve cancellation")
	}
	if ctx.Err() != context.Canceled {
		t.Fatalf("context error = %v, want canceled", ctx.Err())
	}
}

func TestGraphiQLThemeMapsFullPaletteForEachTheme(t *testing.T) {
	css := ThemeCSS()
	for _, selector := range []string{".theme-dark .graphiql-container", ".theme-light .graphiql-container", ".theme-auto .graphiql-container"} {
		if !strings.Contains(css, selector) {
			t.Errorf("theme stylesheet is missing %q", selector)
		}
	}
	for _, token := range []string{"--color-base", "--color-neutral", "--color-primary", "--color-secondary", "--color-tertiary", "--color-info", "--color-success", "--color-warning", "--color-error", "--editor-background", "--popover-border"} {
		if !strings.Contains(css, token) {
			t.Errorf("theme stylesheet is missing GraphiQL palette token %q", token)
		}
	}
	if !strings.Contains(css, graphiQLPalette(theme.ThemePaletteDark).primary) || !strings.Contains(css, graphiQLPalette(theme.ThemePaletteLight).primary) {
		t.Fatal("GraphiQL theme does not derive both primary colors from the shared palette")
	}
}
