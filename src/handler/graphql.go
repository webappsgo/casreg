package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	gql "github.com/graphql-go/graphql"
	"github.com/webappsgo/casreg/src/common/i18n"
	publicgraphql "github.com/webappsgo/casreg/src/graphql"
)

const graphqlBodyLimit = 1 << 20

type graphQLRequest struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables"`
}

// GraphQLAPI serves anonymous, read-only GraphQL requests.
func GraphQLAPI(schema gql.Schema) http.HandlerFunc {
	return GraphQLAPIWithSchemaFactory(func(string) (gql.Schema, error) { return schema, nil }, "en")
}

// GraphQLAPIWithSchemaFactory serves queries using a cached schema for the
// language selected by the standard query, cookie, and Accept-Language rules.
func GraphQLAPIWithSchemaFactory(factory func(string) (gql.Schema, error), defaultLanguage string) http.HandlerFunc {
	type schemaResult struct {
		schema gql.Schema
		err    error
	}
	var schemas sync.Map
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.TrimSpace(r.URL.Query().Get("query")) == "" {
			writeGraphQLUsage(w)
			return
		}
		request, status, code, message := readGraphQLRequest(w, r)
		if status != 0 {
			writeGraphQLError(w, status, code, message)
			return
		}
		if _, err := publicgraphql.CheckComplexity(request.Query); err != nil {
			code := "BAD_REQUEST"
			if publicgraphql.IsComplexityError(err) {
				code = "QUERY_COMPLEXITY_LIMIT"
			}
			writeGraphQLError(w, http.StatusBadRequest, code, err.Error())
			return
		}
		language := i18n.LangFromRequestWithDefault(r, defaultLanguage)
		cached, _ := schemas.Load(language)
		if cached == nil {
			built, err := factory(language)
			cached, _ = schemas.LoadOrStore(language, schemaResult{schema: built, err: err})
			if cached == nil {
				cached = schemaResult{schema: built, err: err}
			}
		}
		selected := cached.(schemaResult)
		if selected.err != nil {
			writeGraphQLError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "The GraphQL schema is unavailable.")
			return
		}
		result := gql.Do(gql.Params{
			Schema: selected.schema, RequestString: request.Query,
			OperationName: request.OperationName, VariableValues: request.Variables,
			Context: publicgraphql.PublicContext(r.Context()),
		})
		writeGraphQLResult(w, result)
	}
}

func writeGraphQLUsage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "This endpoint serves anonymous, read-only GraphQL queries. Add a query parameter or send a JSON POST request.\n")
}

func readGraphQLRequest(w http.ResponseWriter, r *http.Request) (graphQLRequest, int, string, string) {
	var request graphQLRequest
	switch r.Method {
	case http.MethodGet:
		query := strings.TrimSpace(r.URL.Query().Get("query"))
		if query == "" {
			return request, http.StatusBadRequest, "QUERY_REQUIRED", "Provide a GraphQL query using the query parameter."
		}
		request.Query = query
		request.OperationName = r.URL.Query().Get("operationName")
		if raw := r.URL.Query().Get("variables"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &request.Variables); err != nil {
				return request, http.StatusBadRequest, "INVALID_REQUEST", "GraphQL variables must be a JSON object."
			}
		}
		return request, 0, "", ""
	case http.MethodPost:
		if r.Body == nil {
			return request, http.StatusBadRequest, "INVALID_REQUEST", "A JSON GraphQL request body is required."
		}
		mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
		if mediaType != "application/json" {
			return request, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json."
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, graphqlBodyLimit))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				return request, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "The GraphQL request body exceeds the size limit."
			}
			return request, http.StatusBadRequest, "INVALID_REQUEST", "The GraphQL request body is invalid."
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return request, http.StatusBadRequest, "INVALID_REQUEST", "The GraphQL request body must contain one JSON object."
		}
		if strings.TrimSpace(request.Query) == "" {
			return request, http.StatusBadRequest, "QUERY_REQUIRED", "A GraphQL query is required."
		}
		return request, 0, "", ""
	default:
		w.Header().Set("Allow", "GET, POST")
		return request, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GraphQL supports GET and POST requests."
	}
}

func writeGraphQLResult(w http.ResponseWriter, result *gql.Result) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	response := map[string]any{"data": result.Data}
	if len(result.Errors) > 0 {
		errors := make([]map[string]any, 0, len(result.Errors))
		for _, graphError := range result.Errors {
			extensions := graphError.Extensions
			if len(extensions) == 0 {
				extensions = map[string]any{"code": "GRAPHQL_ERROR"}
			}
			item := map[string]any{"message": graphError.Message, "extensions": extensions}
			if len(graphError.Locations) > 0 {
				item["locations"] = graphError.Locations
			}
			if len(graphError.Path) > 0 {
				item["path"] = graphError.Path
			}
			errors = append(errors, item)
		}
		response["errors"] = errors
	}
	_ = json.NewEncoder(w).Encode(response)
}

func writeGraphQLError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data":   nil,
		"errors": []map[string]any{{"message": message, "extensions": map[string]string{"code": code}}},
	})
}

// GraphQLThemeCSSHandler serves the GraphiQL overrides under the static asset
// path referenced by the shared public page template.
func GraphQLThemeCSSHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, publicgraphql.ThemeCSS())
		}
	}
}

// GraphQLEndpointURL encodes a query for a direct query-only GET request.
func GraphQLEndpointURL(endpoint, query string) string {
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}
	return endpoint + separator + "query=" + url.QueryEscape(query)
}
