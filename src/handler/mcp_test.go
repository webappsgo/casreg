package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestMCPOriginValidation(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/prefix", PublicOrigin: "https://registry.example.com"}}
	cases := []struct {
		name   string
		host   string
		origin string
		allow  string
		want   bool
	}{
		{name: "no origin for non-browser client", host: "registry.example.com", want: true},
		{name: "configured origin", host: "evil.example.com", origin: "https://registry.example.com", want: true},
		{name: "evil host and matching origin are rejected", host: "evil.example.com", origin: "http://evil.example.com", want: false},
		{name: "explicit allowed origin", host: "registry.example.com", origin: "https://client.example.com", allow: "https://client.example.com", want: true},
		{name: "wildcard does not authorize", host: "registry.example.com", origin: "https://client.example.com", allow: "*", want: false},
		{name: "untrusted origin", host: "registry.example.com", origin: "https://attacker.example.com", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "http://"+tc.host+"/mcp", nil)
			if tc.origin != "" {
				request.Header.Set("Origin", tc.origin)
			}
			local := *cfg
			local.Server.WebCORS = tc.allow
			if got := mcpOriginAllowed(request, &local); got != tc.want {
				t.Fatalf("mcpOriginAllowed() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestMCPNeverExposesAdminProfileTokenOperations(t *testing.T) {
	registry := NewAPIOperationRegistry("v1")
	registry.operations = []APIOperation{
		{ID: "GetAdminProfileToken", Method: "GET", Path: "/api/v1/server/administration/{username}/profile/token"},
		{ID: "PostAdminProfileToken", Method: "POST", Path: "/api/v1/server/administration/{username}/profile/token"},
	}
	if tools := mcpTools(registry, mcpIdentity{Kind: "operator", Scopes: []string{"global"}}, "administration"); len(tools) != 0 {
		t.Fatalf("profile token operations exposed through MCP: %#v", tools)
	}
}

func TestMCPHelpAPIAndPageExposeTheReadScopedToolInventory(t *testing.T) {
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", PublicOrigin: "https://registry.example.com"}}
	registry := NewAPIOperationRegistry("v1")
	registry.operations = []APIOperation{
		{ID: "SearchImages", Method: http.MethodGet, Path: "/api/v1/images/search", Description: "Search public images"},
		{ID: "CreateRegistry", Method: http.MethodPost, Path: "/api/v1/registries"},
		{ID: "AdminDelete", Method: http.MethodDelete, Path: "/api/v1/server/administration/security/tokens/{id}"},
	}
	pages := NewPublicPages(cfg, nil, server.Assets)

	api := httptest.NewRecorder()
	MCPHelpAPI(pages, cfg, registry).ServeHTTP(api, httptest.NewRequest(http.MethodGet, "https://registry.example.com/api/v1/server/mcp/help", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"url": "https://registry.example.com/api/v1/server/mcp"`) || !strings.Contains(api.Body.String(), `"name": "SearchImages"`) || !strings.Contains(api.Body.String(), `"scheme": "Bearer"`) {
		t.Fatalf("MCP help API status=%d body=%s", api.Code, api.Body.String())
	}
	if strings.Contains(api.Body.String(), "AdminDelete") {
		t.Fatalf("MCP help exposed a privileged tool: %s", api.Body.String())
	}
	page := httptest.NewRecorder()
	MCPHelpPage(pages, cfg, registry).ServeHTTP(page, httptest.NewRequest(http.MethodGet, "https://registry.example.com/server/help/mcp", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Connect an assistant") || !strings.Contains(page.Body.String(), "SearchImages") || !strings.Contains(page.Body.String(), "https://registry.example.com/api/v1/server/mcp") {
		t.Fatalf("MCP help page status=%d body=%s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), "AdminDelete") {
		t.Fatalf("MCP help page exposed a privileged tool: %s", page.Body.String())
	}
}

func TestMCPHandlerRejectsMalformedAndMismatchedRequests(t *testing.T) {
	cfg := mcpTestConfig(t)
	handler := MCPHandler(cfg, nil, http.NotFoundHandler(), NewAPIOperationRegistry("v1"))
	cases := []struct {
		name       string
		method     string
		body       string
		protocol   string
		mcpMethod  string
		wantStatus int
		wantBody   string
	}{
		{name: "method must be post", method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed, wantBody: "METHOD_NOT_ALLOWED"},
		{name: "authentication required", method: http.MethodPost, body: "{}", wantStatus: http.StatusUnauthorized, wantBody: "UNAUTHORIZED"},
		{name: "invalid json", method: http.MethodPost, body: "{", wantStatus: http.StatusBadRequest, wantBody: "INVALID_REQUEST"},
		{name: "unsupported protocol", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"old"}}`, protocol: "old", mcpMethod: "tools/list", wantStatus: http.StatusBadRequest, wantBody: "Unsupported protocol version"},
		{name: "notification rejected before routing headers", method: http.MethodPost, body: `{"jsonrpc":"2.0","method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, protocol: mcpProtocolVersion, wantStatus: http.StatusBadRequest, wantBody: "-32600"},
		{name: "notification protocol validation precedes rejection", method: http.MethodPost, body: `{"jsonrpc":"2.0","method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, wantStatus: http.StatusBadRequest, wantBody: "Unsupported protocol version"},
		{name: "method header mismatch", method: http.MethodPost, body: mcpRequestJSON("tools/list", nil), protocol: mcpProtocolVersion, mcpMethod: "tools/call", wantStatus: http.StatusBadRequest, wantBody: "HeaderMismatch"},
		{name: "invalid params shape", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[],"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, protocol: mcpProtocolVersion, mcpMethod: "tools/list", wantStatus: http.StatusBadRequest, wantBody: "Invalid params"},
		{name: "oversized body", method: http.MethodPost, body: strings.Repeat("x", 257), wantStatus: http.StatusBadRequest, wantBody: "INVALID_REQUEST"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(testCase.method, "/api/v1/server/mcp", strings.NewReader(testCase.body))
			if testCase.method == http.MethodPost && testCase.name != "authentication required" {
				request.Header.Set("Authorization", "Bearer "+cfg.Security.OperatorToken)
			}
			if testCase.protocol != "" {
				request.Header.Set("MCP-Protocol-Version", testCase.protocol)
			}
			if testCase.mcpMethod != "" {
				request.Header.Set("Mcp-Method", testCase.mcpMethod)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != testCase.wantStatus || !strings.Contains(response.Body.String(), testCase.wantBody) {
				t.Fatalf("response status=%d body=%s; want status %d containing %q", response.Code, response.Body.String(), testCase.wantStatus, testCase.wantBody)
			}
		})
	}
}

func TestMCPHandlerCallsAllowedToolAndAuditsOutcome(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:mcp-tool-call-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg := mcpTestConfig(t)
	registry := NewAPIOperationRegistry("v1")
	registry.operations = []APIOperation{{ID: "GetItem", Method: http.MethodGet, Path: "/api/v1/items/{id}", Parameters: []string{"id"}}}
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items/item-1" || r.URL.Query().Get("view") != "full" {
			t.Errorf("tool request path/query = %q?%s", r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer "+cfg.Security.OperatorToken || r.Header.Get("Accept") != "application/json" {
			t.Errorf("tool request headers = %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"item-1"}`))
	})
	handler := MCPHandler(cfg, db, router, registry)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"GetItem","arguments":{"id":"item-1","query":{"view":"full"}}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	request.Header.Set("Authorization", "Bearer "+cfg.Security.OperatorToken)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "GetItem")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var rpcResponse struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rpcResponse); err != nil {
		t.Fatalf("decode MCP response: %v; body=%s", err, response.Body.String())
	}
	if response.Code != http.StatusOK || len(rpcResponse.Result.Content) != 1 || rpcResponse.Result.Content[0].Text != `{"id":"item-1"}` {
		t.Fatalf("MCP tool call status=%d body=%s", response.Code, response.Body.String())
	}
	var audit model.AuditLog
	if err := db.Where("source = ? AND path = ?", "mcp", "/api/v1/items/item-1").First(&audit).Error; err != nil {
		t.Fatalf("MCP audit record missing: %v", err)
	}
	if audit.StatusCode != http.StatusOK || audit.Action != "get" {
		t.Fatalf("MCP audit result = %+v", audit)
	}
}

func TestMCPToolRequestValidation(t *testing.T) {
	original := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	operation := APIOperation{Method: http.MethodPost, Path: "/api/v1/items/{id}", Parameters: []string{"id"}}
	tests := []struct {
		name      string
		arguments string
		wantError string
	}{
		{name: "path value required", arguments: `{}`, wantError: "path parameter"},
		{name: "query must be object", arguments: `{"id":"x","query":[]}`, wantError: "query must be an object"},
		{name: "query values must be strings", arguments: `{"id":"x","query":{"limit":1}}`, wantError: "query values must be strings"},
		{name: "body must be object", arguments: `{"id":"x","body":[]}`, wantError: "body must be a JSON object"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var args map[string]json.RawMessage
			if err := json.Unmarshal([]byte(testCase.arguments), &args); err != nil {
				t.Fatal(err)
			}
			if _, err := buildMCPToolRequest(original, operation, args); err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("buildMCPToolRequest() error = %v, want containing %q", err, testCase.wantError)
			}
		})
	}
}

func mcpTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{Security: config.SecurityConfig{OperatorToken: testutil.Credential(t, "adm_")}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", MaxRequestSize: 256}}
}

func mcpRequestJSON(method string, params any) string {
	payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "_meta": map[string]string{"io.modelcontextprotocol/protocolVersion": mcpProtocolVersion}}
	if params != nil {
		payload["params"] = params
	}
	data, _ := json.Marshal(payload)
	return string(data)
}
