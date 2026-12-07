package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Meta    map[string]any  `json:"_meta"`
}

type mcpIdentity struct {
	Kind   string
	ID     uint
	Scopes []string
	Agent  bool
}

// MCPHandler serves the same versioned REST operations as JSON-RPC tools.
func MCPHandler(cfg *config.Config, db *gorm.DB, router http.Handler, registry *APIOperationRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			mcpHTTPError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "MCP accepts POST requests only")
			return
		}
		if !mcpOriginAllowed(r, cfg, db) {
			mcpHTTPError(w, r, http.StatusForbidden, "FORBIDDEN", "The request origin is not allowed")
			return
		}
		identity, status := mcpAuthenticate(cfg, db, r)
		if status != http.StatusOK {
			w.Header().Set("WWW-Authenticate", "Bearer")
			mcpHTTPError(w, r, status, "UNAUTHORIZED", "Authentication required")
			return
		}
		if identity.Agent {
			mcpHTTPError(w, r, http.StatusForbidden, "FORBIDDEN", "Agent-scoped tokens cannot access MCP")
			return
		}
		limit := cfg.Server.MaxRequestSize
		if limit < 1 || limit > 1<<20 {
			limit = 1 << 20
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			mcpHTTPError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "The MCP request body is invalid or too large")
			return
		}
		var request mcpRequest
		if err := json.Unmarshal(body, &request); err != nil || request.JSONRPC != "2.0" || request.Method == "" {
			mcpHTTPError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid JSON-RPC 2.0 request is required")
			return
		}
		if request.Method == "initialize" || protocolVersion(request.Meta) != mcpProtocolVersion || r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion {
			mcpRPCError(w, r, http.StatusBadRequest, request.ID, -32021, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}})
			return
		}
		if len(request.ID) == 0 {
			mcpRPCError(w, r, http.StatusBadRequest, nil, -32600, "Invalid Request", nil)
			return
		}
		if r.Header.Get("Mcp-Method") == "" || r.Header.Get("Mcp-Method") != request.Method {
			mcpRPCError(w, r, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
			return
		}
		var params map[string]json.RawMessage
		if len(request.Params) > 0 && string(request.Params) != "null" {
			if err := json.Unmarshal(request.Params, &params); err != nil {
				mcpRPCError(w, r, http.StatusBadRequest, request.ID, -32602, "Invalid params", nil)
				return
			}
		}
		if request.Method == "tools/call" || request.Method == "resources/read" || request.Method == "prompts/get" {
			key := "name"
			if request.Method == "resources/read" {
				key = "uri"
			}
			var name string
			_ = json.Unmarshal(params[key], &name)
			if name == "" || decodeMCPName(r.Header.Get("Mcp-Name")) != name {
				mcpRPCError(w, r, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
				return
			}
		}
		switch request.Method {
		case "tools/list":
			mcpRPCResult(w, r, request.ID, map[string]any{"tools": mcpTools(registry, identity, cfg.Server.AdminPath)})
		case "tools/call":
			mcpToolCall(w, r, request.ID, params, db, router, registry, identity, cfg)
		default:
			mcpRPCError(w, r, http.StatusNotFound, request.ID, -32601, "Method not found", nil)
		}
	}
}

func mcpMethodName(params map[string]json.RawMessage) string {
	var name string
	_ = json.Unmarshal(params["name"], &name)
	return name
}

func mcpToolCall(w http.ResponseWriter, r *http.Request, id json.RawMessage, params map[string]json.RawMessage, db *gorm.DB, router http.Handler, registry *APIOperationRegistry, identity mcpIdentity, cfg *config.Config) {
	name := mcpMethodName(params)
	if name == "" || decodeMCPName(r.Header.Get("Mcp-Name")) != name {
		mcpRPCError(w, r, http.StatusBadRequest, id, -32020, "HeaderMismatch", nil)
		return
	}
	operation, ok := registry.Operation(name)
	if !ok || excludedFromMCP(operation.Path, cfg.Server.AdminPath) || !mcpOperationAllowed(operation, identity, cfg.Server.AdminPath) {
		mcpRPCError(w, r, http.StatusNotFound, id, -32601, "Tool not found", nil)
		return
	}
	var arguments map[string]json.RawMessage
	if err := json.Unmarshal(params["arguments"], &arguments); err != nil {
		mcpRPCError(w, r, http.StatusBadRequest, id, -32602, "Invalid params", nil)
		return
	}
	request, err := buildMCPToolRequest(r, operation, arguments)
	if err != nil {
		mcpRPCError(w, r, http.StatusBadRequest, id, -32602, "Invalid params", map[string]string{"message": err.Error()})
		return
	}
	auditID, err := createMCPAudit(db, request, identity)
	if err != nil {
		mcpRPCError(w, r, http.StatusInternalServerError, id, -32603, "Internal error", nil)
		return
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if err := updateMCPAudit(db, auditID, response.Code); err != nil {
		mcpRPCError(w, r, http.StatusInternalServerError, id, -32603, "Internal error", nil)
		return
	}
	resultText := strings.TrimSpace(response.Body.String())
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": resultText}}}
	if response.Code < 200 || response.Code >= 300 {
		result["isError"] = true
	}
	mcpRPCResult(w, r, id, result)
}

func buildMCPToolRequest(original *http.Request, operation APIOperation, arguments map[string]json.RawMessage) (*http.Request, error) {
	path := operation.Path
	for _, parameter := range operation.Parameters {
		var value string
		if err := json.Unmarshal(arguments[parameter], &value); err != nil || value == "" {
			return nil, fmt.Errorf("path parameter %q is required", parameter)
		}
		path = strings.ReplaceAll(path, "{"+parameter+"}", url.PathEscape(value))
	}
	query := url.Values{}
	if len(arguments["query"]) > 0 {
		var values map[string]json.RawMessage
		if err := json.Unmarshal(arguments["query"], &values); err != nil {
			return nil, errors.New("query must be an object of string values")
		}
		for key, raw := range values {
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, errors.New("query values must be strings")
			}
			query.Set(key, value)
		}
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var body io.Reader
	if len(arguments["body"]) > 0 && string(arguments["body"]) != "null" {
		if !json.Valid(arguments["body"]) || arguments["body"][0] != '{' {
			return nil, errors.New("body must be a JSON object")
		}
		body = bytes.NewReader(arguments["body"])
	}
	req, err := http.NewRequestWithContext(original.Context(), operation.Method, "http://mcp.local"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", original.Header.Get("Authorization"))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func mcpOperationAllowed(operation APIOperation, identity mcpIdentity, adminPath string) bool {
	if identity.Kind == "operator" {
		return true
	}
	if strings.Contains(operation.Path, "/server/"+adminPath) && identity.Kind != "owner" {
		return false
	}
	for _, scope := range identity.Scopes {
		if scope == model.ScopeGlobal {
			return true
		}
		if scope == model.ScopeRead || scope == model.ScopeAPIReadonly {
			if operation.Method == http.MethodGet || operation.Method == http.MethodHead {
				return true
			}
		}
		if scope == model.ScopeReadWrite && operation.Method != http.MethodDelete {
			return true
		}
		if scope == model.ScopeRegistryAdmin && strings.Contains(operation.Path, "/registr") || scope == model.ScopeOrgAdmin && strings.Contains(operation.Path, "/org") {
			return true
		}
		if scope == model.ScopeRegistryWrite && strings.Contains(operation.Path, "/registr") && operation.Method != http.MethodDelete && operation.Method != http.MethodGet || scope == model.ScopeOrgWrite && strings.Contains(operation.Path, "/org") && operation.Method != http.MethodDelete && operation.Method != http.MethodGet {
			return true
		}
		if scope == model.ScopeRegistryRead && strings.Contains(operation.Path, "/registr") && operation.Method == http.MethodGet || scope == model.ScopeOrgRead && strings.Contains(operation.Path, "/org") && operation.Method == http.MethodGet {
			return true
		}
	}
	return false
}

func mcpTools(registry *APIOperationRegistry, identity mcpIdentity, adminPath string) []map[string]any {
	var tools []map[string]any
	for _, operation := range registry.Operations() {
		if excludedFromMCP(operation.Path, adminPath) || !mcpOperationAllowed(operation, identity, adminPath) {
			continue
		}
		annotations := map[string]bool{"readOnlyHint": operation.Method == http.MethodGet}
		if operation.Method == http.MethodDelete {
			annotations["destructiveHint"] = true
			annotations["idempotentHint"] = true
		}
		if operation.Method == http.MethodPut {
			annotations["idempotentHint"] = true
		}
		if operation.Method == http.MethodPost || operation.Method == http.MethodPatch {
			annotations["readOnlyHint"] = false
		}
		tools = append(tools, map[string]any{"name": operation.ID, "description": operation.Description, "inputSchema": operation.InputSchema, "annotations": annotations})
	}
	if tools == nil {
		tools = []map[string]any{}
	}
	return tools
}

func excludedFromMCP(route, adminPath string) bool {
	for _, fragment := range []string{"/server/mcp", "/server/auth/", "/users/tokens", "/server/preferences", "/profile/token"} {
		if strings.Contains(route, fragment) {
			return true
		}
	}
	return adminPath != "" && strings.Contains(route, "/server/"+adminPath+"/security/tokens")
}

func mcpAuthenticate(cfg *config.Config, db *gorm.DB, request *http.Request) (mcpIdentity, int) {
	parts := strings.Fields(request.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return mcpIdentity{}, http.StatusUnauthorized
	}
	credential := parts[1]
	check := httptest.NewRecorder()
	checkRequest := httptest.NewRequest(http.MethodGet, "/api/"+cfg.Server.APIVersion+"/server/auth/check", nil)
	checkRequest.Header.Set("Authorization", "Bearer "+credential)
	TokenCheck(cfg, db).ServeHTTP(check, checkRequest)
	if check.Code != http.StatusOK {
		return mcpIdentity{}, http.StatusUnauthorized
	}
	var response struct {
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(check.Body.Bytes(), &response) != nil {
		return mcpIdentity{}, http.StatusUnauthorized
	}
	identity := mcpIdentity{Kind: response.Data["kind"], Agent: response.Data["scope"] == model.ScopeAgent}
	if identity.Kind == "operator" {
		return identity, http.StatusOK
	}
	hash := model.HashToken(credential)
	if identity.Kind == "owner" {
		var token model.ServerAdminAPIToken
		if err := db.Select("id", "admin_id", "scopes").Where("token_hash = ?", hash).First(&token).Error; err != nil {
			return mcpIdentity{}, http.StatusUnauthorized
		}
		identity.ID = token.AdminID
		identity.Scopes = commaScopes(token.Scopes)
		return identity, http.StatusOK
	}
	if identity.Kind == "user" {
		var token model.Token
		if err := db.Select("id", "user_id", "scopes").Where("token_hash = ?", hash).First(&token).Error; err != nil {
			return mcpIdentity{}, http.StatusUnauthorized
		}
		identity.ID = token.UserID
		identity.Scopes = token.GetScopesArray()
		return identity, http.StatusOK
	}
	return mcpIdentity{}, http.StatusUnauthorized
}

func commaScopes(value string) []string {
	if value == "" {
		return nil
	}
	var scopes []string
	for _, scope := range strings.Split(value, ",") {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

func protocolVersion(metadata map[string]any) string {
	if metadata == nil {
		return ""
	}
	value, _ := metadata["io.modelcontextprotocol/protocolVersion"].(string)
	return value
}

func decodeMCPName(value string) string {
	if strings.HasPrefix(value, "=?base64?") && strings.HasSuffix(value, "?=") {
		encoded := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			return string(decoded)
		}
	}
	return value
}

func mcpOriginAllowed(request *http.Request, cfg *config.Config, databases ...*gorm.DB) bool {
	value := strings.TrimSpace(request.Header.Get("Origin"))
	if value == "" {
		return true
	}
	origin, err := normalizeOrigin(value)
	if err != nil {
		return false
	}
	var db *gorm.DB
	if len(databases) > 0 {
		db = databases[0]
	}
	if middleware.IsOwnOrigin(request, cfg, db, value) {
		return true
	}
	origins, allowAll, _, disabled := config.CORSOrigins(cfg)
	if allowAll && !disabled {
		return false
	}
	for _, allowed := range origins {
		if normalized, err := normalizeOrigin(allowed); err == nil && origin == normalized {
			return true
		}
	}
	return false
}

func normalizeOrigin(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("invalid origin")
	}
	return strings.ToLower(parsed.Scheme + "://" + parsed.Host), nil
}

func mcpHTTPError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeError(w, r, status, code, message, nil)
}

func mcpRPCError(w http.ResponseWriter, r *http.Request, status int, id json.RawMessage, code int, message string, data any) {
	errorValue := map[string]any{"code": code, "message": message}
	if data != nil {
		errorValue["data"] = data
	}
	mcpWrite(w, status, map[string]any{"jsonrpc": "2.0", "id": jsonID(id), "error": errorValue})
}

func mcpRPCResult(w http.ResponseWriter, _ *http.Request, id json.RawMessage, result any) {
	mcpWrite(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": jsonID(id), "result": result})
}

func jsonID(value json.RawMessage) any {
	if len(value) == 0 {
		return nil
	}
	var id any
	if json.Unmarshal(value, &id) != nil {
		return nil
	}
	return id
}

func mcpWrite(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	data, err := json.Marshal(value)
	if err == nil {
		_, _ = w.Write(append(data, '\n'))
	}
}

func createMCPAudit(db *gorm.DB, request *http.Request, identity mcpIdentity) (uint, error) {
	if db == nil {
		return 0, errors.New("audit database is unavailable")
	}
	userID := uint(0)
	actorKind := "operator"
	switch identity.Kind {
	case "user":
		userID = identity.ID
		actorKind = "user"
	case "owner":
		actorKind = "admin"
	}
	audit := model.AuditLog{UserID: userID, ActorKind: actorKind, ActorID: identity.ID, Action: strings.ToLower(request.Method), EntityType: "api_operation", EntityName: request.URL.Path, Description: "API operation invoked through MCP", IPAddress: request.RemoteAddr, UserAgent: request.UserAgent(), Method: request.Method, Path: request.URL.Path, Source: "mcp", Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}
	if err := db.Create(&audit).Error; err != nil {
		return 0, err
	}
	return audit.ID, nil
}

func updateMCPAudit(db *gorm.DB, id uint, status int) error {
	if id == 0 {
		return errors.New("audit record is missing")
	}
	return db.Model(&model.AuditLog{}).Where("id = ?", id).Update("status_code", status).Error
}
