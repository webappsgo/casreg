package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func clusterAPIHarness(t *testing.T) (*gorm.DB, *config.Config, string, chi.Router) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.AuditLog{}, &model.AppSecret{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateClusterNodes(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", PasswordHash: "unused", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := "adm_cluster_nodes_api_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), Version: "1.2.3",
		Database:  config.DatabaseConfig{Type: "postgres", Host: "db.example.com", Port: 5432, Name: "casreg", User: "casreg", Password: "database-secret", SSLMode: "require"},
		Redis:     config.RedisConfig{Enabled: true},
		Scheduler: config.SchedulerConfig{ClusterMode: true, NodeID: "node1"},
		Server:    config.ServerConfig{AdminPath: "administration", FQDN: "node1.example.com"},
		Security:  config.SecurityConfig{EncryptionKey: "shared-encryption-key"},
	}
	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "server.yml"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	base := "/api/v1/server/administration/nodes"
	router.Get(base, AdminNodesAPI(cfg, db, "list"))
	router.Get(base+"/{node}", AdminNodesAPI(cfg, db, "detail"))
	router.Get(base+"/settings", AdminNodesAPI(cfg, db, "settings"))
	router.Patch(base+"/settings", AdminNodesAPI(cfg, db, "settings"))
	router.Post(base+"/tokens", AdminNodesAPI(cfg, db, "tokens"))
	router.Post(base+"/join", AdminNodesAPI(cfg, db, "join"))
	remover := &clusterRemovalTestApplier{}
	router.Post(base+"/leave", AdminNodesAPI(cfg, db, "leave", remover))
	return db, cfg, credential, router
}

func TestNodeIdentityPublicURLUsesConfiguredStartupResolver(t *testing.T) {
	t.Setenv("DOMAIN", "cluster.example.com")
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{FQDN: "reference-only.example.com", PublicOrigin: "https://cluster.example.com", BaseURL: "/registry"}}
	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "server.yml"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	identity := nodeIdentity(cfg)
	if identity.PublicURL != "https://cluster.example.com" {
		t.Fatalf("node public URL = %q, want configured HTTPS origin", identity.PublicURL)
	}
	if strings.Contains(identity.PublicURL, cfg.Server.FQDN) {
		t.Fatalf("reference-only server FQDN was used as the public URL: %q", identity.PublicURL)
	}
}

type clusterRemovalTestApplier struct {
	calls int
	err   error
}

func (applier *clusterRemovalTestApplier) RemoveClusterNode(*config.Config, *gorm.DB) error {
	applier.calls++
	return applier.err
}

func TestAdminNodesAPIRemovesOnlyThisNodeAndRecordsHeldSecretVersions(t *testing.T) {
	db, _, credential, router := clusterAPIHarness(t)
	now := time.Now().UTC()
	node := model.ClusterNode{
		ID: "node1", DisplayName: "Local", Hostname: "node1.example.com", PublicURL: "https://node1.example.com",
		Version: "1.2.3", Status: "healthy", JoinedAt: now,
		InstallationSecretVersion: 3, CookieSigningKeyVersion: 4, CSRFTokenSecretVersion: 5,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/leave", strings.NewReader(`{"confirm":"LEAVE"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"removed": true`) {
		t.Fatalf("leave status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.ClusterNode{}).Where("id = ?", node.ID).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("local cluster row remains: count=%d error=%v", count, err)
	}
	if err := db.Model(&model.AppSecretRevocation{}).Where("node_id = ?", node.ID).Count(&count).Error; err != nil || count != 3 {
		t.Fatalf("revocation rows=%d error=%v", count, err)
	}
	var audit model.AuditLog
	if err := db.Where("description = ? AND entity_name = ?", "cluster.node_removed", node.ID).First(&audit).Error; err != nil || audit.ActorKind != "server_admin" {
		t.Fatalf("removal audit=%+v error=%v", audit, err)
	}
}

func TestAdminNodesAPIRequiresExactLeaveConfirmation(t *testing.T) {
	db, _, credential, router := clusterAPIHarness(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/leave", strings.NewReader(`{"confirm":"leave"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "CONFIRMATION_REQUIRED") {
		t.Fatalf("invalid leave confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.ClusterNode{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("invalid confirmation changed cluster state: count=%d error=%v", count, err)
	}
}

func TestAdminNodesAPIIssuesBoundHashedOneUseToken(t *testing.T) {
	db, _, credential, router := clusterAPIHarness(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", strings.NewReader(`{"hostname":"Node2.Example.com","label":" second "}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("token create status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Token     string `json:"token"`
			Hostname  string `json:"hostname"`
			Label     string `json:"label"`
			ExpiresAt string `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload.Data.Token, "node_") || payload.Data.Hostname != "node2.example.com" || payload.Data.Label != "second" {
		t.Fatalf("token response data=%+v", payload.Data)
	}
	var saved model.ClusterJoinToken
	if err := db.Where("hostname = ?", "node2.example.com").First(&saved).Error; err != nil || saved.TokenHash == payload.Data.Token || saved.CreatedBy == "" || saved.CreatedOn != "node1" {
		t.Fatalf("persisted join token=%+v error=%v", saved, err)
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", strings.NewReader(`{"hostname":"node2.example.com"}`))
	duplicate.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, duplicate)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate token status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminNodesAPIRequiresClusterReadinessAndAuthenticatedAdmin(t *testing.T) {
	_, cfg, credential, router := clusterAPIHarness(t)
	cfg.Scheduler.ClusterMode = false
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", strings.NewReader(`{"hostname":"node2.example.com"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "cluster_not_ready") {
		t.Fatalf("not-ready token status=%d body=%s", response.Code, response.Body.String())
	}
	unauthenticated := httptest.NewRecorder()
	router.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d body=%s", unauthenticated.Code, unauthenticated.Body.String())
	}
}

func TestAdminNodesAPIIdentitySettingsAndPrivateFieldFiltering(t *testing.T) {
	db, cfg, credential, router := clusterAPIHarness(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(`{"id":"node-alpha","display_name":"Alpha Node"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || cfg.Scheduler.NodeID != "node-alpha" || !strings.Contains(response.Body.String(), `"display_name": "Alpha Node"`) {
		t.Fatalf("identity patch status=%d node_id=%q body=%s", response.Code, cfg.Scheduler.NodeID, response.Body.String())
	}
	now := time.Now().UTC()
	node := model.ClusterNode{
		ID: "remote-node", DisplayName: "Remote", Hostname: "remote.example.com", IPAddress: "10.0.0.2",
		PublicURL: "https://remote.example.com", Version: "1.2.3", CommitHash: "abcdef0", Status: "healthy",
		LastHeartbeat: &now, JoinedAt: now,
		SystemInfo: `{"system":{"cpu_percent":4.5,"memory_used_bytes":100,"memory_total_bytes":200,"disk_used_bytes":300,"disk_total_bytes":400},"database":{"status":"healthy","latency_ms":2},"tor":{"status":"enabled","onion_address":"example.onion"}}`,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "10.0.0.2") || !strings.Contains(response.Body.String(), `"public_url": "https://remote.example.com"`) {
		t.Fatalf("node list status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/remote-node", nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	for _, expected := range []string{`"cpu_percent": 4.5`, `"latency_ms": 2`, `"onion_address": "example.onion"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Errorf("node detail missing %q: status=%d body=%s", expected, response.Code, response.Body.String())
		}
	}
}

func TestAdminNodesJoinReturnsEncryptedBootstrapAndValidatesHTTPS(t *testing.T) {
	db, cfg, _, _ := clusterAPIHarness(t)
	_, token, err := model.CreateClusterJoinToken(db, "node2.example.com", "", 1, "node1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/join", strings.NewReader(`{"token":"`+token+`","version":"1.2.3","hostname":"NODE2.example.com"}`))
	request.TLS = &tls.ConnectionState{}
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	AdminNodesAPI(cfg, db, "join").ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"password_encrypted"`) || !strings.Contains(response.Body.String(), `"token_id"`) {
		t.Fatalf("bootstrap response status=%d body=%s", response.Code, response.Body.String())
	}
	var row model.ClusterJoinToken
	if err := db.First(&row, "token_hash = ?", model.HashToken(token)).Error; err != nil || row.UsedAt == nil || row.LockoutUntil == nil {
		t.Fatalf("bootstrap did not consume token atomically: row=%+v error=%v", row, err)
	}
	plain := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/join", strings.NewReader(`{}`))
	plainResponse := httptest.NewRecorder()
	AdminNodesAPI(cfg, db, "join").ServeHTTP(plainResponse, plain)
	if plainResponse.Code != http.StatusUpgradeRequired {
		t.Fatalf("unencrypted join status=%d body=%s", plainResponse.Code, plainResponse.Body.String())
	}
}

func TestAdminNodesJoinAcceptsClusterKeyWithoutConsumingJoinToken(t *testing.T) {
	db, _, _, router := clusterAPIHarness(t)
	key := strings.Repeat("k", 64)
	if err := model.SetClusterAPIKeyHash(db, model.HashToken(key)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/join", strings.NewReader(`{"version":"1.2.3","hostname":"node2.example.com"}`))
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"password_encrypted"`) || !strings.Contains(response.Body.String(), `"token_id": ""`) || strings.Contains(response.Body.String(), key) {
		t.Fatalf("automated bootstrap status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.ClusterJoinToken{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("automated join created or consumed one-use tokens: count=%d error=%v", count, err)
	}
}

func TestValidateClusterPublicURLRejectsNonPublicNamesAndAddresses(t *testing.T) {
	for _, value := range []string{"http://example.com", "https://localhost", "https://127.0.0.1", "https://example.com/path", "https://user@example.com"} {
		if err := validateClusterPublicURL(context.Background(), value); err == nil {
			t.Errorf("accepted unsafe public URL %q", value)
		}
	}
}
