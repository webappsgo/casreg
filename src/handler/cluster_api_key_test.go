package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const clusterAPIKeyTestPassword = "A cluster admin password 9!"

func clusterAPIKeyHarness(t *testing.T) (*gorm.DB, *config.Config, chi.Router, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.AuditLog{}, &model.TOTPSecret{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateClusterNodes(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(clusterAPIKeyTestPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := "adm_cluster_key_test"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration", APIVersion: "v1", BaseURL: "/", FQDN: "primary.example.com", PublicOrigin: "https://primary.example.com"}, Scheduler: config.SchedulerConfig{NodeID: "node1"}, Application: config.ApplicationConfig{Name: "Casreg"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Put("/api/v1/server/administration/nodes/api-key", ClusterAPIKeyAPI(db, "set"))
	router.Delete("/api/v1/server/administration/nodes/api-key", ClusterAPIKeyAPI(db, "remove"))
	router.Get("/api/v1/server/cluster/identity", ClusterIdentityAPI(cfg, db))
	return db, cfg, router, credential
}

func TestClusterAPIKeySetIdentityAndRemove(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	db, cfg, router, credential := clusterAPIKeyHarness(t)
	key := strings.Repeat("k", 64)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"key":"`+key+`","current_password":"`+clusterAPIKeyTestPassword+`","confirm":"SET CLUSTER API KEY","reason":"Automated join access approved"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), key) {
		t.Fatalf("cluster API key set status=%d body=%s", response.Code, response.Body.String())
	}
	stored, err := model.GetClusterAPIKeyHash(db)
	if err != nil || stored != model.HashToken(key) {
		t.Fatalf("stored hash=%q error=%v", stored, err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ?", "cluster.api_key_set").First(&audit).Error; err != nil || audit.ActorKind != "server_admin" || !strings.Contains(audit.Description, "reason: Automated join access approved") {
		t.Fatalf("cluster API key audit=%+v error=%v", audit, err)
	}

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated identity status=%d", unauthorized.Code)
	}
	identityRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	identityRequest.Header.Set("Authorization", "Bearer "+key)
	identityResponse := httptest.NewRecorder()
	router.ServeHTTP(identityResponse, identityRequest)
	if identityResponse.Code != http.StatusOK {
		t.Fatalf("identity status=%d body=%s", identityResponse.Code, identityResponse.Body.String())
	}
	var identity struct {
		Data struct {
			InstanceID string  `json:"instance_id"`
			NodeID     string  `json:"node_id"`
			ClusterID  *string `json:"cluster_id"`
			Role       string  `json:"role"`
			PrimaryURL string  `json:"primary_url"`
			JoinURL    string  `json:"join_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(identityResponse.Body.Bytes(), &identity); err != nil {
		t.Fatal(err)
	}
	if len(identity.Data.InstanceID) != 32 || identity.Data.NodeID != "node1" || identity.Data.Role != "standalone" || identity.Data.ClusterID != nil {
		t.Fatalf("unexpected standalone identity: %+v", identity.Data)
	}
	if _, err := model.GetOrCreateClusterIdentity(db, "Casreg"); err != nil {
		t.Fatal(err)
	}
	clusterRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	clusterRequest.Header.Set("Authorization", "Bearer "+key)
	clusterResponse := httptest.NewRecorder()
	router.ServeHTTP(clusterResponse, clusterRequest)
	if clusterResponse.Code != http.StatusOK || !strings.Contains(clusterResponse.Body.String(), `"role": "primary"`) || !strings.Contains(clusterResponse.Body.String(), `"join_url": "https://primary.example.com/api/v1/server/administration/nodes/join"`) {
		t.Fatalf("cluster identity status=%d body=%s cfg=%+v", clusterResponse.Code, clusterResponse.Body.String(), cfg.Server)
	}

	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"current_password":"`+clusterAPIKeyTestPassword+`","confirm":"REMOVE CLUSTER API KEY","reason":"Automation no longer needs access"}`))
	remove.Header.Set("Content-Type", "application/json")
	remove.Header.Set("Authorization", "Bearer "+credential)
	removeResponse := httptest.NewRecorder()
	router.ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusOK {
		t.Fatalf("cluster API key removal status=%d body=%s", removeResponse.Code, removeResponse.Body.String())
	}
	stored, err = model.GetClusterAPIKeyHash(db)
	if err != nil || stored != "" {
		t.Fatalf("cluster API key digest after removal=%q error=%v", stored, err)
	}
}

func TestClusterIdentityAllowsConfiguredFirstRunKeyWithoutPersistingIt(t *testing.T) {
	db, cfg, router, _ := clusterAPIKeyHarness(t)
	key := strings.Repeat("f", 64)
	cfg.FirstRun = true
	cfg.ClusterAPIKey = key
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), key) {
		t.Fatalf("first-run identity status=%d body=%s", response.Code, response.Body.String())
	}
	if stored, err := model.GetClusterAPIKeyHash(db); err != nil || stored != "" {
		t.Fatalf("identity lookup persisted a cluster key: hash=%q error=%v", stored, err)
	}
}

func TestClusterAPIKeySensitiveRequirements(t *testing.T) {
	db, _, router, credential := clusterAPIKeyHarness(t)
	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "fresh password required", body: `{"key":"` + strings.Repeat("k", 64) + `","current_password":"wrong password","confirm":"SET CLUSTER API KEY","reason":"Automated join access approved"}`, status: http.StatusUnauthorized},
		{name: "typed confirmation required", body: `{"key":"` + strings.Repeat("k", 64) + `","current_password":"` + clusterAPIKeyTestPassword + `","confirm":"SET API KEY","reason":"Automated join access approved"}`, status: http.StatusUnprocessableEntity},
		{name: "reason required", body: `{"key":"` + strings.Repeat("k", 64) + `","current_password":"` + clusterAPIKeyTestPassword + `","confirm":"SET CLUSTER API KEY","reason":"short"}`, status: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+credential)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			stored, err := model.GetClusterAPIKeyHash(db)
			if err != nil || stored != "" {
				t.Fatalf("failed sensitive operation changed key hash=%q error=%v", stored, err)
			}
		})
	}
}

func TestClusterAPIKeyRejectsInvalidFormat(t *testing.T) {
	_, _, router, credential := clusterAPIKeyHarness(t)
	for _, value := range []string{strings.Repeat("a", 63), strings.Repeat("a", 64) + " ", strings.Repeat("a", 513)} {
		request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"key":"`+value+`","current_password":"`+clusterAPIKeyTestPassword+`","confirm":"SET CLUSTER API KEY","reason":"Automated join access approved"}`))
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid key length=%d status=%d body=%s", len(value), response.Code, response.Body.String())
		}
	}
}
