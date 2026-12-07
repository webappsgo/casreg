package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminAuthenticationAcceptsClusterAPIKeyAfterCataloguedTokens(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:cluster-api-key-auth-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateClusterState(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "primary", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	clusterKey := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	if err := model.SetClusterAPIKeyHash(db, model.HashToken(clusterKey)); err != nil {
		t.Fatal(err)
	}
	apiToken := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "catalogued", TokenHash: model.HashToken(clusterKey), Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&apiToken).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	protected := AdminAuthenticate(cfg, db)(RequireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetServerAdminFromContext(r.Context()); got == nil || got.ID != admin.ID {
			t.Errorf("authenticated admin missing from context: %#v", got)
		}
		if IsClusterAPIKeyRequest(r.Context()) {
			t.Error("catalogued token was treated as the cluster key")
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	request.Header.Set("Authorization", "Bearer "+clusterKey)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("catalogued token status=%d", response.Code)
	}
	if err := db.Delete(&apiToken).Error; err != nil {
		t.Fatal(err)
	}
	protected = AdminAuthenticate(cfg, db)(RequireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsClusterAPIKeyRequest(r.Context()) {
			t.Error("cluster-key request actor was not identified")
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	response = httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("cluster key status=%d", response.Code)
	}
	request.Header.Set("Authorization", "Bearer invalid")
	response = httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid key status=%d", response.Code)
	}
}
