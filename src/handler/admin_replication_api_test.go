package handler

import (
	"context"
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

func TestAdminReplicationRulesCRUDAndValidation(t *testing.T) {
	db, cfg := replicationAPITestDB(t)
	request := func(method, body, id string, authenticated bool) *httptest.ResponseRecorder {
		path := "/api/v1/server/administration/replication/rules"
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticated {
			request.Header.Set("Authorization", "Bearer "+cfg.Security.OperatorToken)
		}
		if id != "" {
			routeContext := chi.NewRouteContext()
			routeContext.URLParams.Add("id", id)
			request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		}
		response := httptest.NewRecorder()
		middleware.AdminAuthenticate(cfg, db)(http.HandlerFunc(AdminReplicationRulesAPI(db))).ServeHTTP(response, request)
		return response
	}
	if response := request(http.MethodGet, "", "", false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "", "", true); response.Code != http.StatusOK {
		t.Fatalf("empty list status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, `{"name":"bad","source":"file://bad","destination":"https://dest","trigger":"push"}`, "", true); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid create status=%d body=%s", response.Code, response.Body.String())
	}
	created := request(http.MethodPost, `{"name":"images","source":"local:source","destination":"https://registry.example.com","trigger":"push"}`, "", true)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"last_run_state": "never"`) {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var rule model.ReplicationRule
	if err := db.Where("name = ?", "images").First(&rule).Error; err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, id, body string
		status           int
	}{
		{method: http.MethodPatch, id: "bad", body: `{}`, status: http.StatusBadRequest},
		{method: http.MethodPatch, id: "999", body: `{}`, status: http.StatusNotFound},
		{method: http.MethodPatch, id: "1", body: `{`, status: http.StatusBadRequest},
		{method: http.MethodPatch, id: "1", body: `{"unknown":true}`, status: http.StatusBadRequest},
		{method: http.MethodPatch, id: "1", body: `{"name":"renamed","enabled":false}`, status: http.StatusOK},
		{method: http.MethodDelete, id: "bad", status: http.StatusBadRequest},
		{method: http.MethodDelete, id: "999", status: http.StatusNotFound},
		{method: http.MethodDelete, id: "1", status: http.StatusOK},
	} {
		response := request(test.method, test.body, test.id, true)
		if response.Code != test.status {
			t.Errorf("%s id=%s body=%q status=%d, want %d: %s", test.method, test.id, test.body, response.Code, test.status, response.Body.String())
		}
	}
	if response := request(http.MethodOptions, "", "", true); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPromoteGlobalImageCopiesPublicManifestAndRejectsDuplicate(t *testing.T) {
	db, cfg := replicationAPITestDB(t)
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.Manifest{}, &model.Tag{}, &model.Blob{}, &model.Layer{}); err != nil {
		t.Fatal(err)
	}
	sourceRegistry := model.Registry{Name: "community", ImageType: model.ImageTypeOCI, OwnerType: "user", OwnerID: 1, Visibility: model.VisibilityPublic, IsPublic: true}
	globalRegistry := model.Registry{Name: "library", ImageType: model.ImageTypeOCI, OwnerType: "system", IsGlobal: true, Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&sourceRegistry).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&globalRegistry).Error; err != nil {
		t.Fatal(err)
	}
	source := model.Repository{RegistryID: sourceRegistry.ID, Name: "alpine", Visibility: model.VisibilityPublic, IsPublic: true}
	manifest := model.Manifest{RepositoryID: source.ID, Digest: "sha256:source", SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json"}
	if err := db.Create(&source).Error; err != nil {
		t.Fatal(err)
	}
	manifest.RepositoryID = source.ID
	if err := db.Create(&manifest).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Tag{RepositoryID: source.ID, Name: "latest", ManifestID: manifest.ID}).Error; err != nil {
		t.Fatal(err)
	}
	store := &avatarMemoryStorage{files: map[string][]byte{}}
	call := func(authenticated bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/images/alpine-image/promote", strings.NewReader(`{"source":"community/alpine:latest"}`))
		if authenticated {
			request.Header.Set("Authorization", "Bearer "+cfg.Security.OperatorToken)
		}
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("image", "alpine-image")
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		response := httptest.NewRecorder()
		middleware.AdminAuthenticate(cfg, db)(http.HandlerFunc(PromoteGlobalImage(db, store))).ServeHTTP(response, request)
		return response
	}
	if response := call(false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated promotion status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(true); response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "sha256:source") {
		t.Fatalf("promotion status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(true); response.Code != http.StatusConflict {
		t.Fatalf("duplicate promotion status=%d body=%s", response.Code, response.Body.String())
	}
}

func replicationAPITestDB(t *testing.T) (*gorm.DB, *config.Config) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ReplicationRule{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdmin{Username: "primary", IsPrimary: true, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{OperatorToken: "adm_" + strings.Repeat("a", 32)}, Server: config.ServerConfig{AdminPath: "administration"}}
	return db, cfg
}
