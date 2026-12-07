package handler

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminStorageAPIReportsOwnerBreakdownAndReclaimableBlobs(t *testing.T) {
	cfg, db, admin, token := storageAPIFixture(t)
	user := model.User{Username: "storage-owner", Email: "storage-owner@example.test", PasswordHash: "unused"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "storage-org", DisplayName: "Storage Organization"}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	userRegistry := model.Registry{Name: "user-registry", OwnerType: "user", OwnerID: user.ID}
	orgRegistry := model.Registry{Name: "org-registry", OwnerType: "organization", OwnerID: organization.ID}
	if err := db.Create(&userRegistry).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&orgRegistry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: userRegistry.ID, Name: "images/app"}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	orgRepository := model.Repository{RegistryID: orgRegistry.ID, Name: "images/other"}
	if err := db.Create(&orgRepository).Error; err != nil {
		t.Fatal(err)
	}
	for _, blob := range []model.Blob{
		{RegistryID: userRegistry.ID, RepositoryID: repository.ID, Digest: "sha256:orphan", MediaType: "application/octet-stream", Size: 321, StoragePath: "internal/orphan", RefCount: 0},
		{RegistryID: orgRegistry.ID, RepositoryID: orgRepository.ID, Digest: "sha256:referenced", MediaType: "application/octet-stream", Size: 123, StoragePath: "internal/referenced", RefCount: 1},
	} {
		if err := db.Create(&blob).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.IncusImage{RegistryID: userRegistry.ID, Fingerprint: strings.Repeat("a", 64), MetadataSize: 40, RootFSSize: 60}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/server/administration/storage", AdminStorageAPI(db))
	page := middleware.AdminAuthenticate(cfg, db)(router)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/storage", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("storage GET status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data storageOverview `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.TotalBytes != 544 || envelope.Data.BlobCount != 2 || envelope.Data.ReclaimableBytes != 321 || envelope.Data.ReclaimableBlobs != 1 || len(envelope.Data.ByUser) != 1 || len(envelope.Data.ByOrganization) != 1 || len(envelope.Data.Reclaimable) != 1 {
		t.Fatalf("storage overview is incomplete: %+v", envelope.Data)
	}
	if envelope.Data.ByUser[0].OwnerName != user.Username || envelope.Data.ByOrganization[0].OwnerName != organization.DisplayName {
		t.Fatalf("owner breakdown was not resolved: users=%+v organizations=%+v", envelope.Data.ByUser, envelope.Data.ByOrganization)
	}
	if strings.Contains(response.Body.String(), "internal/orphan") || strings.Contains(response.Body.String(), "internal/referenced") || strings.Contains(response.Body.String(), admin.PasswordHash) {
		t.Fatalf("storage response exposed an internal field: %s", response.Body.String())
	}
}

func TestAdminStorageGarbageCollectionRequiresFreshAuthenticationAndQueues(t *testing.T) {
	cfg, db, _, token := storageAPIFixture(t)
	router := chi.NewRouter()
	router.Post("/api/v1/server/administration/storage/garbage-collections", AdminStorageGarbageCollectionAPI(db))
	page := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/storage/garbage-collections", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}
	if response := request(`{"current_password":"wrong-password","confirm":"GARBAGE COLLECT"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("bad reauthentication status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(`{"current_password":"correct horse battery staple!","confirm":"GARBAGE COLLECT","confirm_password":"different"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.StorageGarbageCollection{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("rejected requests created an operation: count=%d error=%v", count, err)
	}
	queued := request(`{"current_password":"correct horse battery staple!","confirm":"GARBAGE COLLECT"}`)
	if queued.Code != http.StatusAccepted || !strings.Contains(queued.Body.String(), `"status": "queued"`) {
		t.Fatalf("valid request was not queued: status=%d body=%s", queued.Code, queued.Body.String())
	}
	if err := db.Model(&model.StorageGarbageCollection{}).Where("status = ? AND requested_by = ?", "queued", 1).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("queued operation was not persisted: count=%d error=%v", count, err)
	}
	if err := db.Model(&model.AuditLog{}).Where("action = ?", "storage.garbage_collection_queued").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("queue action was not audited: count=%d error=%v", count, err)
	}
}

func TestAdminStoragePageRendersNoJavaScriptGCForm(t *testing.T) {
	cfg, db, admin, _ := storageAPIFixture(t)
	if _, err := parseAdminShellPage(storageTemplates(t), "server/template/page/admin_storage.tmpl"); err != nil {
		t.Fatalf("parse storage page template: %v", err)
	}
	token := testutil.Credential(t, "admin-session-")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/storage", AdminStoragePage(cfg, db, storageTemplates(t)))
	router.Post("/server/administration/storage", AdminStoragePage(cfg, db, storageTemplates(t)))
	page := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/storage", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	for _, expected := range []string{"Storage summary", "Blobs eligible for cleanup", `name="csrf_token"`, `name="current_password"`, `name="confirm"`, "GARBAGE COLLECT", `method="post"`, `/server/administration/storage`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("storage page status=%d missing %q: %s", response.Code, expected, response.Body.String())
		}
	}
}

func storageTemplates(t *testing.T) fs.FS {
	t.Helper()
	return server.Assets
}

func storageAPIFixture(t *testing.T) (*config.Config, *gorm.DB, model.ServerAdmin, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.User{}, &model.Organization{}, &model.Registry{}, &model.Repository{}, &model.Blob{}, &model.IncusImage{}, &model.StorageGarbageCollection{}, &model.AuditLog{}, &model.TOTPSecret{}, &model.TOTPRecoveryKey{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "storage-operator", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword("correct horse battery staple!"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_storage_")
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(token), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	return cfg, db, admin, token
}
