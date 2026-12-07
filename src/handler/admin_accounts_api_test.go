package handler

import (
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
	"gorm.io/gorm"
)

func newAdminAccountsTestRouter(t *testing.T, endpoint func(*gorm.DB) http.HandlerFunc) (*gorm.DB, *chi.Mux, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.PartialSession{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	actor := model.ServerAdmin{Username: "primary", IsPrimary: true, IsActive: true}
	if err := db.Create(&actor).Error; err != nil {
		t.Fatal(err)
	}
	bearer := "adm_test_admin_accounts_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: actor.ID, Name: "test", TokenHash: model.HashToken(bearer), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Handle("/api/v1/server/administration/admins/{username}", endpoint(db))
	return db, router, bearer
}

func adminAccountsRequest(router http.Handler, bearer, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+bearer)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestAdminLifecycleDisablesAndRevokesCredentials(t *testing.T) {
	db, router, bearer := newAdminAccountsTestRouter(t, func(db *gorm.DB) http.HandlerFunc { return AdminLifecycleAPI(db, false) })
	admin := model.ServerAdmin{Username: "secondary", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken("session-token"), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "api", TokenHash: model.HashToken("api-token"), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	response := adminAccountsRequest(router, bearer, http.MethodPost, "/api/v1/server/administration/admins/secondary", `{"reason":"Compromised credentials confirmed"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"active_sessions_revoked": 1`) {
		t.Fatalf("disable status=%d body=%s", response.Code, response.Body.String())
	}
	if err := db.First(&admin, admin.ID).Error; err != nil || admin.IsActive {
		t.Fatalf("disabled admin=%+v error=%v", admin, err)
	}
	var sessions int64
	if err := db.Model(&model.AdminSession{}).Where("admin_id = ?", admin.ID).Count(&sessions).Error; err != nil || sessions != 0 {
		t.Fatalf("remaining sessions=%d error=%v", sessions, err)
	}
	var token model.ServerAdminAPIToken
	if err := db.Where("admin_id = ?", admin.ID).First(&token).Error; err != nil || token.IsActive || token.RevokedAt == nil {
		t.Fatalf("token not revoked: %+v error=%v", token, err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND entity_id = ?", "admin.disabled", admin.ID).First(&audit).Error; err != nil {
		t.Fatalf("disable audit missing: %v", err)
	}
}

func TestAdminLifecycleRejectsLastActiveAdminAndInvalidReason(t *testing.T) {
	db, router, bearer := newAdminAccountsTestRouter(t, func(db *gorm.DB) http.HandlerFunc { return AdminLifecycleAPI(db, false) })
	response := adminAccountsRequest(router, bearer, http.MethodPost, "/api/v1/server/administration/admins/primary", `{"reason":"No longer needed"}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("last-admin status=%d body=%s", response.Code, response.Body.String())
	}
	admin := model.ServerAdmin{Username: "secondary", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	response = adminAccountsRequest(router, bearer, http.MethodPost, "/api/v1/server/administration/admins/secondary", `{"reason":"short"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reason status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminDeleteRejectsPrimaryAndSoftDeletesNonPrimary(t *testing.T) {
	db, router, bearer := newAdminAccountsTestRouter(t, AdminDeleteAPI)
	response := adminAccountsRequest(router, bearer, http.MethodDelete, "/api/v1/server/administration/admins/primary", "")
	if response.Code != http.StatusConflict {
		t.Fatalf("primary delete status=%d body=%s", response.Code, response.Body.String())
	}
	admin := model.ServerAdmin{Username: "secondary", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	response = adminAccountsRequest(router, bearer, http.MethodDelete, "/api/v1/server/administration/admins/secondary", "")
	if response.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", response.Code, response.Body.String())
	}
	if err := db.First(&model.ServerAdmin{}, admin.ID).Error; err != gorm.ErrRecordNotFound {
		t.Fatalf("deleted admin still visible, error=%v", err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND entity_id = ?", "admin.deleted", admin.ID).First(&audit).Error; err != nil {
		t.Fatalf("delete audit missing: %v", err)
	}
}

func TestAdminCountAPIExposesOnlyCount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-count-api?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&[]model.ServerAdmin{{Username: "one"}, {Username: "two"}}).Error; err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	AdminCountAPI(db).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admins/count", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data": 2`) || strings.Contains(response.Body.String(), "one") {
		t.Fatalf("count response status=%d body=%s", response.Code, response.Body.String())
	}
}
