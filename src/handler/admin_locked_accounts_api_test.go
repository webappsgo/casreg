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

func TestAdminLockedAccountsListAndUnlock(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	actor := model.ServerAdmin{Username: "operator", PasswordHash: "unused", IsPrimary: true, IsActive: true}
	lockedUntil := time.Now().UTC().Add(time.Hour)
	user := model.User{Username: "private-user", Email: "private@example.test", PasswordHash: "hash", FailedLogins: 5, LockedUntil: &lockedUntil}
	adminUntil := lockedUntil.Add(time.Minute)
	lockedAdmin := model.ServerAdmin{Username: "private-admin", PasswordHash: "unused", IsActive: true, FailedLogins: 5, LockedUntil: &adminUntil}
	for _, record := range []any{&actor, &user, &lockedAdmin} {
		if err := db.Create(record).Error; err != nil {
			t.Fatal(err)
		}
	}
	credential := "adm_locked_accounts_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: actor.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Get("/api/v1/server/administration/security/locked-accounts", AdminLockedAccountsAPI(db))
	router.Delete("/api/v1/server/administration/security/locked-accounts/{kind}/{id}", AdminLockedAccountsAPI(db))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, req)
		return response
	}
	listed := request(http.MethodGet, "/api/v1/server/administration/security/locked-accounts")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"kind": "user"`) || !strings.Contains(listed.Body.String(), `"kind": "admin"`) || strings.Contains(listed.Body.String(), "private-user") || strings.Contains(listed.Body.String(), "private-admin") {
		t.Fatalf("locked account list status=%d body=%s", listed.Code, listed.Body.String())
	}
	removed := request(http.MethodDelete, "/api/v1/server/administration/security/locked-accounts/user/"+strconvUint(uint64(user.ID)))
	if removed.Code != http.StatusOK || !strings.Contains(removed.Body.String(), `"unlocked": true`) {
		t.Fatalf("unlock status=%d body=%s", removed.Code, removed.Body.String())
	}
	var saved model.User
	if err := db.First(&saved, user.ID).Error; err != nil || saved.LockedUntil != nil || saved.FailedLogins != 0 {
		t.Fatalf("user lockout state=%+v error=%v", saved, err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND entity_id = ?", "security.account_unlocked", user.ID).First(&audit).Error; err != nil {
		t.Fatalf("unlock audit missing: %v", err)
	}
}

func TestAdminLockedAccountsRejectsUnknownAndUnauthenticated(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Delete("/api/v1/server/administration/security/locked-accounts/{kind}/{id}", AdminLockedAccountsAPI(db))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	unauthorized := httptest.NewRecorder()
	protected.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/locked-accounts/user/1", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}
}
