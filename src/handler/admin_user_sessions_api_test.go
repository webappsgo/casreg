package handler

import (
	"encoding/json"
	"fmt"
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

func adminUserSessionsTestRouter(t *testing.T) (*chi.Mux, *gorm.DB, model.ServerAdmin, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "alice", PasswordHash: "unused", IsActive: true, IsPrimary: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	apiToken := "adm_test-session-api-token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(apiToken), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	adminAuth := middleware.AdminAuthenticate(cfg, db)
	router.With(adminAuth).Get("/api/v1/server/administration/{username}/profile/security/sessions", AdminUserSessionsAPI(db, false))
	router.With(adminAuth).Delete("/api/v1/server/administration/{username}/profile/security/sessions/{id}", AdminUserSessionsAPI(db, true))
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return router, db, admin, apiToken
}

func adminUserSessionsRequest(router http.Handler, method, path, bearer, cookie string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	request.Header.Set("Authorization", "Bearer "+bearer)
	if cookie != "" {
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: cookie})
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestAdminUserSessionsAPIListsOnlyOwnedActiveSessions(t *testing.T) {
	router, db, admin, apiToken := adminUserSessionsTestRouter(t)
	now := time.Now().UTC()
	currentToken, otherToken := "admin-current-cookie", "admin-other-cookie"
	sessions := []model.AdminSession{
		{AdminID: admin.ID, TokenHash: model.HashSessionToken(currentToken), Source: "local", AuthMethod: "password", IPAddress: "192.0.2.10", UserAgent: "Browser A", LastActive: now, ExpiresAt: now.Add(time.Hour)},
		{AdminID: admin.ID, TokenHash: model.HashSessionToken(otherToken), Source: "local", AuthMethod: "password", IPAddress: "192.0.2.11", UserAgent: "Browser B", LastActive: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		{AdminID: admin.ID, TokenHash: model.HashSessionToken("expired-cookie"), LastActive: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute)},
	}
	if err := db.Create(&sessions).Error; err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/alice/profile/security/sessions"
	response := adminUserSessionsRequest(router, http.MethodGet, path, apiToken, currentToken)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data struct {
			Sessions []adminUserSessionItem `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Data.Sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(envelope.Data.Sessions))
	}
	if !envelope.Data.Sessions[0].Current || envelope.Data.Sessions[0].IP != "192.0.2.10" || envelope.Data.Sessions[0].UserAgent != "Browser A" {
		t.Fatalf("current session metadata was not returned: %+v", envelope.Data.Sessions[0])
	}
}

func TestAdminUserSessionsAPIRevokesOtherSessionAndAuditsActor(t *testing.T) {
	router, db, admin, apiToken := adminUserSessionsTestRouter(t)
	now := time.Now().UTC()
	current := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken("current-cookie"), ExpiresAt: now.Add(time.Hour)}
	other := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken("other-cookie"), ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&current).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/alice/profile/security/sessions/"
	response := adminUserSessionsRequest(router, http.MethodDelete, path+fmt.Sprint(current.ID), apiToken, "current-cookie")
	if response.Code != http.StatusConflict {
		t.Fatalf("DELETE current status=%d body=%s", response.Code, response.Body.String())
	}
	response = adminUserSessionsRequest(router, http.MethodDelete, path+fmt.Sprint(other.ID), apiToken, "current-cookie")
	if response.Code != http.StatusNoContent {
		t.Fatalf("DELETE other status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.AdminSession{}).Where("id = ?", other.ID).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("revoked session remains: count=%d err=%v", count, err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND actor_id = ? AND entity_id = ?", "admin.session_revoked", admin.ID, other.ID).First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(audit.Description, "revoked by admin alice") {
		t.Fatalf("audit does not identify actor: %q", audit.Description)
	}
}

func TestAdminUserSessionsAPIHidesOtherAdminSessions(t *testing.T) {
	router, _, _, apiToken := adminUserSessionsTestRouter(t)
	response := adminUserSessionsRequest(router, http.MethodGet, "/api/v1/server/administration/bob/profile/security/sessions", apiToken, "")
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET another admin status=%d body=%s", response.Code, response.Body.String())
	}
}
