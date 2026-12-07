package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminProfileAPIReadsOnlyOwnSafeFieldsAndChangesPassword(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.PartialSession{}, &model.ServerAdminAPIToken{}, &model.PasswordHistory{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "TestOnly9!")
	newPassword := testutil.Credential(t, "NewTestOnly9!")
	admin := model.ServerAdmin{Username: "profile-owner", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	apiToken := testutil.Credential(t, "adm_")
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: model.HashToken(apiToken), Prefix: apiToken[:8], Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	sessionToken := testutil.Credential(t, "")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionToken), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Get("/api/v1/server/administration/admins/{username}/profile", AdminProfileAPI(cfg, db))
	router.Post("/api/v1/server/administration/admins/{username}/profile/password", AdminProfileAPI(cfg, db))
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	profile := request(http.MethodGet, "/api/v1/server/administration/admins/profile-owner/profile", "")
	if profile.Code != http.StatusOK || strings.Contains(profile.Body.String(), "password_hash") || strings.Contains(profile.Body.String(), apiToken) {
		t.Fatalf("profile status=%d body=%s", profile.Code, profile.Body.String())
	}
	var envelope struct {
		Data adminProfileResponse `json:"data"`
	}
	if err := json.Unmarshal(profile.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Username != admin.Username || !envelope.Data.IsPrimary || !envelope.Data.IsActive {
		t.Fatalf("profile response=%+v", envelope.Data)
	}
	if response := request(http.MethodGet, "/api/v1/server/administration/admins/other-admin/profile", ""); response.Code != http.StatusNotFound {
		t.Fatalf("foreign profile status=%d body=%s", response.Code, response.Body.String())
	}
	unknownPasswordBody, err := json.Marshal(map[string]any{"current_password": oldPassword, "new_password": newPassword, "unexpected": true})
	if err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodPost, "/api/v1/server/administration/admins/profile-owner/profile/password", string(unknownPasswordBody)); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown password field status=%d body=%s", response.Code, response.Body.String())
	}
	wrongPasswordBody, err := json.Marshal(map[string]any{"current_password": testutil.Credential(t, "WrongTestOnly9!"), "new_password": newPassword})
	if err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodPost, "/api/v1/server/administration/admins/profile-owner/profile/password", string(wrongPasswordBody)); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password status=%d body=%s", response.Code, response.Body.String())
	}
	weakPasswordBody, err := json.Marshal(map[string]any{"current_password": oldPassword, "new_password": "weak"})
	if err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodPost, "/api/v1/server/administration/admins/profile-owner/profile/password", string(weakPasswordBody)); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("weak password status=%d body=%s", response.Code, response.Body.String())
	}

	changePasswordBody, err := json.Marshal(map[string]string{"current_password": oldPassword, "new_password": newPassword})
	if err != nil {
		t.Fatal(err)
	}
	changed := request(http.MethodPost, "/api/v1/server/administration/admins/profile-owner/profile/password", string(changePasswordBody))
	if changed.Code != http.StatusNoContent {
		t.Fatalf("password status=%d body=%s", changed.Code, changed.Body.String())
	}
	if request(http.MethodGet, "/api/v1/server/administration/admins/profile-owner/profile", "").Code != http.StatusOK {
		t.Fatal("the API token used for password change should remain valid")
	}
	var sessions int64
	if err := db.Model(&model.AdminSession{}).Where("admin_id = ?", admin.ID).Count(&sessions).Error; err != nil || sessions != 0 {
		t.Fatalf("session count=%d err=%v", sessions, err)
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "admin.password_changed").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
}

func TestAdminProfilePasswordWebActionKeepsCurrentSession(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-web-password-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.PartialSession{}, &model.PasswordHistory{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "TestOnly9!")
	newPassword := testutil.Credential(t, "NewTestOnly9!")
	admin := model.ServerAdmin{Username: "profile-web-owner", IsActive: true}
	if err := admin.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	sessionToken := testutil.Credential(t, "")
	current := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionToken), ExpiresAt: time.Now().Add(time.Hour)}
	other := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Create(&current).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Post("/admins/{username}/profile/password", AdminProfilePasswordWebAction(cfg, db))
	form := url.Values{
		"current_password":     {oldPassword},
		"new_password":         {newPassword},
		"new_password_confirm": {newPassword},
	}
	request := httptest.NewRequest(http.MethodPost, "/admins/profile-web-owner/profile/password", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	parsedCookie, err := request.Cookie(middleware.AdminSessionCookie)
	if err != nil || parsedCookie.Value != sessionToken {
		t.Fatal("test request did not preserve the admin session cookie")
	}
	var persisted model.AdminSession
	if err := db.Where("admin_id = ? AND token_hash = ? AND expires_at > ?", admin.ID, model.HashSessionToken(sessionToken), time.Now()).First(&persisted).Error; err != nil {
		t.Fatalf("test admin session was not persisted: %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/profile-web-owner/profile?notice=password-changed" {
		t.Fatalf("password change status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var sessions []model.AdminSession
	if err := db.Where("admin_id = ?", admin.ID).Find(&sessions).Error; err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || sessions[0].ID != current.ID {
		t.Fatalf("remaining sessions=%+v, want only current session %d", sessions, current.ID)
	}
	var audit model.AuditLog
	if err := db.Where("actor_id = ? AND action = ?", admin.ID, "admin.password_changed").First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	if audit.Source != "web" {
		t.Fatalf("audit source=%q, want web", audit.Source)
	}
}
