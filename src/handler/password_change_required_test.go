package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestRequiredPasswordChangeRotatesSessionAndReturnsAPIContract(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.PasswordHistory{}, &model.AdminSession{}, &model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := model.User{Username: "forced-change", Email: "forced-change@example.test", Role: model.RoleUser, IsActive: true, Status: "active", MustChangePassword: true}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	now := time.Now().UTC()
	session := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(token), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour), MustChangePassword: true}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}
	page := PasswordChangeRequired(cfg, db, server.Assets)
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	getRequest.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: token})
	page.ServeHTTP(get, getRequest)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Update your password") || strings.Contains(get.Body.String(), "Current password") {
		t.Fatalf("required password page GET status=%d body=%s", get.Code, get.Body.String())
	}
	body, err := json.Marshal(map[string]string{"new_password": newPassword})
	if err != nil {
		t.Fatal(err)
	}
	postRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(string(body)))
	postRequest.Header.Set("Content-Type", "application/json")
	postRequest.Header.Set("Authorization", "Bearer "+token)
	post := httptest.NewRecorder()
	page.ServeHTTP(post, postRequest)
	var response struct {
		Data map[string]bool `json:"data"`
	}
	if err := json.Unmarshal(post.Body.Bytes(), &response); err != nil || post.Code != http.StatusOK || response.Data["changed"] != true || len(response.Data) != 1 {
		t.Fatalf("required password API status=%d body=%s", post.Code, post.Body.String())
	}
	var updated model.User
	if err := db.First(&updated, user.ID).Error; err != nil || updated.CheckPassword(newPassword) != nil || updated.PasswordChangedAt == nil || updated.MustChangePassword {
		t.Fatalf("password was not changed and unlocked: updated=%+v err=%v", updated, err)
	}
	var updatedSession model.UserSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(token)).First(&updatedSession).Error; err != nil || updatedSession.ID != session.ID || updatedSession.MustChangePassword {
		t.Fatalf("restricted bearer session was not unrestricted in place: session=%+v err=%v", updatedSession, err)
	}
}

func TestRequiredPasswordChangeRotatesBrowserSessionID(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.PasswordHistory{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := model.User{Username: "forced-browser", Email: "forced-browser@example.test", Role: model.RoleUser, IsActive: true, Status: "active", MustChangePassword: true}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	now := time.Now().UTC()
	session := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(token), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour), MustChangePassword: true}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}}
	handler := PasswordChangeRequired(cfg, db, server.Assets)
	values := url.Values{"new_password": {newPassword}, "confirm_password": {newPassword}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users" {
		t.Fatalf("browser forced-change status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var rotated model.UserSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(token)).First(&rotated).Error; err != nil || rotated.ID == session.ID || rotated.MustChangePassword {
		t.Fatalf("restricted browser session was not rotated: session=%+v err=%v", rotated, err)
	}
}

func TestRequiredPasswordChangeKeepsAdminBearerSessionInPlace(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.PasswordHistory{}, &model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	admin := model.ServerAdmin{Username: "forced-admin-api", IsActive: true, MustChangePassword: true}
	if err := admin.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := "adm_restricted-admin-session"
	now := time.Now().UTC()
	session := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: now.Add(time.Hour), MustChangePassword: true}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}}
	body, err := json.Marshal(map[string]string{"new_password": newPassword})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	PasswordChangeRequired(cfg, db, server.Assets).ServeHTTP(response, request)
	var envelope struct {
		Data map[string]bool `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || response.Code != http.StatusOK || envelope.Data["changed"] != true {
		t.Fatalf("admin forced-change status=%d body=%s err=%v", response.Code, response.Body.String(), err)
	}
	var updated model.AdminSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(token)).First(&updated).Error; err != nil || updated.ID != session.ID || updated.MustChangePassword {
		t.Fatalf("admin bearer session was not unrestricted in place: session=%+v err=%v", updated, err)
	}
	if err := db.First(&admin, admin.ID).Error; err != nil || admin.MustChangePassword || admin.CheckPassword(newPassword) != nil {
		t.Fatalf("admin password was not updated: admin=%+v err=%v", admin, err)
	}
}

func TestRequiredPasswordChangeRejectsInvalidSessionAndPolicy(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.PasswordHistory{}, &model.AdminSession{}, &model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "forced-invalid", Email: "forced-invalid@example.test", Role: model.RoleUser, IsActive: true, Status: "active", MustChangePassword: true}
	if err := user.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(token), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour), MustChangePassword: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Security: config.SecurityConfig{Password: config.PasswordPolicyConfig{MinLength: 12}}}
	page := PasswordChangeRequired(cfg, db, server.Assets)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"short"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"error": "VALIDATION_FAILED"`) {
		t.Fatalf("invalid password response status=%d body=%s", response.Code, response.Body.String())
	}
	var unchanged model.User
	if err := db.First(&unchanged, user.ID).Error; err != nil || !unchanged.MustChangePassword || unchanged.PasswordChangedAt != nil {
		t.Fatalf("failed password attempt changed account state: user=%+v err=%v", unchanged, err)
	}
}
