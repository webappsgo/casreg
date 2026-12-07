package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminAuthenticationRequiresDedicatedUnexpiredSession(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-auth-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	session := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	var persisted model.AdminSession
	if err := db.First(&persisted, "token_hash = ?", session.TokenHash).Error; err != nil {
		t.Fatalf("admin session was not persisted: %v", err)
	}
	now := time.Now().UTC()
	if !persisted.ExpiresAt.After(now) || persisted.DeletedAt.Valid {
		t.Fatalf("persisted admin session is not currently valid: expires_at=%s deleted=%t", persisted.ExpiresAt, persisted.DeletedAt.Valid)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	protected := AdminAuthenticate(cfg, db)(RequireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetServerAdminFromContext(r.Context()); got == nil || got.ID != admin.ID {
			t.Errorf("authenticated server admin missing from context: %#v", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	unauthorized := httptest.NewRecorder()
	protected.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated admin request: status=%d location=%q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}
	authorizedRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	authorizedRequest.AddCookie(&http.Cookie{Name: AdminSessionCookie, Value: token})
	authorized := httptest.NewRecorder()
	protected.ServeHTTP(authorized, authorizedRequest)
	if authorized.Code != http.StatusNoContent {
		t.Fatalf("valid admin session status=%d", authorized.Code)
	}
	apiCookieRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	apiCookieRequest.AddCookie(&http.Cookie{Name: AdminSessionCookie, Value: token})
	apiCookieResponse := httptest.NewRecorder()
	protected.ServeHTTP(apiCookieResponse, apiCookieRequest)
	if apiCookieResponse.Code != http.StatusUnauthorized || apiCookieResponse.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("admin session cookie authenticated API request: status=%d headers=%v", apiCookieResponse.Code, apiCookieResponse.Header())
	}
	expiredToken := testutil.Credential(t, "adm_")
	expired := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(expiredToken), AuthMethod: "password", ExpiresAt: time.Now().Add(-time.Minute)}
	if err := db.Create(&expired).Error; err != nil {
		t.Fatal(err)
	}
	expiredRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	expiredRequest.AddCookie(&http.Cookie{Name: AdminSessionCookie, Value: expiredToken})
	expiredResponse := httptest.NewRecorder()
	protected.ServeHTTP(expiredResponse, expiredRequest)
	if expiredResponse.Code != http.StatusSeeOther || len(expiredResponse.Result().Cookies()) == 0 || expiredResponse.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("expired session not rejected and cleared: status=%d cookies=%v", expiredResponse.Code, expiredResponse.Result().Cookies())
	}
}

func TestAdminAuthenticationAcceptsHashedBearerToken(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-api-token-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	admin := model.ServerAdmin{Username: "api-operator", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	plainToken := testutil.Credential(t, "adm_")
	apiToken := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(plainToken), Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&apiToken).Error; err != nil {
		t.Fatal(err)
	}
	protected := AdminAuthenticate(&config.Config{}, db)(RequireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetServerAdminFromContext(r.Context()); got == nil || got.ID != admin.ID {
			t.Errorf("authenticated server admin missing from context: %#v", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	request.Header.Set("Authorization", "Bearer "+plainToken)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("valid administrator API token returned HTTP %d", response.Code)
	}
	writeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/stats", nil)
	writeRequest.Header.Set("Authorization", "Bearer "+plainToken)
	writeResponse := httptest.NewRecorder()
	protected.ServeHTTP(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusForbidden || writeResponse.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
		t.Fatalf("read-only administrator token write status=%d header=%q", writeResponse.Code, writeResponse.Header().Get("WWW-Authenticate"))
	}
	var stored model.ServerAdminAPIToken
	if err := db.First(&stored, apiToken.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.TokenHash != model.HashToken(plainToken) || stored.LastUsed == nil {
		t.Fatalf("admin API token metadata not safely updated: %+v", stored)
	}
	pageHandler := AdminAuthenticate(&config.Config{}, db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if GetServerAdminFromContext(r.Context()) != nil {
			t.Error("Bearer token authenticated a server-rendered page")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	pageRequest.Header.Set("Authorization", "Bearer "+plainToken)
	pageResponse := httptest.NewRecorder()
	pageHandler.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusNoContent {
		t.Fatalf("page middleware returned HTTP %d", pageResponse.Code)
	}
}

func TestAdminAuthenticationAcceptsOperatorTokenAsGlobalAdmin(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-operator-token-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "primary", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{OperatorToken: token}}
	protected := AdminAuthenticate(cfg, db)(RequireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetServerAdminFromContext(r.Context()); got == nil || got.ID != admin.ID {
			t.Errorf("operator token did not authenticate the primary admin: %#v", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("operator token returned HTTP %d: %s", response.Code, response.Body.String())
	}
}
