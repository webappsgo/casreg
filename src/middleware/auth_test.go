package middleware

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func authTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Token{}, &model.UserSession{}, &model.UserActivity{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		raw, err := db.DB()
		if err == nil {
			_ = raw.Close()
		}
	})
	return db
}

func authTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}
}

func createAuthUser(t *testing.T, db *gorm.DB, role string, active bool, password string) *model.User {
	t.Helper()
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	username := fmt.Sprintf("tester-%d", time.Now().UnixNano())
	user := &model.User{Username: username, Email: username + "@example.test", PasswordHash: string(passwordHash), Role: role, IsActive: active}
	if err := db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func TestAuthenticateJWTAndRequireAdmin(t *testing.T) {
	db := authTestDB(t)
	cfg := authTestConfig(t)
	user := createAuthUser(t, db, model.RoleUser, true, testutil.Credential(t, ""))
	jwtToken, err := GenerateJWT(user, cfg, "session", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(jwtToken), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if got := GetUserFromContext(r.Context()); got == nil || got.ID != user.ID {
			t.Error("authenticated user missing from context")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/private", nil)
	request.Header.Set("Authorization", "Bearer "+jwtToken)
	response := httptest.NewRecorder()
	Authenticate(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("valid JWT rejected: %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/private", nil)
	response = httptest.NewRecorder()
	Authenticate(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("missing credentials status = %d", response.Code)
	}

	if GetUserFromContext(httptest.NewRequest(http.MethodGet, "/", nil).Context()) != nil {
		t.Fatal("empty context returned a user")
	}
	admin := &model.User{Role: model.RoleAdmin}
	roleNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	adminRequest := httptest.NewRequest(http.MethodGet, "/admin", nil).WithContext(context.WithValue(context.Background(), UserContextKey, admin))
	adminResponse := httptest.NewRecorder()
	RequireAdmin(roleNext).ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusNoContent {
		t.Fatalf("admin rejected: %d", adminResponse.Code)
	}
	userRequest := httptest.NewRequest(http.MethodGet, "/admin", nil).WithContext(context.WithValue(context.Background(), UserContextKey, user))
	userResponse := httptest.NewRecorder()
	RequireAdmin(roleNext).ServeHTTP(userResponse, userRequest)
	if userResponse.Code != http.StatusForbidden {
		t.Fatalf("regular user admin status = %d", userResponse.Code)
	}
}

func TestAuthenticateBasicAndOptionalAuth(t *testing.T) {
	db := authTestDB(t)
	cfg := authTestConfig(t)
	password := testutil.Credential(t, "")
	user := createAuthUser(t, db, model.RoleUser, true, password)
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	request.SetBasicAuth(user.Username, password)
	response := httptest.NewRecorder()
	Authenticate(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("valid Basic auth rejected: %d", response.Code)
	}
	if err := db.Model(user).Update("failed_logins", 2).Error; err != nil {
		t.Fatal(err)
	}
	called = false
	request = httptest.NewRequest(http.MethodGet, "/v2/", nil)
	request.SetBasicAuth(user.Username, testutil.Credential(t, ""))
	response = httptest.NewRecorder()
	Authenticate(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("bad password status = %d", response.Code)
	}
	var updated model.User
	if err := db.First(&updated, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.FailedLogins != 3 {
		t.Fatalf("failed login count = %d", updated.FailedLogins)
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "/v2/", nil)
	response = httptest.NewRecorder()
	OptionalAuth(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("anonymous optional request blocked: %d", response.Code)
	}
}

func TestAuthenticateBearerAPIKeyAndRevokedUser(t *testing.T) {
	db := authTestDB(t)
	cfg := authTestConfig(t)
	user := createAuthUser(t, db, model.RoleUser, true, testutil.Credential(t, ""))
	secret := testutil.Credential(t, "usr_")
	token := model.Token{UserID: user.ID, Name: "ci", TokenHash: model.HashToken(secret), Scopes: model.ScopeGlobal, IsActive: true}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	jwtToken, err := GenerateJWT(user, cfg, "api", token.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/private", nil)
	request.Header.Set("Authorization", "Bearer "+jwtToken)
	response := httptest.NewRecorder()
	Authenticate(cfg, db)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("valid API JWT rejected: %d %s", response.Code, response.Body.String())
	}
	var used model.Token
	if err := db.First(&used, token.ID).Error; err != nil {
		t.Fatal(err)
	}
	if used.UsageCount != 1 {
		t.Fatalf("API token usage was not recorded: %d", used.UsageCount)
	}
	if err := db.Model(&used).Update("is_active", false).Error; err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/private", nil)
	request.Header.Set("Authorization", "Bearer "+jwtToken)
	response = httptest.NewRecorder()
	Authenticate(cfg, db)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("revoked token reached handler") })).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked API token status = %d", response.Code)
	}

	inactive := createAuthUser(t, db, model.RoleUser, false, testutil.Credential(t, ""))
	if err := db.Model(inactive).Update("is_active", false).Error; err != nil {
		t.Fatal(err)
	}
	inactiveJWT, err := GenerateJWT(inactive, cfg, "session", 0)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/private", nil)
	request.Header.Set("Authorization", "Bearer "+inactiveJWT)
	response = httptest.NewRecorder()
	Authenticate(cfg, db)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("inactive user reached handler") })).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("inactive user status = %d", response.Code)
	}
}

func TestUserAPITokenScopesLimitMethodsAndAgentRoutes(t *testing.T) {
	tests := []struct {
		name   string
		scopes []string
		method string
		path   string
		allow  bool
	}{
		{name: "read allows get", scopes: []string{model.ScopeRead}, method: http.MethodGet, path: "/api/v1/users/me", allow: true},
		{name: "profile scope reads canonical profile", scopes: []string{model.ScopeUserProfile}, method: http.MethodGet, path: "/api/v1/users", allow: true},
		{name: "profile scope patches canonical profile", scopes: []string{model.ScopeUserProfile}, method: http.MethodPatch, path: "/api/v1/users", allow: true},
		{name: "profile scope patches settings", scopes: []string{model.ScopeUserProfile}, method: http.MethodPatch, path: "/api/v1/users/settings", allow: true},
		{name: "profile scope cannot access token collection", scopes: []string{model.ScopeUserProfile}, method: http.MethodGet, path: "/api/v1/users/tokens", allow: false},
		{name: "read denies post", scopes: []string{model.ScopeRead}, method: http.MethodPost, path: "/api/v1/users/me", allow: false},
		{name: "read-write allows post", scopes: []string{model.ScopeReadWrite}, method: http.MethodPost, path: "/api/v1/users/tokens", allow: true},
		{name: "read-write denies delete", scopes: []string{model.ScopeReadWrite}, method: http.MethodDelete, path: "/api/v1/users/tokens/1", allow: false},
		{name: "read-write denies server admin", scopes: []string{model.ScopeReadWrite}, method: http.MethodPost, path: "/api/v1/server/administration/settings", allow: false},
		{name: "agent allows agent route", scopes: []string{model.ScopeAgent}, method: http.MethodPost, path: "/api/v1/users/agents/heartbeat", allow: true},
		{name: "agent denies other route", scopes: []string{model.ScopeAgent}, method: http.MethodGet, path: "/api/v1/users/me", allow: false},
		{name: "global allows delete", scopes: []string{model.ScopeGlobal}, method: http.MethodDelete, path: "/api/v1/users/tokens/1", allow: true},
		{name: "user tokens cannot enter admin routes", scopes: []string{model.ScopeGlobal}, method: http.MethodGet, path: "/api/v1/server/administration/stats", allow: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := tokenAllowsRequest(test.scopes, test.method, test.path, "administration", true); got != test.allow {
				t.Fatalf("tokenAllowsRequest(%v, %s, %s) = %t, want %t", test.scopes, test.method, test.path, got, test.allow)
			}
		})
	}

	db := authTestDB(t)
	cfg := authTestConfig(t)
	user := createAuthUser(t, db, model.RoleUser, true, testutil.Credential(t, ""))
	secret := testutil.Credential(t, "usr_")
	token := model.Token{UserID: user.ID, Name: "read-only", TokenHash: model.HashToken(secret), Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/me", nil)
	request.Header.Set("Authorization", "Bearer "+secret)
	response := httptest.NewRecorder()
	Authenticate(cfg, db)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("insufficient-scope token reached handler") })).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || response.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
		t.Fatalf("insufficient scope response status=%d header=%q body=%s", response.Code, response.Header().Get("WWW-Authenticate"), response.Body.String())
	}
	if !tokenAllowsRequest([]string{model.ScopeGlobal}, http.MethodDelete, "/api/v1/server/administration/users/1", "administration", false) {
		t.Fatal("global admin token was denied its owner's administrative operation")
	}
}
