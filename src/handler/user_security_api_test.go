package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestUserSecuritySettingsAPIReturnsSafeAuthenticatedSummary(t *testing.T) {
	db := identityTestDB(t)
	changed := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	user := model.User{Username: "security-user", Email: "security@example.test", PasswordHash: "private-hash", PasswordChangedAt: &changed, MustChangePassword: true, Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.RecoveryKey{UserType: "user", UserID: user.ID, SetID: "active-set", KeyHash: "one-unused-key", State: "active", CreatedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Passkey{ID: "passkey-id", CredentialID: "private-credential", UserType: "user", UserID: user.ID, Name: "Laptop", PublicKey: "private-public-key"}).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/security", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	UserSecuritySettingsAPI(&config.Config{Security: config.SecurityConfig{PasskeysEnabled: true}}, db).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"recovery_keys_remaining": 1`) || !strings.Contains(body, `"registered": 1`) || !strings.Contains(body, `"active_sessions": 0`) {
		t.Fatalf("security summary = %d %s", response.Code, body)
	}
	for _, private := range []string{"private-hash", "private-credential", "private-public-key", "one-unused-key"} {
		if strings.Contains(body, private) {
			t.Fatalf("security response exposed private value %q: %s", private, body)
		}
	}
	unauthorized := httptest.NewRecorder()
	UserSecuritySettingsAPI(nil, db).ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/users/security", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthorized.Code)
	}
}
