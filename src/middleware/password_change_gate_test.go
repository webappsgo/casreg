package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestPasswordChangeGateRestrictsSessionsToChangeAndLogout(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.ServerAdmin{}, &model.AdminSession{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	user := model.User{Username: "gate-user", Email: "gate-user@example.test", Role: model.RoleUser, IsActive: true, Status: "active", MustChangePassword: true}
	if err := user.SetPassword("Gate-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := "session-token"
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(token), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour), MustChangePassword: true}).Error; err != nil {
		t.Fatal(err)
	}
	gate := PasswordChangeGate(db)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name       string
		path       string
		wantStatus int
		wantTarget string
	}{
		{name: "protected browser page redirects", path: "/users/settings", wantStatus: http.StatusSeeOther, wantTarget: "/server/auth/password/change-required"},
		{name: "logout remains available", path: "/server/auth/logout", wantStatus: http.StatusNoContent},
		{name: "logout rejects GET", path: "/server/auth/logout", wantStatus: http.StatusSeeOther, wantTarget: "/server/auth/password/change-required"},
		{name: "required page remains available", path: "/server/auth/password/change-required", wantStatus: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			method := http.MethodGet
			if test.name == "logout remains available" {
				method = http.MethodPost
			}
			request := httptest.NewRequest(method, test.path, nil)
			request.AddCookie(&http.Cookie{Name: UserSessionCookie, Value: token})
			response := httptest.NewRecorder()
			gate.ServeHTTP(response, request)
			if response.Code != test.wantStatus || test.wantTarget != "" && response.Header().Get("Location") != test.wantTarget {
				t.Fatalf("response status=%d location=%q", response.Code, response.Header().Get("Location"))
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	gate.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "PASSWORD_CHANGE_REQUIRED") {
		t.Fatalf("restricted API response status=%d body=%s", response.Code, response.Body.String())
	}
	admin := model.ServerAdmin{Username: "gate-admin", IsActive: true, MustChangePassword: true}
	if err := admin.SetPassword("Gate-admin-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	adminToken := "adm_restricted-session-token"
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(adminToken), ExpiresAt: now.Add(time.Hour), MustChangePassword: true}).Error; err != nil {
		t.Fatal(err)
	}
	adminRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
	adminRequest.Header.Set("Authorization", "Bearer "+adminToken)
	adminResponse := httptest.NewRecorder()
	gate.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusForbidden || !strings.Contains(adminResponse.Body.String(), "PASSWORD_CHANGE_REQUIRED") {
		t.Fatalf("restricted admin API response status=%d body=%s", adminResponse.Code, adminResponse.Body.String())
	}
}

func TestPasswordChangeGateAllowsUnauthenticatedRequestWithoutDatabase(t *testing.T) {
	gate := PasswordChangeGate(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Authorization", "Bearer operator-token")
	response := httptest.NewRecorder()
	gate.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("response status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusNoContent)
	}
}
