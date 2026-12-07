package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestUserPasswordPageChangesPasswordAndProtectsResponse(t *testing.T) {
	db := identityTestDB(t)
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := model.User{Username: "password-page", Email: "password-page@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	page := UserPasswordPage(&config.Config{Application: config.ApplicationConfig{Name: "casreg"}}, db, server.Assets)
	request := httptest.NewRequest(http.MethodGet, "/users/security/password", nil).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	get := httptest.NewRecorder()
	page.ServeHTTP(get, request)
	if get.Code != http.StatusOK || get.Header().Get("Cache-Control") != "no-store" || !strings.Contains(get.Body.String(), "Current password") {
		t.Fatalf("password page GET status=%d cache=%q", get.Code, get.Header().Get("Cache-Control"))
	}
	values := url.Values{"current_password": {oldPassword}, "new_password": {newPassword}, "confirm_password": {newPassword}}
	postRequest := httptest.NewRequest(http.MethodPost, "/users/security/password", strings.NewReader(values.Encode())).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post := httptest.NewRecorder()
	page.ServeHTTP(post, postRequest)
	var updated model.User
	if post.Code != http.StatusOK || !strings.Contains(post.Body.String(), "Password changed.") || db.First(&updated, user.ID).Error != nil || updated.CheckPassword(newPassword) != nil || updated.PasswordChangedAt == nil {
		t.Fatalf("password page POST status=%d body=%s", post.Code, post.Body.String())
	}
}

func TestChangePasswordWellKnownRedirectsByAuthentication(t *testing.T) {
	handler := ChangePasswordWellKnown(&config.Config{})
	for _, test := range []struct {
		name string
		user *model.User
		want string
	}{
		{name: "anonymous", want: "/server/auth/password/forgot"},
		{name: "authenticated", user: &model.User{Username: "member"}, want: "/users/security/password"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
			if test.user != nil {
				request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, test.user))
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusFound || response.Header().Get("Location") != test.want || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("redirect status=%d location=%q", response.Code, response.Header().Get("Location"))
			}
		})
	}
}
