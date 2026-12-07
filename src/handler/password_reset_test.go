package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestPasswordResetPageValidatesWithoutConsumingAndChangesPassword(t *testing.T) {
	db := identityTestDB(t)
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := model.User{Username: "reset-page", Email: "reset-page@example.test", EmailVerified: true, Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now(), LastActiveAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	token, err := model.CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{BaseURL: "/edge"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	page := PasswordResetPage(cfg, db, server.Assets, true)
	router.Handle("/server/auth/password/reset/{token}", middleware.Security(cfg)(page))
	router.Post("/server/auth/password/reset/{token}", page)
	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/auth/password/reset/"+token, nil))
	csrf := ""
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if get.Code != http.StatusOK || get.Header().Get("Cache-Control") != "no-store" || get.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(get.Body.String(), "Confirm new password") || !strings.Contains(get.Body.String(), `<html lang="en" dir="ltr"`) || !strings.Contains(get.Body.String(), `id="main-content"`) || !strings.Contains(get.Body.String(), `href="#navigation"`) || !strings.Contains(get.Body.String(), `id="navigation"`) || !strings.Contains(get.Body.String(), `rel="canonical" href="`) || csrf == "" || !strings.Contains(get.Body.String(), `name="csrf_token" value="`+csrf+`"`) || !model.PasswordResetValid(db, token) {
		t.Fatalf("reset link GET status=%d headers=%v token_valid=%v", get.Code, get.Header(), model.PasswordResetValid(db, token))
	}
	invalid := httptest.NewRecorder()
	router.ServeHTTP(invalid, httptest.NewRequest(http.MethodGet, "/server/auth/password/reset/invalid-token", nil))
	if invalid.Code != http.StatusNotFound || !strings.Contains(invalid.Body.String(), "404") || strings.Contains(invalid.Body.String(), "invalid or expired") || strings.Contains(invalid.Body.String(), "invalid-token") {
		t.Fatalf("invalid reset link response status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	invalidPost := httptest.NewRecorder()
	invalidRequest := httptest.NewRequest(http.MethodPost, "/server/auth/password/reset/invalid-token", strings.NewReader(url.Values{"password": {newPassword}, "confirm_password": {newPassword}}.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router.ServeHTTP(invalidPost, invalidRequest)
	if invalidPost.Code != http.StatusNotFound || !strings.Contains(invalidPost.Body.String(), "404") || strings.Contains(invalidPost.Body.String(), "invalid or expired") {
		t.Fatalf("invalid reset submission response status=%d body=%s", invalidPost.Code, invalidPost.Body.String())
	}
	values := url.Values{"password": {newPassword}, "confirm_password": {newPassword}}
	post := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/auth/password/reset/"+token, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router.ServeHTTP(post, request)
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != "/edge/server/auth/login?notice=password-reset" || model.PasswordResetValid(db, token) {
		t.Fatalf("reset submit status=%d location=%q", post.Code, post.Header().Get("Location"))
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.CheckPassword(newPassword) != nil {
		t.Fatalf("reset password was not saved: err=%v", err)
	}
	var sessions int64
	if err := db.Model(&model.UserSession{}).Where("user_id = ?", user.ID).Count(&sessions).Error; err != nil || sessions != 0 {
		t.Fatalf("old sessions remain: count=%d err=%v", sessions, err)
	}
}

func TestPasswordResetAPIsKeepRequestsGeneric(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}}
	forgot := httptest.NewRecorder()
	started := time.Now()
	PasswordResetRequestAPI(cfg, db).ServeHTTP(forgot, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(`{"email":"missing@example.test"}`)))
	if forgot.Code != http.StatusAccepted || !strings.Contains(forgot.Body.String(), "If an active account") || strings.Contains(forgot.Body.String(), "missing@example.test") || time.Since(started) < recoveryMinimumDuration {
		t.Fatalf("forgot response status=%d body=%s", forgot.Code, forgot.Body.String())
	}
	username := httptest.NewRecorder()
	UsernameReminderAPI(cfg, db).ServeHTTP(username, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/username/forgot", strings.NewReader(`{"email":"missing@example.test"}`)))
	if username.Code != http.StatusAccepted || !strings.Contains(username.Body.String(), "If a verified account") || strings.Contains(username.Body.String(), "missing@example.test") {
		t.Fatalf("username response status=%d body=%s", username.Code, username.Body.String())
	}
}

func TestPasswordResetAPIConsumesTokenAndReturnsGenericErrorOnReplay(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	user := model.User{Username: "api-reset", Email: "api-reset@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token, err := model.CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler := PasswordResetAPI(db)
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"`+token+`","password":"`+testutil.Credential(t, "")+`"}`)))
		return response
	}
	if response := request(); response.Code != http.StatusOK {
		t.Fatalf("reset API status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_RESET_TOKEN") {
		t.Fatalf("reset replay status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPasswordResetAPIEnforcesConfiguredPolicyWithoutConsumingToken(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	user := model.User{Username: "policy-reset", Email: "policy-reset@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token, err := model.CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{Password: config.PasswordPolicyConfig{MinLength: 16}}}
	response := httptest.NewRecorder()
	body := `{"token":"` + token + `","password":"short-password"}`
	PasswordResetAPI(db, cfg).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/reset", strings.NewReader(body)))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_PASSWORD") || !model.PasswordResetValid(db, token) {
		t.Fatalf("policy reset status=%d body=%s token_valid=%v", response.Code, response.Body.String(), model.PasswordResetValid(db, token))
	}
}
