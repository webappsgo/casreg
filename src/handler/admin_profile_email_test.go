package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminProfileEmailChangeKeepsOldAddressUntilVerified(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-email-change-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.EmailVerification{}, &model.User{}, &model.TOTPSecret{}, &model.TOTPRecoveryKey{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "TestOnly9!")
	admin := model.ServerAdmin{Username: "email-admin", Email: "admin@example.test", EmailVerified: true, IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: model.HashToken(token), Prefix: token[:8], Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	port, messages := startEmailSettingsSMTP(t)
	cfg := &config.Config{
		Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", PublicOrigin: "https://registry.example.com"},
		Users:  config.UsersConfig{RequireEmailVerification: true},
		Auth:   config.AuthConfig{EmailVerifyTTL: time.Hour},
		SMTP:   config.SMTPConfig{Enabled: true, Host: "127.0.0.1", Port: port, From: "noreply@example.test", FromName: "Registry"},
	}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Patch("/api/v1/server/administration/admins/{username}/profile", AdminProfileAPI(cfg, db))
	patchBody, err := json.Marshal(map[string]string{"email": "new-admin@example.test", "current_password": password})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/admins/email-admin/profile", strings.NewReader(string(patchBody)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("profile patch status=%d body=%s", response.Code, response.Body.String())
	}
	var current model.ServerAdmin
	if err := db.First(&current, admin.ID).Error; err != nil || current.Email != "admin@example.test" || !current.EmailVerified {
		t.Fatalf("old admin email did not remain active: admin=%+v err=%v", current, err)
	}
	var verification model.EmailVerification
	if err := db.Where("user_type = ? AND user_id = ? AND purpose = ?", "admin", admin.ID, "account").First(&verification).Error; err != nil || verification.Email != "new-admin@example.test" {
		t.Fatalf("admin verification record=%+v err=%v", verification, err)
	}
	message := <-messages
	tokenMatch := emailVerificationTokenPattern.FindStringSubmatch(message)
	if len(tokenMatch) != 2 {
		t.Fatalf("verification email has no usable link: %s", message)
	}
	verify := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(verify, httptest.NewRequest(http.MethodPost, "/server/auth/verify", strings.NewReader(`{"token":"`+tokenMatch[1]+`"}`)))
	var envelope struct {
		Data map[string]bool `json:"data"`
	}
	if verify.Code != http.StatusOK || json.Unmarshal(verify.Body.Bytes(), &envelope) != nil || !envelope.Data["verified"] {
		t.Fatalf("verification status=%d body=%s", verify.Code, verify.Body.String())
	}
	if err := db.First(&current, admin.ID).Error; err != nil || current.Email != "new-admin@example.test" || !current.EmailVerified {
		t.Fatalf("verified admin email was not activated: admin=%+v err=%v", current, err)
	}
}

func TestAdminProfilePageRendersEmailFieldsAndAcceptsCSRFForm(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-email-page-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.TOTPSecret{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "email-page-admin", Email: "admin@example.test", EmailVerified: true, NotificationEmail: "alerts@example.test", NotificationEmailVerified: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	session := testutil.Credential(t, "")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(session), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	router := chi.NewRouter()
	router.Use(middleware.Security(cfg))
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	path := "/server/administration/{username}/profile"
	router.Get(path, AdminConfigurationPage(cfg, db, server.Assets, "profile"))
	router.Post(path, AdminProfileWebAction(cfg, db))
	get := httptest.NewRequest(http.MethodGet, "/server/administration/email-page-admin/profile", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	getResponse := httptest.NewRecorder()
	router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "admin@example.test") || !strings.Contains(getResponse.Body.String(), "alerts@example.test") || !strings.Contains(getResponse.Body.String(), `action="/server/administration/email-page-admin/profile"`) {
		t.Fatalf("admin profile page status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(getResponse.Body.String())
	var csrfCookie *http.Cookie
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
		}
	}
	if len(csrfMatch) != 2 || csrfCookie == nil {
		t.Fatal("admin profile page did not issue its CSRF token")
	}
	form := url.Values{"csrf_token": {csrfMatch[1]}, "username": {admin.Username}, "email": {admin.Email}, "notification_email": {admin.NotificationEmail}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/email-page-admin/profile", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	post.AddCookie(csrfCookie)
	postResponse := httptest.NewRecorder()
	router.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/server/administration/email-page-admin/profile?notice=profile-updated" {
		t.Fatalf("profile form status=%d location=%q", postResponse.Code, postResponse.Header().Get("Location"))
	}
}

var emailVerificationTokenPattern = regexp.MustCompile(`/server/auth/verify/([a-f0-9]{64})`)
