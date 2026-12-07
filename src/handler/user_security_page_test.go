package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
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

func TestUserSecurityPageUsesSharedShellAndRequiresAuthentication(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "es"}}}
	page := UserSecurityPage(cfg, db, server.Assets, "")
	unauthenticated := httptest.NewRecorder()
	page.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/users/security", nil))
	if unauthenticated.Code != http.StatusSeeOther || unauthenticated.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated page status=%d location=%q", unauthenticated.Code, unauthenticated.Header().Get("Location"))
	}
	user := model.User{Username: "security-page", Email: "security-page@example.test", Role: model.RoleUser, Theme: "light", IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	request := httptest.NewRequest(http.MethodGet, "/users/security/2fa", nil).WithContext(ctx)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `class="theme-light"`) || !strings.Contains(response.Body.String(), `lang="es"`) || !strings.Contains(response.Body.String(), `aria-current="page">Seguridad`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) || !strings.Contains(response.Body.String(), "Configurar autenticador") {
		t.Fatalf("security page status=%d body=%s", response.Code, response.Body.String())
	}
	profile := httptest.NewRecorder()
	UserProfilePage(cfg, db, server.Assets).ServeHTTP(profile, httptest.NewRequest(http.MethodGet, "/users", nil).WithContext(ctx))
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), "Your profile") || !strings.Contains(profile.Body.String(), user.Email) || !strings.Contains(profile.Body.String(), `class="theme-light"`) {
		t.Fatalf("profile page status=%d body=%s", profile.Code, profile.Body.String())
	}
}

func TestAdminSecurityPageRevokesOtherSessionsWithCSRF(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.AuditLog{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	admin := model.ServerAdmin{Username: "session-admin", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	currentToken := testutil.Credential(t, "")
	otherToken := testutil.Credential(t, "")
	current := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(currentToken), IPAddress: "192.0.2.1", UserAgent: "Browser A", LastActive: now, ExpiresAt: now.Add(time.Hour)}
	other := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(otherToken), IPAddress: "192.0.2.2", UserAgent: "Browser B", LastActive: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&current).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	router := chi.NewRouter()
	router.Post("/server/administration/{username}/profile/security/sessions/{id}/revoke", AdminSecurityPage(cfg, db, server.Assets, "session_revoke"))
	handler := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(router))
	path := "/server/administration/session-admin/profile/security/sessions/" + strconv.FormatUint(uint64(other.ID), 10) + "/revoke"
	withoutCSRF := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, path, nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: currentToken})
	handler.ServeHTTP(withoutCSRF, request)
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF status=%d body=%s", withoutCSRF.Code, withoutCSRF.Body.String())
	}
	token, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, path, nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: currentToken})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	request.Header.Set("X-CSRF-Token", token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/session-admin/profile/security?notice=session-revoked" {
		t.Fatalf("revoke other session status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var count int64
	if err := db.Model(&model.AdminSession{}).Where("id = ?", other.ID).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("revoked session remains: count=%d err=%v", count, err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND actor_id = ? AND entity_id = ?", "admin.session_revoked", admin.ID, other.ID).First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(audit.Description, "revoked by admin session-admin") {
		t.Fatalf("audit does not identify actor: %q", audit.Description)
	}
	currentPath := "/server/administration/session-admin/profile/security/sessions/" + strconv.FormatUint(uint64(current.ID), 10) + "/revoke"
	request = httptest.NewRequest(http.MethodPost, currentPath, nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: currentToken})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	request.Header.Set("X-CSRF-Token", token)
	currentResponse := httptest.NewRecorder()
	handler.ServeHTTP(currentResponse, request)
	if currentResponse.Code != http.StatusOK {
		t.Fatalf("current session refusal status=%d body=%s", currentResponse.Code, currentResponse.Body.String())
	}
	if err := db.Model(&model.AdminSession{}).Where("id = ?", current.ID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("current session was revoked: count=%d err=%v", count, err)
	}
}

func TestAccountLanguagePriorityAndDirection(t *testing.T) {
	cfg := &config.Config{I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "es", "ar"}}}
	request := httptest.NewRequest(http.MethodGet, "/server/administration?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	if got := accountLanguage(cfg, request); got != "ar" {
		t.Fatalf("query language = %q, want ar", got)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration?lang=invalid", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	if got := accountLanguage(cfg, request); got != "en" {
		t.Fatalf("invalid query language = %q, want configured default en", got)
	}
	cfg.I18n.DefaultLanguage = "fr"
	request = httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	if got := accountLanguage(cfg, request); got != "fr" {
		t.Fatalf("language without request preference = %q, want configured default fr", got)
	}
	for _, test := range []struct{ language, want string }{{"ar-EG", "rtl"}, {"he", "ltr"}, {"ckb-IQ", "ltr"}, {"en-US", "ltr"}, {"", "ltr"}} {
		if got := languageDirection(test.language); got != test.want {
			t.Errorf("languageDirection(%q) = %q, want %q", test.language, got, test.want)
		}
	}
}

func TestAdminSecurityPageUsesAdminShellAndOwnProfileOnly(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.Passkey{}, &model.PasskeyChallenge{}, &model.PasskeyAssertionChallenge{}, &model.PasskeyReauthProof{}, &model.PendingPasskey{}, &model.AdminNotification{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	admin := model.ServerAdmin{Username: "security-admin", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	sessionToken := testutil.Credential(t, "")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionToken), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	apiToken := testutil.Credential(t, "adm_")
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "security page test", TokenHash: model.HashToken(apiToken), Prefix: apiToken[:8], Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}, I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "ar"}}}
	page := AdminSecurityPage(cfg, db, server.Assets, "")
	router := chi.NewRouter()
	router.Get("/server/administration/{username}/profile/security", page)
	authenticated := middleware.AdminAuthenticate(cfg, db)(router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security-admin/profile/security?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	authenticated.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `lang="ar" dir="rtl"`) || !strings.Contains(response.Body.String(), "أمان حساب المسؤول") || !strings.Contains(response.Body.String(), `aria-current="page">الأمان`) || strings.Contains(response.Body.String(), "admin.account_pages.") || strings.Contains(response.Body.String(), "Status: Not enabled") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin security page status=%d body=%s", response.Code, response.Body.String())
	}
	other := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/administration/other/profile/security", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	authenticated.ServeHTTP(other, request)
	if other.Code != http.StatusNotFound {
		t.Fatalf("other admin profile status=%d body=%s", other.Code, other.Body.String())
	}
	api := chi.NewRouter()
	api.Post("/api/v1/server/administration/{username}/profile/security/totp/setup", AdminTOTPManagement(db, "start"))
	api.Get("/api/v1/server/administration/{username}/profile/security", AdminTOTPManagement(db, "status"))
	apiAuth := middleware.AdminAuthenticate(cfg, db)(api)
	start := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security-admin/profile/security/totp/setup", strings.NewReader(`{"current_password":"`+password+`"}`))
	request.Header.Set("Authorization", "Bearer "+apiToken)
	apiAuth.ServeHTTP(start, request)
	if start.Code != http.StatusOK || !strings.Contains(start.Body.String(), "otpauth://totp/") {
		t.Fatalf("admin API TOTP setup status=%d body=%s", start.Code, start.Body.String())
	}
	status := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security-admin/profile/security", nil)
	request.Header.Set("Authorization", "Bearer "+apiToken)
	apiAuth.ServeHTTP(status, request)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled": false`) {
		t.Fatalf("admin API security status=%d body=%s", status.Code, status.Body.String())
	}
}
