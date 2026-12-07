package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestIncrementAdminLoginFailurePersistsCounterAndLockout(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "lockout-admin", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 5; attempt++ {
		if err := incrementAdminLoginFailure(db, &admin); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	var saved model.ServerAdmin
	if err := db.First(&saved, admin.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.FailedLogins != 5 || saved.LockedUntil == nil || saved.LockedUntil.Before(time.Now().UTC()) {
		t.Fatalf("failed login state = count %d, locked until %v", saved.FailedLogins, saved.LockedUntil)
	}
}

func TestServerLoginReportsFailedUserLockoutPersistence(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "fake-password-")
	user := model.User{Username: "login-persistence-user", Email: "login-persistence@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER reject_failed_login_update BEFORE UPDATE OF failed_logins ON users BEGIN SELECT RAISE(ABORT, 'persistence rejected'); END").Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(`{"username":"login-persistence-user","password":"`+testutil.Credential(t, "")+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	ServerLogin(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"error": "SERVER_ERROR"`) || strings.Contains(response.Body.String(), user.Username) {
		t.Fatalf("lockout persistence failure status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.User
	if err := db.First(&saved, user.ID).Error; err != nil || saved.FailedLogins != 0 {
		t.Fatalf("failed-login counter changed despite rejected persistence: count=%d err=%v", saved.FailedLogins, err)
	}
}

func TestServerLoginPageUsesThemeLanguageAndHeadResponse(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "es"}}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	page := middleware.Security(cfg)(ServerLogin(cfg, db))
	request := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="theme-light"`) || !strings.Contains(response.Body.String(), `lang="es"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) || strings.Count(response.Body.String(), `href="/server/auth/login" class="active" aria-current="page"`) != 2 || !strings.Contains(response.Body.String(), `Inicia sesión en Registry`) {
		t.Fatalf("login page status=%d body=%s", response.Code, response.Body.String())
	}
	csrfCookie := response.Result().Cookies()[0]
	csrfFormToken := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
	if csrfCookie.Name != "csrf_token" || csrfFormToken == nil || csrfCookie.Value != csrfFormToken[1] {
		t.Fatalf("login form does not contain the signed CSRF cookie: cookie=%v token=%v", csrfCookie, csrfFormToken)
	}
	if strings.Contains(response.Body.String(), "/server/auth/password/forgot") || strings.Contains(response.Body.String(), "/server/auth/username/forgot") {
		t.Fatal("login page shows recovery links before a failed login")
	}
	if strings.Contains(response.Body.String(), `href="/server/auth/register"`) {
		t.Fatal("login page links to registration while registration is disabled")
	}
	cfg.Users.Enabled = true
	cfg.Users.RegistrationMode = "open"
	registrationEnabled := httptest.NewRecorder()
	page.ServeHTTP(registrationEnabled, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	if registrationEnabled.Code != http.StatusOK || !strings.Contains(registrationEnabled.Body.String(), `href="/server/auth/register"`) {
		t.Fatalf("enabled registration link missing: status=%d body=%s", registrationEnabled.Code, registrationEnabled.Body.String())
	}
	failedLogin := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=missing-user&password=wrong-password&csrf_token="+url.QueryEscape(csrfCookie.Value)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	request.AddCookie(csrfCookie)
	page.ServeHTTP(failedLogin, request)
	if failedLogin.Code != http.StatusUnauthorized || !strings.Contains(failedLogin.Body.String(), "Las credenciales no son válidas.") || !strings.Contains(failedLogin.Body.String(), `href="/server/auth/password/forgot"`) {
		t.Fatalf("localized generic login failure status=%d body=%s", failedLogin.Code, failedLogin.Body.String())
	}
	head := httptest.NewRecorder()
	page.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/server/auth/login", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("login HEAD status=%d body=%q", head.Code, head.Body.String())
	}
}
