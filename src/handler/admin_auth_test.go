package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

func TestServerAdminSetupAndLoginUseCSRFAndSeparateAccounts(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-flow-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.User{}, &model.EmailVerification{}, &model.AdminSession{}, &model.ServerSetupProgress{}, &model.ServerAdminAPIToken{}, &model.AppSecret{}, &model.TOTPSecret{}, &model.TOTPEnrollment{}, &model.TOTPRecoveryKey{}, &model.Passkey{}, &model.PasskeyChallenge{}, &model.PendingPasskey{}, &model.AdminNotification{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	setupToken, err := model.EnsureSetupToken(db, cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	setup := chi.NewRouter()
	setup.Use(middleware.Security(cfg))
	setupPath := "/server/administration/setup"
	setup.Handle(setupPath, ServerAdminSetup(cfg, db, server.Assets))
	for _, action := range []string{"account", "token", "config", "security", "services", "complete"} {
		setup.Post(setupPath+"/"+action, ServerAdminSetupWebAction(cfg, db, server.Assets, action))
	}
	setupPage := httptest.NewRecorder()
	setup.ServeHTTP(setupPage, httptest.NewRequest(http.MethodGet, setupPath, nil))
	csrfCookie := findCookie(t, setupPage.Result().Cookies(), "csrf_token")
	if setupPage.Code != http.StatusOK || !strings.Contains(setupPage.Body.String(), `name="setup_token"`) {
		t.Fatalf("setup page did not render a protected form: status=%d body=%s", setupPage.Code, setupPage.Body.String())
	}
	setupResponse := postSetupForm(t, setup, setupPath, url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 1 of 6") || !strings.Contains(setupResponse.Body.String(), `name="password"`) {
		t.Fatalf("setup token did not open step one: status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	account := url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}, "username": {"primary-admin"}, "email": {"primary@example.test"}, "password": {password}, "password_confirm": {password}}
	setupResponse = postSetupForm(t, setup, setupPath+"/account", account, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 2 of 6") {
		t.Fatalf("setup account action status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/token", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), `class="api-token"`) {
		t.Fatalf("setup token action did not reveal the one-time API token: status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/token", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}, "acknowledge_token": {"on"}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 3 of 6") {
		t.Fatalf("setup token acknowledgement status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/config", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}, "application_name": {"casreg"}, "mode": {"production"}, "timezone": {"UTC"}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 4 of 6") {
		t.Fatalf("setup config action status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/security", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 5 of 6") {
		t.Fatalf("setup security action status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/services", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}}, csrfCookie)
	if setupResponse.Code != http.StatusOK || !strings.Contains(setupResponse.Body.String(), "Step 6 of 6") {
		t.Fatalf("setup services action status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}
	csrfCookie = refreshCSRFCookie(setupResponse, csrfCookie)
	setupResponse = postSetupForm(t, setup, setupPath+"/complete", url.Values{"setup_token": {setupToken}, "csrf_token": {csrfCookie.Value}}, csrfCookie)
	if setupResponse.Code != http.StatusSeeOther || setupResponse.Header().Get("Location") != "/server/administration" {
		t.Fatalf("setup completion status=%d location=%q body=%s", setupResponse.Code, setupResponse.Header().Get("Location"), setupResponse.Body.String())
	}
	var admin model.ServerAdmin
	if err := db.Where("username = ?", "primary-admin").First(&admin).Error; err != nil || !admin.IsPrimary || admin.Email != "primary@example.test" || !admin.EmailVerified {
		t.Fatalf("primary server administrator was not created: admin=%+v err=%v", admin, err)
	}
	if err := model.ValidateSetupToken(cfg.ConfigDir, setupToken); err == nil {
		t.Fatal("setup token remained valid after setup completion")
	}

	login := middleware.Security(cfg)(ServerAdminLogin(cfg, db))
	loginPage := httptest.NewRecorder()
	login.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	loginCSRF := findCookie(t, loginPage.Result().Cookies(), "csrf_token")
	loginForm := url.Values{"username": {"primary-admin"}, "password": {password}, "csrf_token": {loginCSRF.Value}}
	loginRequest := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(loginForm.Encode()))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.Header.Set("Accept", "text/html")
	loginRequest.AddCookie(loginCSRF)
	loginResponse := httptest.NewRecorder()
	login.ServeHTTP(loginResponse, loginRequest)
	if loginResponse.Code != http.StatusSeeOther || loginResponse.Header().Get("Location") != "/server/administration" {
		t.Fatalf("login response status=%d location=%q body=%s", loginResponse.Code, loginResponse.Header().Get("Location"), loginResponse.Body.String())
	}
	adminCookie := findCookie(t, loginResponse.Result().Cookies(), middleware.AdminSessionCookie)
	if adminCookie.Value == "" || !adminCookie.HttpOnly || !adminCookie.Secure && loginRequest.TLS != nil || adminCookie.Path != "/" {
		t.Fatalf("admin session cookie has incorrect protections: %+v", adminCookie)
	}
	var session model.AdminSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(adminCookie.Value)).First(&session).Error; err != nil {
		t.Fatalf("admin session was not stored as a hash: %v", err)
	}
}

func TestSharedLoginShowsVersionAndRecoveryLinks(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	invalidPassword := testutil.Credential(t, "")
	cfg := &config.Config{Version: "test-version", Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{AdminPath: "administration"}, Users: config.UsersConfig{Enabled: true}}
	login := ServerAdminLogin(cfg, db)
	page := httptest.NewRecorder()
	login.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Version test-version") || !strings.Contains(page.Body.String(), "Account sign in") || strings.Contains(page.Body.String(), "Forgot your password?") || !strings.Contains(page.Body.String(), `href="/server/about"`) {
		t.Fatalf("normal login page status=%d body=%s", page.Code, page.Body.String())
	}
	failure := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=missing&password="+url.QueryEscape(invalidPassword)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	login.ServeHTTP(failure, request)
	if failure.Code != http.StatusUnauthorized || !strings.Contains(failure.Body.String(), `href="/server/auth/password/forgot"`) || !strings.Contains(failure.Body.String(), "Invalid credentials.") {
		t.Fatalf("failed login page status=%d body=%s", failure.Code, failure.Body.String())
	}
}

func TestSharedServerLoginAcceptsOperatorTokenOnlyAfterSetup(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:operator-login-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.TOTPSecret{}, &model.Passkey{}, &model.AdminNotification{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{OperatorToken: testutil.Credential(t, "adm_")}}
	admin := model.ServerAdmin{Username: "primary-admin", IsPrimary: true, IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("server_token="+url.QueryEscape(cfg.Security.OperatorToken)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	ServerLogin(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("operator token login status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	cookie := findCookie(t, response.Result().Cookies(), middleware.AdminSessionCookie)
	var session model.AdminSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(cookie.Value)).First(&session).Error; err != nil || session.AuthMethod != "server_token" {
		t.Fatalf("operator login session method=%q err=%v", session.AuthMethod, err)
	}
	if err := os.WriteFile(cfg.ConfigDir+"/setup_token.txt", []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	rejected := httptest.NewRecorder()
	retry := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("server_token="+url.QueryEscape(cfg.Security.OperatorToken)))
	retry.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	retry.Header.Set("Accept", "text/html")
	ServerLogin(cfg, db).ServeHTTP(rejected, retry)
	if rejected.Code != http.StatusUnauthorized {
		t.Fatalf("operator token was accepted while setup token remained pending: %d", rejected.Code)
	}
}

func TestServerAdminLogoutRevokesBothSessionsAndExpiresCookies(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.UserSession{}); err != nil {
		t.Fatal(err)
	}
	adminToken := testutil.Credential(t, "")
	userToken := testutil.Credential(t, "")
	now := time.Now().UTC()
	if err := db.Create(&model.AdminSession{AdminID: 1, TokenHash: model.HashSessionToken(adminToken), ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Session(&gorm.Session{NewDB: true, Context: db.Statement.Context}).Create(&model.UserSession{UserID: 1, TokenHash: model.HashSessionToken(userToken), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: userToken})
	response := httptest.NewRecorder()
	ServerAdminLogout(&config.Config{Server: config.ServerConfig{BaseURL: "/registry"}}, db).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/registry/server/auth/login" {
		t.Fatalf("logout response status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var adminSessions int64
	if err := db.Model(&model.AdminSession{}).Where("token_hash = ?", model.HashSessionToken(adminToken)).Count(&adminSessions).Error; err != nil || adminSessions != 0 {
		t.Fatalf("admin session remains after logout: count=%d err=%v", adminSessions, err)
	}
	var userSession model.UserSession
	if err := db.Session(&gorm.Session{NewDB: true, Context: db.Statement.Context}).Where("token_hash = ?", model.HashSessionToken(userToken)).First(&userSession).Error; err != nil || userSession.RevokedAt == nil {
		t.Fatalf("user session was not revoked: session=%+v err=%v", userSession, err)
	}
	for _, name := range []string{middleware.AdminSessionCookie, middleware.UserSessionCookie} {
		cookie := findCookie(t, response.Result().Cookies(), name)
		if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.HttpOnly || cookie.Path != "/" {
			t.Errorf("logout cookie %q was not expired securely: %+v", name, cookie)
		}
	}
}

func TestServerAdminLogoutWithoutSessionCookiesIsIdempotent(t *testing.T) {
	db := identityTestDB(t)
	response := httptest.NewRecorder()
	ServerAdminLogout(&config.Config{}, db).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("cookie-free logout status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if cookies := response.Result().Cookies(); len(cookies) != 2 {
		t.Fatalf("cookie-free logout cleared %d cookies, want 2", len(cookies))
	}
}

func postSetupForm(t *testing.T, router http.Handler, target string, values url.Values, csrf *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrf)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func refreshCSRFCookie(response *httptest.ResponseRecorder, current *http.Cookie) *http.Cookie {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			return cookie
		}
	}
	return current
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response did not set %s cookie", name)
	return nil
}
