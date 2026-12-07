package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestSecondFactorRoutesRejectMissingAndInvalidPartialSessions(t *testing.T) {
	db := identityTestDB(t)
	invalidCredential := testutil.Credential(t, "")
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "admin"}}
	page := ServerAuth2FA(cfg, db, nil)
	get := httptest.NewRecorder()
	page.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil))
	if get.Code != http.StatusSeeOther || get.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("missing browser partial session status=%d location=%q", get.Code, get.Header().Get("Location"))
	}

	invalid := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader("code=000000"))
	request.AddCookie(&http.Cookie{Name: partialSessionCookie, Value: invalidCredential})
	page.ServeHTTP(invalid, request)
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), "invalid or expired") {
		t.Fatalf("invalid browser partial session status=%d body=%s", invalid.Code, invalid.Body.String())
	}

	api := httptest.NewRecorder()
	ServerAuth2FAAPI(cfg, db).ServeHTTP(api, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", strings.NewReader(`{"partial_token":"`+invalidCredential+`","code":"000000"}`)))
	if api.Code != http.StatusUnauthorized || !strings.Contains(api.Body.String(), "INVALID_CREDENTIALS") {
		t.Fatalf("invalid API partial session status=%d body=%s", api.Code, api.Body.String())
	}

	recovery := httptest.NewRecorder()
	ServerAuthRecovery(cfg, db, true).ServeHTTP(recovery, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/recovery/use", strings.NewReader(`{"partial_token":"`+invalidCredential+`","recovery_key":"`+testutil.Credential(t, "")+`"}`)))
	if recovery.Code != http.StatusUnauthorized || !strings.Contains(recovery.Body.String(), "INVALID_CREDENTIALS") {
		t.Fatalf("invalid recovery session status=%d body=%s", recovery.Code, recovery.Body.String())
	}
}

func TestSecondFactorFormUsesPartialCookieAndCSRF(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "ar"}}}
	handler := ServerAuth2FA(cfg, db, nil)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/2fa?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: partialSessionCookie, Value: testutil.Credential(t, "")})
	response := httptest.NewRecorder()
	middleware.Security(&config.Config{Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}})(handler).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `lang="ar" dir="rtl"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) || !strings.Contains(response.Body.String(), `name="recovery_key"`) || !strings.Contains(response.Body.String(), `/static/css/common.css?v=`) {
		t.Fatalf("second-factor form status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("second-factor page cache policy=%q", response.Header().Get("Cache-Control"))
	}
}

func TestRecoveryUsePageRequiresPartialSession(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	page := middleware.Security(cfg)(ServerAuthRecovery(cfg, db, false))
	missing := httptest.NewRecorder()
	page.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/server/auth/recovery/use", nil))
	if missing.Code != http.StatusSeeOther || missing.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("missing recovery session status=%d location=%q", missing.Code, missing.Header().Get("Location"))
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/recovery/use", nil)
	request.AddCookie(&http.Cookie{Name: partialSessionCookie, Value: testutil.Credential(t, "")})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `action="/server/auth/recovery/use"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("recovery page status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestBrowserRecoveryCreatesSessionAndConsumesPartialToken(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "browser-recovery", Email: "browser-recovery@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.TOTPSecret{UserType: "user", UserID: user.ID, Secret: "not-used-by-recovery", State: "active", BackupCodes: "[]"}).Error; err != nil {
		t.Fatal(err)
	}
	recoveryKey := strings.ToUpper(testutil.Credential(t, "")[:10])
	if err := db.Create(&model.RecoveryKey{UserType: "user", UserID: user.ID, SetID: "browser-recovery-set", KeyHash: model.HashToken(strings.ToLower(recoveryKey)), State: "active", CreatedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	partial, err := model.CreatePartialSession(db, "user", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", strings.NewReader("csrf_token="+testutil.Credential(t, "")+"&recovery_key="+recoveryKey))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: partialSessionCookie, Value: partial})
	response := httptest.NewRecorder()
	ServerAuthRecovery(&config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}, db, false).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users" {
		t.Fatalf("browser recovery status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if response.Result().Cookies() == nil || len(response.Result().Cookies()) < 2 {
		t.Fatalf("browser recovery did not establish and clear session cookies: %v", response.Result().Cookies())
	}
	var sessions int64
	if err := db.Model(&model.UserSession{}).Count(&sessions).Error; err != nil || sessions != 1 {
		t.Fatalf("browser recovery created %d sessions: %v", sessions, err)
	}
}

func TestUserBrowserSessionStoresValidatedClientMetadata(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "metadata-user", Email: "metadata-user@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", nil)
	request.RemoteAddr = "198.51.100.26:4312"
	request.Header.Set("X-Forwarded-For", "203.0.113.26")
	request.Header.Set("User-Agent", "validated-browser")
	proxy := middleware.ProxyHeaders(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := issueBrowserSession(w, r, cfg, db, "user", user.ID, "totp"); err != nil {
			t.Errorf("issue browser session: %v", err)
		}
	}))
	proxy.ServeHTTP(httptest.NewRecorder(), request)
	var session model.UserSession
	if err := db.Where("user_id = ?", user.ID).First(&session).Error; err != nil {
		t.Fatal(err)
	}
	if session.IPAddress != "198.51.100.26" || session.UserAgent != "validated-browser" || session.Location != "" || session.TokenHash == "" {
		t.Fatalf("user session metadata = %+v", session)
	}
}
