package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestConsentBannerRendersOnlyForUnacknowledgedPublicHTML(t *testing.T) {
	cfg := testConsentConfig()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><div class="banner-dock" id="banner-dock" aria-live="polite"></div>Public page</body></html>`))
	})
	handler := ConsentBanner(cfg)(next)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	dockStart := strings.Index(body, `<div class="banner-dock"`)
	dockEnd := strings.Index(body, `</div>Public page`)
	consentStart := strings.Index(body, `id="cookie-consent"`)
	if response.Code != http.StatusOK || dockStart < 0 || dockEnd < 0 || consentStart < dockStart || consentStart > dockEnd || !strings.Contains(body, `action="/server/consent"`) {
		t.Fatalf("banner missing or outside the dock: status=%d body=%s", response.Code, body)
	}
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("personalized response cache policy = %q", response.Header().Get("Cache-Control"))
	}

	for _, path := range []string{"/server/preferences", "/server/administration/settings", "/api/v1/server/health"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if strings.Contains(response.Body.String(), `id="cookie-consent"`) {
			t.Errorf("banner unexpectedly rendered on %s", path)
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":false,"analytics":false,"timestamp":1}`)})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), `id="cookie-consent"`) {
		t.Fatal("banner rendered despite valid consent")
	}
}

func TestConsentHandlerStoresConfiguredChoicesAndSafeRedirect(t *testing.T) {
	cfg := testConsentConfig()
	cfg.Privacy.Cookies.AnalyticsEnabled = false
	db := consentTestDB(t)
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=accept"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "https://attacker.example.com/path")
	response := httptest.NewRecorder()
	ConsentHandler(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("unsafe redirect accepted: status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	cookie := response.Result().Cookies()[0]
	if cookie.Name != "cookie_consent" || !cookie.HttpOnly || cookie.MaxAge != 31536000 {
		t.Fatalf("unexpected consent cookie: %#v", cookie)
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	var consent guestConsent
	if err := json.Unmarshal([]byte(decoded), &consent); err != nil {
		t.Fatal(err)
	}
	if !consent.Essential || !consent.Preferences || consent.Analytics || consent.Timestamp == 0 {
		t.Fatalf("unexpected accepted consent: %#v", consent)
	}
	var audit model.AuditLog
	if err := db.Where("action = ?", "compliance.consent_updated").First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(audit.Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if audit.ActorKind != "anonymous" || audit.ActorID != 0 || audit.Category != model.AuditCategoryCompliance || metadata["consent_type"] != "cookie_consent" || metadata["policy_version"] != "1" {
		t.Fatalf("consent audit event is incomplete: audit=%+v metadata=%v", audit, metadata)
	}
}

func TestConsentHandlerHonorsGPCOverAcceptedChoice(t *testing.T) {
	cfg := testConsentConfig()
	db := consentTestDB(t)
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=accept"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-GPC", "1")
	response := httptest.NewRecorder()
	ConsentHandler(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("GPC consent status=%d body=%s", response.Code, response.Body.String())
	}
	cookie := response.Result().Cookies()[0]
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	var consent guestConsent
	if json.Unmarshal([]byte(decoded), &consent) != nil || !consent.Essential || consent.Preferences || consent.Analytics {
		t.Fatalf("GPC consent=%+v", consent)
	}
}

func TestAuthenticatedWebConsentAppendsAccountHistory(t *testing.T) {
	cfg := testConsentConfig()
	db := consentTestDB(t)
	user := model.User{Username: "web-consent", Email: "web-consent@example.test", PasswordHash: "hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	if err := recordConsentUpdate(cfg, db, request, guestConsent{Essential: true, Preferences: true}); err != nil {
		t.Fatal(err)
	}
	latest, history, err := model.UserConsentHistory(db, user.ID)
	if err != nil || len(history) != 2 || !latest["preferences"] || latest["analytics"] || history[0].Source != "web_consent" {
		t.Fatalf("latest=%v history=%+v err=%v", latest, history, err)
	}
}

func TestConsentHandlerRejectsInvalidChoiceAndAllowsOnlyLocalReferrer(t *testing.T) {
	cfg := testConsentConfig()
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=unknown"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ConsentHandler(cfg, nil).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid choice status = %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Referer", "//attacker.example.com/path")
	if got := safeConsentRedirect(request); got != "/" {
		t.Fatalf("protocol-relative redirect = %q", got)
	}
	request.Header.Set("Referer", "http://example.com/server/privacy?from=consent")
	if got := safeConsentRedirect(request); got != "/server/privacy?from=consent" {
		t.Fatalf("local redirect = %q", got)
	}
}

func TestConsentBannerFormUsesSecurityMiddlewareCSRFToken(t *testing.T) {
	cfg := testConsentConfig()
	cfg.Security.CSRFSecret = "test-secret-for-csrf"
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>Page</body></html>"))
	})
	handler := middleware.Security(cfg)(ConsentBanner(cfg)(next))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	var csrf string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if csrf == "" || !strings.Contains(response.Body.String(), `name="csrf_token" value="`+csrf+`"`) {
		t.Fatalf("banner did not receive the CSRF cookie token: %q", response.Body.String())
	}
}

func TestConsentPostRequiresCSRFAndPersistsAfterValidation(t *testing.T) {
	cfg := testConsentConfig()
	cfg.Security.CSRFSecret = "csrf-consent-test-secret"
	db := consentTestDB(t)
	endpoint := middleware.Security(cfg)(ConsentHandler(cfg, db))
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=accept"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || len(response.Result().Cookies()) != 0 {
		t.Fatalf("consent without CSRF status=%d cookies=%v", response.Code, response.Result().Cookies())
	}
	var count int64
	if err := db.Model(&model.AuditLog{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("invalid CSRF request created audit event count=%d err=%v", count, err)
	}

	token, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=decline&csrf_token="+url.QueryEscape(token)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	response = httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("valid consent POST status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if response.Result().Cookies()[0].Name != "cookie_consent" {
		t.Fatalf("consent cookie not set: %v", response.Result().Cookies())
	}
	if err := db.Model(&model.AuditLog{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("valid consent audit event count=%d err=%v", count, err)
	}
}

func testConsentConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{AdminPath: "administration"},
		Privacy: config.PrivacyConfig{
			Consent: config.PrivacyConsentConfig{
				ShowUntilAcknowledged: true, Message: "Consent message", PolicyText: "Privacy Policy",
				PolicyURL: "/server/privacy", DeclineText: "Decline", AcceptText: "I Agree", ShowPreferences: true, PreferencesText: "Manage Preferences",
			},
			Cookies: config.PrivacyCookiesConfig{PreferencesEnabled: true, AnalyticsEnabled: true},
		},
	}
}

func consentTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserConsent{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}
