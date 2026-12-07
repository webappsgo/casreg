package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func webActionRequest(t *testing.T, page http.Handler, token, csrf, target string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	return response
}

func adminWebActionCSRF(t *testing.T, cfg *config.Config, values url.Values) string {
	t.Helper()
	token, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values.Set("csrf_token", token)
	return token
}

// Lifecycle actions enforce the reason and exact delete-confirmation contracts,
// and valid forms reach the account APIs through the authenticated web flow.
func TestAdminAccountWebActionLifecycleAndDeleteConfirmation(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "secondary", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/administration/admins/{username}/disable", AdminAccountWebAction(cfg, db, "disable"))
	router.Post("/server/administration/admins/{username}/delete", AdminAccountWebAction(cfg, db, "delete"))
	page := protectedAdminPage(cfg, db, router)

	invalid := url.Values{"reason": {"short"}}
	csrf := adminWebActionCSRF(t, cfg, invalid)
	response := webActionRequest(t, page, token, csrf, "/server/administration/admins/secondary/disable", invalid)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/admins?notice=invalid" {
		t.Fatalf("short reason status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var unchanged model.ServerAdmin
	if err := db.First(&unchanged, admin.ID).Error; err != nil || !unchanged.IsActive {
		t.Fatalf("invalid lifecycle form changed account active=%t err=%v", unchanged.IsActive, err)
	}

	disable := url.Values{"reason": {"Repeated abuse reports"}}
	csrf = adminWebActionCSRF(t, cfg, disable)
	response = webActionRequest(t, page, token, csrf, "/server/administration/admins/secondary/disable", disable)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/admins?notice=updated" {
		t.Fatalf("disable status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if err := db.First(&unchanged, admin.ID).Error; err != nil || unchanged.IsActive {
		t.Fatalf("valid lifecycle form did not disable account active=%t err=%v", unchanged.IsActive, err)
	}

	wrongConfirmation := url.Values{"confirm": {"Secondary"}}
	csrf = adminWebActionCSRF(t, cfg, wrongConfirmation)
	response = webActionRequest(t, page, token, csrf, "/server/administration/admins/secondary/delete", wrongConfirmation)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("wrong delete confirmation status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if err := db.First(&unchanged, admin.ID).Error; err != nil {
		t.Fatalf("wrong confirmation deleted administrator: %v", err)
	}
}

// Compliance forms persist valid standards, generate reports, and reject malformed
// booleans before any API state is changed.
func TestAdminComplianceWebActionAdapters(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	if err := db.AutoMigrate(&model.AuditLog{}, &model.ComplianceReport{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/administration/compliance/standards", AdminComplianceStandardsWeb(cfg, db))
	router.Post("/server/administration/compliance/report", AdminComplianceReportWebAction(cfg, db))
	page := protectedAdminPage(cfg, db, router)

	bad := url.Values{"standard": {"gdpr"}, "enabled": {"maybe"}}
	csrf := adminWebActionCSRF(t, cfg, bad)
	response := webActionRequest(t, page, token, csrf, "/server/administration/compliance/standards", bad)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("invalid standard form status=%d location=%q", response.Code, response.Header().Get("Location"))
	}

	standard := url.Values{"standard": {"gdpr"}, "enabled": {"true"}}
	csrf = adminWebActionCSRF(t, cfg, standard)
	response = webActionRequest(t, page, token, csrf, "/server/administration/compliance/standards", standard)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=saved") || !enabledCompliance(cfg, "gdpr") {
		t.Fatalf("valid standard form status=%d location=%q enabled=%t", response.Code, response.Header().Get("Location"), enabledCompliance(cfg, "gdpr"))
	}

	report := url.Values{"standard": {"gdpr"}}
	csrf = adminWebActionCSRF(t, cfg, report)
	response = webActionRequest(t, page, token, csrf, "/server/administration/compliance/report", report)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=report-queued") {
		t.Fatalf("report form status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var reports int64
	if err := db.Model(&model.ComplianceReport{}).Where("standard = ?", "gdpr").Count(&reports).Error; err != nil || reports != 1 {
		t.Fatalf("report rows=%d err=%v", reports, err)
	}
}

// Moderation form adapters exercise role assignment, session revocation,
// deletion validation, and the safe unavailable-email response for resets.
func TestAdminModerationWebActionAdapters(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}, &model.ServerRole{}, &model.UserDeletion{}); err != nil {
		t.Fatal(err)
	}
	user := createAdminPageFlowUser(t, db, "moderated-user", "user@example.test")
	role := model.ServerRole{Name: "reviewer"}
	if err := db.Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-time.Minute)
	session := model.UserSession{UserID: user.ID, TokenHash: "moderation-session", StartedAt: started, LastActiveAt: started, ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/administration/moderation/users/{id}/delete", AdminModerationAction(cfg, db, "delete"))
	router.Post("/server/administration/moderation/users/{id}/role", AdminModerationAction(cfg, db, "role"))
	router.Post("/server/administration/moderation/users/{id}/sessions/revoke", AdminModerationAction(cfg, db, "sessions/revoke"))
	router.Post("/server/administration/moderation/users/{id}/password-reset", AdminModerationAction(cfg, db, "password-reset"))
	page := protectedAdminPage(cfg, db, router)

	roleForm := url.Values{"role": {"reviewer"}}
	csrf := adminWebActionCSRF(t, cfg, roleForm)
	response := webActionRequest(t, page, token, csrf, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)+"/role", roleForm)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=updated") {
		t.Fatalf("role form status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var updated model.User
	if err := db.First(&updated, user.ID).Error; err != nil || updated.Role != "reviewer" || updated.RoleID != role.ID {
		t.Fatalf("role adapter result role=%q role_id=%v err=%v", updated.Role, updated.RoleID, err)
	}

	revoke := url.Values{}
	csrf = adminWebActionCSRF(t, cfg, revoke)
	response = webActionRequest(t, page, token, csrf, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)+"/sessions/revoke", revoke)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=updated") {
		t.Fatalf("session revoke status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if err := db.First(&session, session.ID).Error; err != nil || session.RevokedAt == nil {
		t.Fatalf("session was not revoked: revoked_at=%v err=%v", session.RevokedAt, err)
	}

	reset := url.Values{"reason": {"Requested by the account owner"}}
	csrf = adminWebActionCSRF(t, cfg, reset)
	response = webActionRequest(t, page, token, csrf, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)+"/password-reset", reset)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=failed") || strings.Contains(response.Body.String(), "reset") {
		t.Fatalf("unavailable reset adapter status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}

	badDelete := url.Values{"confirm": {"not-the-username"}, "reason": {"Requested account deletion"}}
	csrf = adminWebActionCSRF(t, cfg, badDelete)
	response = webActionRequest(t, page, token, csrf, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)+"/delete", badDelete)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("invalid delete adapter status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if err := db.First(&updated, user.ID).Error; err != nil || updated.Status == "deleted" {
		t.Fatalf("invalid delete form changed user status=%q err=%v", updated.Status, err)
	}

	deleteForm := url.Values{"confirm": {user.Username}, "reason": {"Requested account deletion"}}
	csrf = adminWebActionCSRF(t, cfg, deleteForm)
	response = webActionRequest(t, page, token, csrf, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)+"/delete", deleteForm)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=deleted") {
		t.Fatalf("confirmed delete status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if err := db.First(&updated, user.ID).Error; err != nil || updated.Status != "deleted" || updated.IsActive {
		t.Fatalf("confirmed delete status=%q active=%t err=%v", updated.Status, updated.IsActive, err)
	}
	var deletion model.UserDeletion
	if err := db.Where("user_id = ?", user.ID).First(&deletion).Error; err != nil || deletion.Reason != "Requested account deletion" {
		t.Fatalf("deletion record reason=%q err=%v", deletion.Reason, err)
	}
}

// DNS credentials are submitted through the write-only form and secrets never
// appear in redirect output or audit descriptions.
func TestAdminDNSCredentialsWebAdapterIsWriteOnly(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	if err := admin.SetPassword("correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}, &model.AppSecret{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/administration/ssl/dns-credentials", AdminDNSCredentialsWeb(cfg, db, &sslRuntimeStub{managed: true}))
	page := protectedAdminPage(cfg, db, router)
	values := url.Values{"current_password": {"correct-horse-battery"}, "dns_credentials": {"CF_DNS_API_TOKEN=web-form-secret"}}
	csrf := adminWebActionCSRF(t, cfg, values)
	response := webActionRequest(t, page, token, csrf, "/server/administration/ssl/dns-credentials", values)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "notice=saved") || strings.Contains(response.Body.String(), "web-form-secret") {
		t.Fatalf("credential form status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "web-form-secret" {
		t.Fatalf("credential field was not adapted: %v", cfg.Server.LetsEncrypt.DNSCredentials)
	}
	var audit model.AuditLog
	if err := db.Where("entity_name = ?", "dns_credentials").First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(audit.Description, "web-form-secret") || strings.Contains(audit.Metadata, "web-form-secret") {
		t.Fatalf("credential secret leaked into audit: %+v", audit)
	}
}

// Public privacy and announcement actions accept only same-site return paths,
// respect the configured CCPA switch, and make announcement dismissal bounded
// and idempotent.
func TestPublicPrivacyAndAnnouncementReturnSafety(t *testing.T) {
	for _, test := range []struct {
		name, returnTo, want string
	}{
		{name: "same-site path", returnTo: "/account?tab=privacy", want: "/account?tab=privacy"},
		{name: "protocol relative", returnTo: "//attacker.example.com/path", want: "/fallback"},
		{name: "absolute external", returnTo: "https://attacker.example.com/path", want: "/fallback"},
		{name: "empty", returnTo: "", want: "/fallback"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/ccpa", strings.NewReader("return_to="+url.QueryEscape(test.returnTo)))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if got := safePageReturn(request, "/fallback"); got != test.want {
				t.Fatalf("safePageReturn(%q)=%q want %q", test.returnTo, got, test.want)
			}
		})
	}

	cfg := &config.Config{Privacy: config.PrivacyConfig{DataSold: true}}
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/ccpa", strings.NewReader("ccpa_opt_out=true&return_to=%2Faccount"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Host", "registry.example.com")
	response := httptest.NewRecorder()
	PublicCCPAOptOut(cfg).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/account" {
		t.Fatalf("CCPA opt-out status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	cookie := response.Result().Cookies()
	byName := make(map[string]*http.Cookie, len(cookie))
	for _, item := range cookie {
		byName[item.Name] = item
	}
	if len(byName) != 2 || byName["ccpa_opt_out"] == nil || byName["ccpa_opt_out"].Value != "true" || byName["ccpa_opt_out"].MaxAge <= 0 || !byName["ccpa_opt_out"].Secure || byName["cookie_consent"] == nil {
		t.Fatalf("opt-out cookie=%+v", cookie)
	}
	var downgraded guestConsent
	decoded, err := url.PathUnescape(byName["cookie_consent"].Value)
	if err != nil || json.Unmarshal([]byte(decoded), &downgraded) != nil || !downgraded.Essential || downgraded.Preferences || downgraded.Analytics {
		t.Fatalf("opt-out consent cookie=%+v", byName["cookie_consent"])
	}

	request = httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/ccpa", strings.NewReader("ccpa_opt_out=false&return_to=%2F%2Fevil.example.com"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	PublicCCPAOptOut(cfg).ServeHTTP(response, request)
	cleared := response.Result().Cookies()
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy#ccpa-opt-out" || len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Fatalf("opt-out clear status=%d location=%q cookie=%+v", response.Code, response.Header().Get("Location"), cleared)
	}
	cfg.Privacy.DataSold = false
	response = httptest.NewRecorder()
	PublicCCPAOptOut(cfg).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled CCPA endpoint status=%d", response.Code)
	}
}

func TestGuestGPCOptOutOverridesStoredConsent(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)})
	request.Header.Set("Sec-GPC", "1")
	if !guestGPCOptOut(request) || !guestCCPAOptOut(request) {
		t.Fatal("Sec-GPC was not recognized as an opt-out")
	}
	consent := readGuestConsent(request)
	if !consent.Essential || consent.Preferences || consent.Analytics {
		t.Fatalf("GPC consent=%+v", consent)
	}
}

func TestPublicAnnouncementDismissIsIdempotentAndSameSite(t *testing.T) {
	db, cfg, _, _ := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	settings := announcementsSettings{Enabled: true, Messages: []adminAnnouncement{{ID: "maintenance", Type: "info", Dismissible: true}, {ID: "required", Type: "warning", Dismissible: false}}}
	if err := writeAdminWebJSON(cfg, db, "announcements", settings); err != nil {
		t.Fatal(err)
	}
	dismiss := PublicAnnouncementDismiss(cfg, db)
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/announcements/dismiss", strings.NewReader("id=maintenance&return_to=%2Fimages"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Host", "registry.example.com")
	response := httptest.NewRecorder()
	dismiss.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/images" {
		t.Fatalf("dismiss status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != "maintenance" || !cookies[0].HttpOnly {
		t.Fatalf("dismiss cookie=%+v", cookies)
	}

	request = httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/announcements/dismiss", strings.NewReader("id=maintenance&return_to=%2F%2Fevil.example.com"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "other,maintenance"})
	response = httptest.NewRecorder()
	dismiss.ServeHTTP(response, request)
	cookies = response.Result().Cookies()
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" || len(cookies) != 1 || cookies[0].Value != "other,maintenance" {
		t.Fatalf("repeat dismiss status=%d location=%q cookie=%+v", response.Code, response.Header().Get("Location"), cookies)
	}

	request = httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/announcements/dismiss", strings.NewReader("id=required"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	dismiss.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-dismissible announcement status=%d", response.Code)
	}
}
