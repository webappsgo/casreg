package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
	"testing/fstest"
)

func TestSecurityReportAdminPageAuditsDecryptionAndListsMetadata(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:security-report-admin-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.SecurityReport{}, &model.SecurityThanks{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := "adm_security_report_test_token"
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(credential), ExpiresAt: admin.CreatedAt.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	key := []byte("01234567890123456789012345678901")
	body, _ := json.Marshal(map[string]any{"vulnerability_summary": "Stored summary", "steps_to_reproduce": "private steps"})
	contact, _ := json.Marshal(map[string]string{"email": "researcher@example.test"})
	bodyEnc, err := encryptSecurityBlob(key, body)
	if err != nil {
		t.Fatal(err)
	}
	contactEnc, err := encryptSecurityBlob(key, contact)
	if err != nil {
		t.Fatal(err)
	}
	report := model.SecurityReport{TrackingID: "sec_test1234567890", Severity: "high", Component: "API", Status: "received", BodyEnc: bodyEnc, BodyAlg: "aes-256-gcm", ContactEnc: contactEnc, TokenHash: strings.Repeat("a", 64)}
	if err := db.Create(&report).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Get("/server/{admin_path}/security/reports", SecurityReportAdminPage(cfg, db, server.Assets))
	router.Get("/server/{admin_path}/security/reports/{tracking_id}", SecurityReportAdminPage(cfg, db, server.Assets))
	apiReports := SecurityReportAdminAPI(cfg, db)
	router.Get("/api/v1/server/{admin_path}/security/reports", apiReports)
	router.Get("/api/v1/server/{admin_path}/security/reports/{tracking_id}", apiReports)
	router.Patch("/api/v1/server/{admin_path}/security/reports/{tracking_id}", apiReports)
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+credential)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: credential})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	listed := request("/server/administration/security/reports")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "Stored summary") || !strings.Contains(listed.Body.String(), i18n.FormatTimeForRequest(report.CreatedAt, "en", cfg.Server.Timezone, false)) {
		t.Fatalf("security report list = %d %s", listed.Code, listed.Body.String())
	}
	detail := request("/server/administration/security/reports/" + report.TrackingID)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "private steps") || !strings.Contains(detail.Body.String(), "researcher@example.test") {
		t.Fatalf("security report detail = %d %s", detail.Code, detail.Body.String())
	}
	var audit model.AuditLog
	if err := db.Where("action = ? AND entity_name = ?", "security.report_viewed", report.TrackingID).First(&audit).Error; err != nil {
		t.Fatalf("decryption audit missing: %v", err)
	}
	if strings.Contains(audit.Description, "private steps") || strings.Contains(audit.Description, "researcher@example.test") {
		t.Fatal("report content or researcher PII was written to the audit log")
	}
	apiList := request("/api/v1/server/administration/security/reports")
	if apiList.Code != http.StatusOK || strings.Contains(apiList.Body.String(), "private steps") || strings.Contains(apiList.Body.String(), "researcher@example.test") {
		t.Fatalf("security report API list = %d %s", apiList.Code, apiList.Body.String())
	}
	apiDetail := request("/api/v1/server/administration/security/reports/" + report.TrackingID)
	if apiDetail.Code != http.StatusOK || !strings.Contains(apiDetail.Body.String(), "private steps") || strings.Contains(apiDetail.Body.String(), "researcher@example.test") {
		t.Fatalf("security report API detail = %d %s", apiDetail.Code, apiDetail.Body.String())
	}
	update := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/reports/"+report.TrackingID, strings.NewReader(`{"status":"triaged","severity":"medium","researcher_comment":"We are reviewing this report.","disclosure_date":"2026-12-15"}`))
	update.Header.Set("Authorization", "Bearer "+credential)
	update.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	router.ServeHTTP(updated, update)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status": "triaged"`) {
		t.Fatalf("security report API update = %d %s", updated.Code, updated.Body.String())
	}
}

func TestSecurityReportTransitionsOnlyMoveForward(t *testing.T) {
	for _, testCase := range []struct {
		current string
		next    string
		valid   bool
	}{{"received", "triaged", true}, {"triaged", "received", false}, {"confirmed", "wont_fix", true}, {"disclosed", "patching", false}, {"wont_fix", "wont_fix", false}} {
		if got := validSecurityReportTransition(testCase.current, testCase.next); got != testCase.valid {
			t.Errorf("validSecurityReportTransition(%q, %q) = %v, want %v", testCase.current, testCase.next, got, testCase.valid)
		}
	}
}

func TestDisclosingSecurityReportWritesResearcherThanks(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:security-report-disclosure-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SecurityReport{}, &model.SecurityThanks{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	credit := "Researcher handle"
	report := model.SecurityReport{TrackingID: "sec_disclose123456", Severity: "high", Status: "patching", BodyEnc: []byte{1}, BodyAlg: "aes-256-gcm", ContactEnc: []byte{1}, TokenHash: strings.Repeat("b", 64), CreditPref: "handle", CreditName: &credit}
	if err := db.Create(&report).Error; err != nil {
		t.Fatal(err)
	}
	admin := &model.ServerAdmin{Base: model.Base{ID: 7}, Username: "operator"}
	form := url.Values{"status": {"disclosed"}, "severity": {"critical"}, "researcher_comment": {"A fix is available."}, "disclosure_date": {"2026-12-03"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/reports/"+report.TrackingID, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router := chi.NewRouter()
	router.Post("/server/administration/security/reports/{tracking_id}", func(w http.ResponseWriter, r *http.Request) {
		if err := updateSecurityReport(&config.Config{}, db, r, admin); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("disclosure update status = %d body=%s", response.Code, response.Body.String())
	}
	var thanks model.SecurityThanks
	if err := db.First(&thanks, "tracking_id = ?", report.TrackingID).Error; err != nil {
		t.Fatalf("security thanks record missing: %v", err)
	}
	if thanks.Credit != credit || thanks.Severity != "critical" || thanks.Handle == nil || *thanks.Handle != credit {
		t.Fatalf("security thanks row = %#v", thanks)
	}
	var updated model.SecurityReport
	if err := db.First(&updated, "tracking_id = ?", report.TrackingID).Error; err != nil || updated.Status != "disclosed" || updated.ClosedAt == nil || updated.ResearcherComment != "A fix is available." {
		t.Fatalf("updated security report = %#v, error=%v", updated, err)
	}
}

func TestSecurityReportStatusLinkIsHTMLOnlyAndOneReadPerUTCDate(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:security-report-status-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SecurityReport{}); err != nil {
		t.Fatal(err)
	}
	token := "one-time-status-token"
	digest := sha256.Sum256([]byte(token))
	if err := db.Create(&model.SecurityReport{TrackingID: "sec_status12345678", Severity: "medium", Status: "wont_fix", BodyEnc: []byte{1}, BodyAlg: "aes-256-gcm", ContactEnc: []byte{1}, TokenHash: hex.EncodeToString(digest[:])}).Error; err != nil {
		t.Fatal(err)
	}
	assets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}{{.StatusCode}}{{.SecurityStatus}}{{end}}`)}}
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}
	handler := SecurityReportStatusPage(cfg, db, assets)
	router := chi.NewRouter()
	router.Get("/server/security/report/{tracking_id}", handler)
	router.Head("/server/security/report/{tracking_id}", HeadOnly(handler))
	request := func(method, accept string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/server/security/report/sec_status12345678?token="+token, nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	jsonResponse := request(http.MethodGet, "application/json")
	if jsonResponse.Code != http.StatusNotAcceptable {
		t.Fatalf("JSON status link response = %d %s", jsonResponse.Code, jsonResponse.Body.String())
	}
	head := request(http.MethodHead, "")
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD status response = %d %q", head.Code, head.Body.String())
	}
	first := request(http.MethodGet, "")
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), "Won&#39;t Fix") || first.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status response = %d %s", first.Code, first.Body.String())
	}
	second := request(http.MethodGet, "")
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("reused status link response = %d", second.Code)
	}
	invalid := httptest.NewRecorder()
	invalidRequest := httptest.NewRequest(http.MethodGet, "/server/security/report/sec_status12345678?token=invalid-status-token", nil)
	router.ServeHTTP(invalid, invalidRequest)
	if invalid.Code != http.StatusNotFound || invalid.Header().Get("Cache-Control") != "no-store" || invalid.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(invalid.Body.String(), "404") || strings.Contains(invalid.Body.String(), "invalid-status-token") {
		t.Fatalf("invalid status link response = %d %v %s", invalid.Code, invalid.Header(), invalid.Body.String())
	}
}

func TestSecurityReportAdminAPIRejectsUnauthenticatedAndInvalidRequests(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:security-report-validation-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.SecurityReport{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	api := SecurityReportAdminAPI(cfg, db)
	unauthenticated := httptest.NewRecorder()
	api.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d, want %d", unauthenticated.Code, http.StatusUnauthorized)
	}
	unavailable := httptest.NewRecorder()
	SecurityReportAdminAPI(nil, db).ServeHTTP(unavailable, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports", nil))
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatal("nil configuration did not return service unavailable")
	}
	admin := model.ServerAdmin{Username: "operator", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := "adm_security_validation_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Get("/api/v1/server/{admin_path}/security/reports", api)
	router.Patch("/api/v1/server/{admin_path}/security/reports", api)
	for _, testCase := range []struct {
		name       string
		path       string
		method     string
		wantStatus int
		want       string
	}{
		{name: "invalid status filter", path: "/api/v1/server/administration/security/reports?status=unknown", method: http.MethodGet, wantStatus: http.StatusUnprocessableEntity, want: "VALIDATION_FAILED"},
		{name: "invalid page", path: "/api/v1/server/administration/security/reports?page=0", method: http.MethodGet, wantStatus: http.StatusUnprocessableEntity, want: "VALIDATION_FAILED"},
		{name: "oversized page size", path: "/api/v1/server/administration/security/reports?per_page=101", method: http.MethodGet, wantStatus: http.StatusUnprocessableEntity, want: "VALIDATION_FAILED"},
		{name: "patch list route", path: "/api/v1/server/administration/security/reports", method: http.MethodPatch, wantStatus: http.StatusMethodNotAllowed, want: "METHOD_NOT_ALLOWED"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(testCase.method, testCase.path, nil)
			request.Header.Set("Authorization", "Bearer "+credential)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != testCase.wantStatus || !strings.Contains(response.Body.String(), testCase.want) {
				t.Fatalf("status=%d body=%s; want status=%d containing %q", response.Code, response.Body.String(), testCase.wantStatus, testCase.want)
			}
		})
	}
}
