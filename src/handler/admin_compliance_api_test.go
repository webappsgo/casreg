package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestBreachDeadlineUsesStrictestApplicableWindow(t *testing.T) {
	discovered := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := breachDeadline("high", discovered, []string{"gdpr"}); !got.Equal(discovered.Add(24 * time.Hour)) {
		t.Fatalf("high deadline = %s", got)
	}
	if got := breachDeadline("medium", discovered, []string{"gdpr"}); !got.Equal(discovered.Add(72 * time.Hour)) {
		t.Fatalf("medium deadline = %s", got)
	}
	if got := breachDeadline("critical", discovered, []string{"gdpr"}); !got.Equal(discovered) {
		t.Fatalf("critical deadline = %s", got)
	}
}

func TestBreachStatusTransitionsAreMonotonic(t *testing.T) {
	sequence := []model.BreachStatus{model.BreachDetected, model.BreachInvestigating, model.BreachContained, model.BreachNotifying, model.BreachRemediated, model.BreachResolved}
	for i, status := range sequence {
		if !validBreachStatus(status) || breachStatusRank(status) != i+1 {
			t.Fatalf("unexpected rank for %q", status)
		}
		if i > 0 && breachStatusRank(status) <= breachStatusRank(sequence[i-1]) {
			t.Fatalf("transition to %q is not forward", status)
		}
	}
	if validBreachStatus("unknown") {
		t.Fatal("unknown status was accepted")
	}
}

func TestComplianceStandardsReportAndAuditRoutes(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ComplianceReport{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := newComplianceAPIRouter(cfg, db)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	unauthorized := httptest.NewRecorder()
	AdminComplianceStatusAPI(cfg, db).ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status request = %d, want 401", unauthorized.Code)
	}

	standards := request(http.MethodGet, "/standards", "")
	if standards.Code != http.StatusOK || !strings.Contains(standards.Body.String(), `"standard": "gdpr"`) {
		t.Fatalf("standards status=%d body=%s", standards.Code, standards.Body.String())
	}
	updated := request(http.MethodPost, "/standards", `{"standard":" GDPR ","enabled":true}`)
	if updated.Code != http.StatusOK || !cfg.Compliance.GDPR {
		t.Fatalf("standard update status=%d gdpr=%t body=%s", updated.Code, cfg.Compliance.GDPR, updated.Body.String())
	}
	invalid := request(http.MethodPost, "/standards", `{"standard":"unknown","enabled":true}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported standard status=%d body=%s", invalid.Code, invalid.Body.String())
	}

	reportResponse := request(http.MethodPost, "/reports", `{"standard":"gdpr"}`)
	if reportResponse.Code != http.StatusAccepted {
		t.Fatalf("report creation status=%d body=%s", reportResponse.Code, reportResponse.Body.String())
	}
	var reportResult struct {
		Data struct {
			ReportID string `json:"report_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(reportResponse.Body.Bytes(), &reportResult); err != nil {
		t.Fatal(err)
	}
	if reportResult.Data.ReportID == "" {
		t.Fatalf("report ID missing from response: %s", reportResponse.Body.String())
	}
	report := request(http.MethodGet, "/reports/"+reportResult.Data.ReportID, "")
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), `"standard": "gdpr"`) {
		t.Fatalf("report retrieval status=%d body=%s", report.Code, report.Body.String())
	}
	missing := request(http.MethodGet, "/reports/missing", "")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing report status=%d body=%s", missing.Code, missing.Body.String())
	}

	if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "compliance.test", EntityType: "test", Category: model.AuditCategoryCompliance}).Error; err != nil {
		t.Fatal(err)
	}
	badLimit := request(http.MethodGet, "/audit?limit=501", "")
	if badLimit.Code != http.StatusBadRequest {
		t.Fatalf("invalid audit limit status=%d body=%s", badLimit.Code, badLimit.Body.String())
	}
	audit := request(http.MethodGet, "/audit?limit=1", "")
	if audit.Code != http.StatusOK || !strings.Contains(audit.Body.String(), "compliance.test") {
		t.Fatalf("audit status=%d body=%s", audit.Code, audit.Body.String())
	}
}

func TestComplianceBreachLifecycleAndReports(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Compliance.GDPR = true
	if err := db.AutoMigrate(&model.Breach{}, &model.BreachNotification{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := newComplianceAPIRouter(cfg, db)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	bad := request(http.MethodPost, "/breaches", `{"severity":"urgent"}`)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid breach status=%d body=%s", bad.Code, bad.Body.String())
	}
	now := time.Now().UTC().Truncate(time.Second)
	body := fmt.Sprintf(`{"severity":"high","type":"exposure","summary":"Test incident","description":"A test incident.","occurred_at":%q,"discovered_at":%q,"detection_method":"manual","affected_data":["email"],"affected_count":2,"containment":"Isolated"}`, now.Add(-time.Hour).Format(time.RFC3339), now.Format(time.RFC3339))
	created := request(http.MethodPost, "/breaches", body)
	if created.Code != http.StatusCreated {
		t.Fatalf("create breach status=%d body=%s", created.Code, created.Body.String())
	}
	var breach model.Breach
	if err := json.Unmarshal(created.Body.Bytes(), &struct {
		Data *model.Breach `json:"data"`
	}{Data: &breach}); err != nil {
		t.Fatal(err)
	}
	if breach.BreachID == "" || breach.Status != model.BreachDetected {
		t.Fatalf("created breach = %+v", breach)
	}
	id := breach.BreachID

	list := request(http.MethodGet, "/breaches", "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), id) {
		t.Fatalf("breach list status=%d body=%s", list.Code, list.Body.String())
	}
	if response := request(http.MethodPost, "/breaches/"+id+"/actions/investigate", ""); response.Code != http.StatusOK {
		t.Fatalf("investigate status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, "/breaches/"+id+"/actions/contain", ""); response.Code != http.StatusOK {
		t.Fatalf("contain status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, "/breaches/"+id, `{"status":"detected"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("backward transition status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/breaches/"+id, ""); response.Code != http.StatusOK {
		t.Fatalf("breach detail status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/breaches/"+id+"/affected", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"affected_count": 2`) {
		t.Fatalf("affected data status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/breaches/"+id+"/timeline", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "contain") {
		t.Fatalf("timeline status=%d body=%s", response.Code, response.Body.String())
	}
	jsonReport := request(http.MethodGet, "/breaches/"+id+"/report?authority=gdpr", "")
	if jsonReport.Code != http.StatusOK || !strings.Contains(jsonReport.Body.String(), "notifications") {
		t.Fatalf("JSON breach report status=%d body=%s", jsonReport.Code, jsonReport.Body.String())
	}
	markdownReport := request(http.MethodGet, "/breaches/"+id+"/report?authority=gdpr&format=md", "")
	if markdownReport.Code != http.StatusOK || !strings.Contains(markdownReport.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(markdownReport.Body.String(), "# Breach report") {
		t.Fatalf("Markdown breach report status=%d headers=%v body=%s", markdownReport.Code, markdownReport.Header(), markdownReport.Body.String())
	}
	if response := request(http.MethodPost, "/breaches/"+id+"/actions/notify", ""); response.Code != http.StatusOK {
		t.Fatalf("notify status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, "/breaches/"+id+"/actions/resolve", `{"root_cause":"Test cause","remediation":"Test fix"}`); response.Code != http.StatusOK {
		t.Fatalf("resolve status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, "/breaches/"+id, `{"containment":"late change"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("resolved breach mutation status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/breaches/"+id+"/affected", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"queued": 0`) {
		t.Fatalf("affected notification counts status=%d body=%s", response.Code, response.Body.String())
	}
}

func newComplianceAPIRouter(cfg *config.Config, db *gorm.DB) http.Handler {
	router := chi.NewRouter()
	router.Get("/standards", AdminComplianceStandardsAPI(cfg, db))
	router.Post("/standards", AdminComplianceStandardsAPI(cfg, db))
	router.Get("/status", AdminComplianceStatusAPI(cfg, db))
	router.Post("/reports", AdminComplianceReportAPI(cfg, db))
	router.Get("/reports/{report_id}", AdminComplianceReportByIDAPI(db))
	router.Get("/audit", AdminComplianceAuditAPI(db))
	router.Get("/breaches", AdminComplianceBreachesAPI(cfg, db))
	router.Post("/breaches", AdminComplianceBreachesAPI(cfg, db))
	router.Get("/breaches/{breach_id}", AdminComplianceBreachAPI(db))
	router.Patch("/breaches/{breach_id}", AdminComplianceBreachAPI(db))
	router.Post("/breaches/{breach_id}/actions/{action}", AdminComplianceBreachActionAPI(db))
	router.Get("/breaches/{breach_id}/affected", AdminComplianceBreachAffectedAPI(db))
	router.Get("/breaches/{breach_id}/timeline", AdminComplianceBreachTimelineAPI(db))
	router.Get("/breaches/{breach_id}/report", AdminComplianceBreachReportAPI(cfg, db))
	return middleware.AdminAuthenticate(cfg, db)(router)
}

func TestAdminCompliancePageListsSafeRequestMetadata(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if _, err := parseAdminShellPage(os.DirFS(".."), "server/template/page/admin_compliance.tmpl"); err != nil {
		t.Fatalf("parse compliance page template: %v", err)
	}
	if err := db.AutoMigrate(&model.PrivacyDataRequest{}); err != nil {
		t.Fatal(err)
	}
	request := model.PrivacyDataRequest{ID: "request-safe-metadata", SubjectID: "subject-safe-metadata", Kind: "export", Status: model.PrivacyRequestQueued, CreatedAt: time.Now().UTC(), ErrorCode: "queued"}
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	page := protectedAdminPage(cfg, db, AdminCompliancePage(cfg, db, os.DirFS("..")))
	req := httptest.NewRequest(http.MethodGet, "/server/administration/compliance", nil)
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), request.ID) || !strings.Contains(response.Body.String(), "export") || strings.Contains(response.Body.String(), "subject_id") {
		t.Fatalf("compliance page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestValidateBreachInputBoundaries(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	type input struct {
		severity, kind, summary, description string
		occurred, discovered                 time.Time
		method                               string
		categories                           []string
		count                                int
		containment                          string
	}
	valid := input{
		severity: "high", kind: "exposure", summary: "Incident", description: "Description",
		occurred: now.Add(-time.Minute), discovered: now, method: "manual",
		categories: []string{"email"}, count: 0,
	}
	maximumCategories := make([]string, 32)
	for index := range maximumCategories {
		maximumCategories[index] = "category"
	}
	maximumCategories[0] = strings.Repeat("c", 64)
	tests := []struct {
		name string
		in   input
		want string
	}{
		{name: "minimum valid count", in: valid},
		{name: "maximum field boundaries", in: input{
			severity: "low", kind: strings.Repeat("t", 200), summary: strings.Repeat("s", 500), description: strings.Repeat("d", 4000),
			occurred: now, discovered: now, method: "external", categories: maximumCategories,
			count: 1, containment: strings.Repeat("c", 4000),
		}},
		{name: "unknown severity", in: func() input { value := valid; value.severity = "urgent"; return value }(), want: "severity"},
		{name: "empty type", in: func() input { value := valid; value.kind = "  "; return value }(), want: "type"},
		{name: "type too long", in: func() input { value := valid; value.kind = strings.Repeat("t", 201); return value }(), want: "type"},
		{name: "summary too long", in: func() input { value := valid; value.summary = strings.Repeat("s", 501); return value }(), want: "type"},
		{name: "description too long", in: func() input { value := valid; value.description = strings.Repeat("d", 4001); return value }(), want: "type"},
		{name: "missing occurrence", in: func() input { value := valid; value.occurred = time.Time{}; return value }(), want: "occurred_at"},
		{name: "occurrence after discovery", in: func() input { value := valid; value.occurred = now.Add(time.Second); return value }(), want: "occurred_at"},
		{name: "invalid detection method", in: func() input { value := valid; value.method = "unknown"; return value }(), want: "detection_method"},
		{name: "no affected categories", in: func() input { value := valid; value.categories = nil; return value }(), want: "affected_data"},
		{name: "too many affected categories", in: func() input { value := valid; value.categories = make([]string, 33); return value }(), want: "affected_data"},
		{name: "empty affected category", in: func() input { value := valid; value.categories = []string{" "}; return value }(), want: "affected_data"},
		{name: "affected category too long", in: func() input { value := valid; value.categories = []string{strings.Repeat("c", 65)}; return value }(), want: "affected_data"},
		{name: "negative affected count", in: func() input { value := valid; value.count = -1; return value }(), want: "affected_data"},
		{name: "containment too long", in: func() input { value := valid; value.containment = strings.Repeat("c", 4001); return value }(), want: "affected_data"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := test.in
			err := validateBreachInput(value.severity, value.kind, value.summary, value.description, value.occurred, value.discovered, value.method, value.categories, value.count, value.containment)
			if test.want == "" && err != nil {
				t.Fatalf("valid input rejected: %v", err)
			}
			if test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("validation error = %v, want message containing %q", err, test.want)
			}
		})
	}
}

func TestComplianceStandardHelpersCoverSupportedStandards(t *testing.T) {
	var cfg config.Config
	for _, standard := range supportedComplianceStandards {
		if !containsComplianceStandard(standard) {
			t.Errorf("supported standard %q was not recognized", standard)
		}
		setComplianceValue(&cfg.Compliance, standard, true)
		if !enabledCompliance(&cfg, standard) {
			t.Errorf("setting %q did not enable it", standard)
		}
	}
	if containsComplianceStandard("unknown") || enabledCompliance(&cfg, "unknown") {
		t.Fatal("unknown standard was treated as supported or enabled")
	}
	standards := complianceStandards(&cfg)
	if len(standards) != len(supportedComplianceStandards) {
		t.Fatalf("compliance standards count=%d, want %d", len(standards), len(supportedComplianceStandards))
	}
	for index, standard := range standards {
		if standard["standard"] != supportedComplianceStandards[index] || standard["enabled"] != true {
			t.Errorf("standard[%d]=%v, want %q enabled", index, standard, supportedComplianceStandards[index])
		}
	}
	if enabled := enabledStandardsFromConfig(&cfg); len(enabled) != len(supportedComplianceStandards) {
		t.Fatalf("enabled standard count=%d, want %d", len(enabled), len(supportedComplianceStandards))
	}
	for _, standard := range supportedComplianceStandards {
		setComplianceValue(&cfg.Compliance, standard, false)
		if enabledCompliance(&cfg, standard) {
			t.Errorf("setting %q false left it enabled", standard)
		}
	}
	if enabled := enabledStandardsFromConfig(&cfg); len(enabled) != 0 {
		t.Fatalf("disabled standards remained enabled: %v", enabled)
	}
	setComplianceValue(&cfg.Compliance, "unknown", true)
	if len(enabledStandardsFromConfig(&cfg)) != 0 {
		t.Fatal("unknown standard changed compliance configuration")
	}
}

func TestComplianceAPIsRejectMalformedAndUnsupportedRequests(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ComplianceReport{}, &model.AuditLog{}, &model.Breach{}, &model.BreachNotification{}); err != nil {
		t.Fatal(err)
	}
	router := newComplianceAPIRouter(cfg, db)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		name, method, path, body string
		status                   int
	}{
		{name: "standards reject empty body", method: http.MethodPost, path: "/standards", status: http.StatusBadRequest},
		{name: "standards reject unknown fields", method: http.MethodPost, path: "/standards", body: `{"standard":"gdpr","enabled":true,"extra":1}`, status: http.StatusBadRequest},
		{name: "standards reject trailing JSON", method: http.MethodPost, path: "/standards", body: `{"standard":"gdpr","enabled":true}{}`, status: http.StatusBadRequest},
		{name: "standards reject oversized body", method: http.MethodPost, path: "/standards", body: strings.Repeat(" ", (1<<20)+1), status: http.StatusBadRequest},
		{name: "report rejects malformed JSON", method: http.MethodPost, path: "/reports", body: `{"standard":`, status: http.StatusBadRequest},
		{name: "report rejects disabled standard", method: http.MethodPost, path: "/reports", body: `{"standard":"gdpr"}`, status: http.StatusUnprocessableEntity},
		{name: "report enforces post", method: http.MethodGet, path: "/reports", status: http.StatusMethodNotAllowed},
		{name: "report lookup enforces get", method: http.MethodPost, path: "/reports/missing", status: http.StatusMethodNotAllowed},
		{name: "audit rejects nonnumeric limit", method: http.MethodGet, path: "/audit?limit=abc", status: http.StatusBadRequest},
		{name: "audit rejects zero limit", method: http.MethodGet, path: "/audit?limit=0", status: http.StatusBadRequest},
		{name: "breach route rejects unsupported method", method: http.MethodDelete, path: "/breaches", status: http.StatusMethodNotAllowed},
		{name: "breach lookup reports missing id", method: http.MethodGet, path: "/breaches/missing", status: http.StatusNotFound},
		{name: "breach action rejects unknown action", method: http.MethodPost, path: "/breaches/missing/actions/unknown", status: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := request(test.method, test.path, test.body)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), test.status)
			}
		})
	}
	if err := db.Create(&model.ComplianceReport{ReportID: "corrupt-report", Standard: "all", Status: "completed", Snapshot: "{"}).Error; err != nil {
		t.Fatal(err)
	}
	corrupt := request(http.MethodGet, "/reports/corrupt-report", "")
	if corrupt.Code != http.StatusInternalServerError || !strings.Contains(corrupt.Body.String(), "REPORT_CORRUPT") {
		t.Fatalf("corrupt report status=%d body=%s", corrupt.Code, corrupt.Body.String())
	}
}

func TestBreachNotificationQueueIsEligibleAndIdempotent(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Compliance.GDPR = true
	if err := db.AutoMigrate(&model.Breach{}, &model.BreachNotification{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	users := []model.User{
		{Username: "eligible-primary", Email: "primary@example.test", EmailVerified: true, PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"},
		{Username: "eligible-notification", Email: "fallback@example.test", NotificationEmail: "notice@example.test", NotificationEmailVerified: true, PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"},
		{Username: "unverified", Email: "unverified@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"},
		{Username: "inactive", Email: "inactive@example.test", EmailVerified: true, PasswordHash: "hash", Role: model.RoleUser, IsActive: false, Status: "active"},
	}
	for index := range users {
		if err := db.Create(&users[index]).Error; err != nil {
			t.Fatal(err)
		}
		if users[index].Username == "inactive" {
			if err := db.Model(&users[index]).Update("is_active", false).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now().UTC()
	breach := model.Breach{
		BreachID: "queue-notifications", Status: model.BreachContained, Severity: "high", Type: "exposure", Summary: "Incident", Description: "Description",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectedBy: "1", DetectionMethod: "manual", AffectedData: []string{"email"},
		AffectedCount: len(users), Compliance: []string{"gdpr"}, NotifyDeadline: now.Add(time.Hour), Timeline: []model.BreachEvent{},
	}
	if err := db.Create(&breach).Error; err != nil {
		t.Fatal(err)
	}
	router := newComplianceAPIRouter(cfg, db)
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/breaches/queue-notifications/actions/notify", nil)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	for attempt := 1; attempt <= 2; attempt++ {
		response := request()
		if response.Code != http.StatusOK {
			t.Fatalf("notify attempt %d status=%d body=%s", attempt, response.Code, response.Body.String())
		}
		var count int64
		if err := db.Model(&model.BreachNotification{}).Where("breach_id = ?", breach.BreachID).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != 2 {
			t.Fatalf("notify attempt %d queued %d recipients, want 2", attempt, count)
		}
	}
	for _, eligibleID := range []uint{users[0].ID, users[1].ID} {
		var notification model.BreachNotification
		if err := db.Where("breach_id = ? AND user_id = ?", breach.BreachID, eligibleID).First(&notification).Error; err != nil {
			t.Fatalf("eligible user %d has no notification: %v", eligibleID, err)
		}
		if notification.Status != "queued" {
			t.Errorf("notification status=%q, want queued", notification.Status)
		}
	}
}
