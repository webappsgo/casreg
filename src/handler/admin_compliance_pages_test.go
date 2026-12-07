package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminComplianceBreachPagesAndActions(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.Breach{}, &model.BreachNotification{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	assets := os.DirFS("..")
	router := chi.NewRouter()
	router.Get("/server/administration/compliance/breaches", AdminComplianceBreachesPage(cfg, db, assets))
	router.Post("/server/administration/compliance/breaches", AdminComplianceBreachWebAction(cfg, db, "create"))
	router.Get("/server/administration/compliance/breaches/{breach_id}", AdminComplianceBreachDetailPage(cfg, db, assets, false))
	router.Post("/server/administration/compliance/breaches/{breach_id}", AdminComplianceBreachWebAction(cfg, db, "update"))
	router.Post("/server/administration/compliance/breaches/{breach_id}/investigate", AdminComplianceBreachWebAction(cfg, db, "investigate"))
	page := protectedAdminPage(cfg, db, router)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, target string, values url.Values) *httptest.ResponseRecorder {
		var body *strings.Reader
		if values == nil {
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(values.Encode())
		}
		req := httptest.NewRequest(method, target, body)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		if values != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}

	list := request(http.MethodGet, "/server/administration/compliance/breaches", nil)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `name="csrf_token"`) {
		t.Fatalf("breach list status=%d body=%s", list.Code, list.Body.String())
	}
	values := url.Values{
		"csrf_token": {csrf}, "severity": {"high"}, "type": {"account exposure"}, "summary": {"Test breach"},
		"description": {"Description"}, "affected_data": {"email\nprofile"}, "detection_method": {"manual"},
		"occurred_at": {"2026-01-01T10:00"}, "discovered_at": {"2026-01-01T11:00"}, "affected_count": {"12"}, "containment": {"isolated"},
	}
	created := request(http.MethodPost, "/server/administration/compliance/breaches", values)
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "/breaches/") {
		t.Fatalf("create status=%d location=%q body=%s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	var breach model.Breach
	if err := db.Order("id DESC").First(&breach).Error; err != nil {
		t.Fatal(err)
	}
	detailPath := "/server/administration/compliance/breaches/" + breach.BreachID
	detail := request(http.MethodGet, detailPath, nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Test breach") || !strings.Contains(detail.Body.String(), "12") {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	if strings.Contains(detail.Body.String(), "DetectedBy") || strings.Contains(detail.Body.String(), "user_id") {
		t.Fatalf("detail exposed an identity field: %s", detail.Body.String())
	}
	update := url.Values{"csrf_token": {csrf}, "status": {string(model.BreachRemediated)}, "containment": {"isolated"}, "root_cause": {"bad access control"}, "remediation": {"fixed"}}
	updated := request(http.MethodPost, detailPath, update)
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("update status=%d location=%q body=%s", updated.Code, updated.Header().Get("Location"), updated.Body.String())
	}
	if err := db.Where("breach_id = ?", breach.BreachID).First(&breach).Error; err != nil || breach.Status != model.BreachRemediated || breach.RootCause != "bad access control" {
		t.Fatalf("breach update status=%q root cause=%q err=%v", breach.Status, breach.RootCause, err)
	}
	investigated := request(http.MethodPost, detailPath+"/investigate", url.Values{"csrf_token": {csrf}})
	if investigated.Code != http.StatusSeeOther {
		t.Fatalf("investigate status=%d location=%q", investigated.Code, investigated.Header().Get("Location"))
	}
	if err := db.Where("breach_id = ?", breach.BreachID).First(&breach).Error; err != nil || breach.Status != model.BreachRemediated {
		t.Fatalf("backward action changed status=%q err=%v", breach.Status, err)
	}
}

func TestAdminComplianceBreachReportWebIsAttachment(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.Breach{}, &model.BreachNotification{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	setComplianceValue(&cfg.Compliance, "gdpr", true)
	breach := model.Breach{BreachID: "breach-report-test", Status: model.BreachDetected, Severity: "medium", Type: "data exposure", Summary: "Report case", Description: "Safe report description", OccurredAt: time.Now().UTC(), DiscoveredAt: time.Now().UTC(), DetectedBy: "internal-admin-marker", DetectionMethod: "monitoring", AffectedData: []string{"email"}, AffectedCount: 3, Compliance: []string{"gdpr"}, NotifyDeadline: time.Now().UTC(), Timeline: []model.BreachEvent{}}
	if err := db.Create(&breach).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/compliance/breaches/{breach_id}/report", AdminComplianceBreachReportWeb(cfg, db))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/compliance/breaches/"+breach.BreachID+"/report?authority=gdpr&format=json", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(router).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Disposition") == "" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("report status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if strings.Contains(response.Body.String(), "internal-admin-marker") || strings.Contains(response.Body.String(), "user_id") {
		t.Fatalf("report exposed an identity: %s", response.Body.String())
	}
}

func TestAdminComplianceReportWebIsPrivateAttachment(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ComplianceReport{}); err != nil {
		t.Fatal(err)
	}
	report := model.ComplianceReport{ReportID: "report-test", Standard: "all", Status: "completed", Snapshot: `{"standards":{"gdpr":{"score":100}}}`, GeneratedAt: time.Now().UTC()}
	if err := db.Create(&report).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/compliance/report/{report_id}", AdminComplianceReportWeb(cfg, db))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/compliance/report/"+report.ReportID, nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(router).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Disposition") != `attachment; filename="compliance-report-test.json"` || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"score": 100`) {
		t.Fatalf("report status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	pending := model.ComplianceReport{ReportID: "report-pending", Standard: "all", Status: "queued", GeneratedAt: time.Now().UTC()}
	if err := db.Create(&pending).Error; err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/compliance/report/"+pending.ReportID, nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(router).ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("Retry-After") == "" || response.Body.Len() != 0 {
		t.Fatalf("pending report status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/compliance/report/missing", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(router).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing report status=%d body=%s", response.Code, response.Body.String())
	}
}
