package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func organizationAuditTestDB(t *testing.T) (*gorm.DB, model.User, model.Organization) {
	t.Helper()
	db, owner, org := organizationManagementTestDB(t)
	if err := db.AutoMigrate(&model.OrganizationAuditEvent{}, &model.OrganizationAuditRetention{}, &model.OrganizationAuditExport{}); err != nil {
		t.Fatal(err)
	}
	return db, owner, org
}

func TestOrganizationAuditListIsScopedAndPaginated(t *testing.T) {
	db, owner, org := organizationAuditTestDB(t)
	other := model.Organization{Name: "other-team", Visibility: model.VisibilityPrivate}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Add(-time.Minute)
	for _, event := range []model.OrganizationAuditEvent{
		{OrganizationID: org.ID, SourceAuditID: 1, AuditID: "01J00000000000000000000001", CreatedAt: created, Event: "org.created", ActorType: "user", ActorID: owner.ID, Category: model.AuditCategoryData, Severity: model.AuditSeverityInfo, TargetName: org.Name, Result: "success"},
		{OrganizationID: org.ID, SourceAuditID: 2, AuditID: "01J00000000000000000000002", CreatedAt: created.Add(time.Second), Event: "org.member_joined", ActorType: "user", ActorID: owner.ID, Category: model.AuditCategoryData, Severity: model.AuditSeverityInfo, TargetName: org.Name, Result: "success"},
		{OrganizationID: other.ID, SourceAuditID: 3, AuditID: "01J00000000000000000000003", CreatedAt: created.Add(2 * time.Second), Event: "org.member_joined", ActorType: "user", ActorID: owner.ID, Category: model.AuditCategoryData, Severity: model.AuditSeverityInfo, TargetName: other.Name, Result: "success"},
	} {
		if err := db.Create(&event).Error; err != nil {
			t.Fatal(err)
		}
	}
	request := organizationManagementRequest(http.MethodGet, "/orgs/audit-team/security/audit?event=org.created&page=1&per_page=1", "", &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	ListOrganizationAudit(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data       []map[string]any `json:"data"`
		Pagination map[string]int   `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data) != 1 || payload.Data[0]["event"] != "org.created" || payload.Pagination["total"] != 1 || payload.Pagination["total_pages"] != 1 {
		t.Fatalf("unexpected audit list: %+v", payload)
	}
}

func TestOrganizationAuditRetentionAccessAndValidation(t *testing.T) {
	db, owner, org := organizationAuditTestDB(t)
	get := organizationManagementRequest(http.MethodGet, "/orgs/audit-team/security/audit/retention", "", &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	GetOrganizationAuditRetention(db).ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"retention_days": 730`) {
		t.Fatalf("retention default status=%d body=%s", response.Code, response.Body.String())
	}
	for _, test := range []struct {
		body string
		code int
	}{{`{"retention_days":89}`, http.StatusUnprocessableEntity}, {`{"retention_days":365}`, http.StatusOK}} {
		request := organizationManagementRequest(http.MethodPatch, "/orgs/audit-team/security/audit/retention", test.body, &owner, map[string]string{"slug": org.Name})
		response = httptest.NewRecorder()
		UpdateOrganizationAuditRetention(db).ServeHTTP(response, request)
		if response.Code != test.code {
			t.Errorf("retention body %s status=%d body=%s; want %d", test.body, response.Code, response.Body.String(), test.code)
		}
	}
	member := model.User{Username: "audit-admin", Email: "audit-admin@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, OrgVisibility: true, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: org.ID, UserID: member.ID, Role: model.OrgRoleAdmin}).Error; err != nil {
		t.Fatal(err)
	}
	request := organizationManagementRequest(http.MethodPatch, "/orgs/audit-team/security/audit/retention", `{"retention_days":365}`, &member, map[string]string{"slug": org.Name})
	response = httptest.NewRecorder()
	UpdateOrganizationAuditRetention(db).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("admin retention update status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOrganizationAuditPageRendersRetentionAndEventsWithoutJavaScript(t *testing.T) {
	db, owner, org := organizationAuditTestDB(t)
	if err := db.Create(&model.OrganizationAuditEvent{OrganizationID: org.ID, SourceAuditID: 9, AuditID: "01J00000000000000000000009", CreatedAt: time.Now().UTC(), Event: "org.member_joined", Category: model.AuditCategoryData, Severity: model.AuditSeverityInfo, ActorType: "user", ActorID: owner.ID, TargetType: model.AuditEntityOrganization, TargetName: org.Name, Details: `{"role":"member"}`, Result: "success"}).Error; err != nil {
		t.Fatal(err)
	}
	request := organizationManagementRequest(http.MethodGet, "/orgs/audit-team/security/audit", "", &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	OrganizationAuditPage(&config.Config{}, db, server.Assets).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "org.member_joined") || !strings.Contains(response.Body.String(), "730") || !strings.Contains(response.Body.String(), `name="csrf_token"`) || !strings.Contains(response.Body.String(), `name="format"`) || !strings.Contains(response.Body.String(), `type="date"`) || strings.Contains(response.Body.String(), "<script>") {
		t.Fatalf("audit page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOrganizationAuditExportWebActionQueuesAndRedirects(t *testing.T) {
	db, owner, org := organizationAuditTestDB(t)
	cfg := &config.Config{DataDir: t.TempDir()}
	request := organizationManagementRequest(http.MethodPost, "/orgs/audit-team/security/audit/export", "format=csv&from=2025-01-02&to=2025-01-03", &owner, map[string]string{"slug": org.Name})
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	OrganizationAuditExportWebAction(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/orgs/"+org.Name+"/security/audit/export?notice=exported") {
		t.Fatalf("web export status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var job model.OrganizationAuditExport
	if err := db.Where("organization_id = ?", org.ID).First(&job).Error; err != nil {
		t.Fatal(err)
	}
	wantFrom, _ := time.Parse(time.RFC3339, "2025-01-02T00:00:00Z")
	wantTo, _ := time.Parse(time.RFC3339Nano, "2025-01-03T23:59:59.999999999Z")
	if job.Format != "csv" || job.From == nil || !job.From.Equal(wantFrom) || job.To == nil || !job.To.Equal(wantTo) {
		t.Fatalf("queued export=%+v, want inclusive UTC date range", job)
	}
}

func TestOrganizationAuditExportQueuesOneJobAndHidesPendingDownload(t *testing.T) {
	db, owner, org := organizationAuditTestDB(t)
	cfg := &config.Config{DataDir: t.TempDir()}
	request := organizationManagementRequest(http.MethodPost, "/orgs/audit-team/security/audit/export", `{"format":"json"}`, &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	RequestOrganizationAuditExport(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("export request status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Status != "queued" || !model.ValidOrganizationAuditExportID(payload.Data.ID) {
		t.Fatalf("unexpected queued export: %+v", payload.Data)
	}
	duplicate := organizationManagementRequest(http.MethodPost, "/orgs/audit-team/security/audit/export", `{"format":"json"}`, &owner, map[string]string{"slug": org.Name})
	response = httptest.NewRecorder()
	RequestOrganizationAuditExport(cfg, db).ServeHTTP(response, duplicate)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "EXPORT_IN_PROGRESS") {
		t.Fatalf("duplicate export status=%d body=%s", response.Code, response.Body.String())
	}
	download := organizationManagementRequest(http.MethodGet, "/orgs/audit-team/security/audit/export/"+payload.Data.ID, "", &owner, map[string]string{"slug": org.Name, "export_id": payload.Data.ID})
	response = httptest.NewRecorder()
	DownloadOrganizationAuditExport(cfg, db).ServeHTTP(response, download)
	if response.Code != http.StatusNotFound {
		t.Fatalf("pending export download status=%d body=%s", response.Code, response.Body.String())
	}
}
