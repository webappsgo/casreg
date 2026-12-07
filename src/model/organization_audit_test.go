package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrganizationAuditLogCopiesOrgEventsIntoScopedTable(t *testing.T) {
	db := behaviorDB(t, &Organization{}, &AuditLog{}, &OrganizationAuditEvent{})
	org := Organization{Name: "audit-team", Visibility: VisibilityPrivate}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	audit := AuditLog{UserID: 12, Action: AuditActionCreate, EntityType: AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "org.created", Severity: AuditSeverityInfo, Category: AuditCategoryData}
	if err := db.Create(&audit).Error; err != nil {
		t.Fatal(err)
	}
	var event OrganizationAuditEvent
	if err := db.Where("organization_id = ?", org.ID).First(&event).Error; err != nil {
		t.Fatal(err)
	}
	if event.Event != "org.created" || event.ActorType != "user" || event.ActorID != 12 || event.AuditID == "" {
		t.Fatalf("unexpected organization audit event: %+v", event)
	}
	if strings.Contains(string(mustOrganizationJSON(t, OrganizationAuditEventJSON(event))), `"organization_id"`) {
		t.Fatal("public audit event exposed the internal organization identifier")
	}
}

func TestProcessOrganizationAuditExportsAndRetention(t *testing.T) {
	db := behaviorDB(t, &Organization{}, &AuditLog{}, &OrganizationAuditEvent{}, &OrganizationAuditRetention{}, &OrganizationAuditExport{}, &User{})
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	org := Organization{Name: "audit-team", Visibility: VisibilityPrivate}
	user := User{Username: "audit-owner", Email: "audit-owner@example.test", PasswordHash: "hash"}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	eventID, err := newAuditID(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&OrganizationAuditEvent{OrganizationID: org.ID, SourceAuditID: 21, AuditID: eventID, CreatedAt: now.Add(-time.Hour), Event: "org.member_joined", Category: AuditCategoryData, Severity: AuditSeverityInfo, ActorType: "user", ActorID: user.ID, TargetType: AuditEntityOrganization, TargetID: org.ID, TargetName: org.Name, Details: `{"role":"member"}`, Result: "success"}).Error; err != nil {
		t.Fatal(err)
	}
	exportID, err := NewOrganizationAuditExportID(now)
	if err != nil {
		t.Fatal(err)
	}
	job := OrganizationAuditExport{ID: exportID, OrganizationID: org.ID, RequestedByID: user.ID, Format: "json", Status: "queued", CreatedAt: now, ExpiresAt: now.Add(OrganizationAuditExportRetention)}
	if err := db.Create(&job).Error; err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	if err := ProcessOrganizationAuditExports(db, dataDir, now); err != nil {
		t.Fatal(err)
	}
	var completed OrganizationAuditExport
	if err := db.First(&completed, "id = ?", exportID).Error; err != nil {
		t.Fatal(err)
	}
	if completed.Status != "ready" {
		if err := buildOrganizationAuditExport(db, dataDir, job, now); err != nil {
			t.Fatalf("export status = %q; rebuilding queued export failed: %v", completed.Status, err)
		}
		t.Fatalf("export status = %q; want ready", completed.Status)
	}
	path := filepath.Join(dataDir, "exports", "orgs", exportID+".json")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		ExportInfo map[string]any   `json:"export_info"`
		Events     []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Events) != 1 || payload.ExportInfo["total_events"] != float64(1) || !strings.HasPrefix(payload.ExportInfo["hash"].(string), "sha256:") {
		t.Fatalf("unexpected export data: %+v", payload)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export permissions = %v, err=%v; want 0600", info, err)
	}
	if err := ProcessOrganizationAuditExports(db, dataDir, now.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired export still exists, stat error=%v", err)
	}
	if err := db.First(&completed, "id = ?", exportID).Error; err == nil {
		t.Fatal("expired export row remains in the database")
	}
}

func mustOrganizationJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
