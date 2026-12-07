package model

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func auditCoverageDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&AuditLog{}); err != nil {
		t.Fatal(err)
	}
	connection, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return db
}

func TestConvenienceAuditLogWritersPersistExpectedFields(t *testing.T) {
	db := auditCoverageDB(t)
	if err := CreateSecurityAuditLog(db, 7, "security.test", AuditEntityUser, 19, "security description", "192.0.2.10", AuditSeverityCritical); err != nil {
		t.Fatal(err)
	}
	if err := CreateLoginAuditLog(db, 7, "alice", "192.0.2.11", "browser", true); err != nil {
		t.Fatal(err)
	}
	if err := CreateLoginAuditLog(db, 8, "bob", "192.0.2.12", "cli", false); err != nil {
		t.Fatal(err)
	}
	if err := CreateRegistryAccessLog(db, 9, AuditActionPull, 23, "library/alpine", "192.0.2.13"); err != nil {
		t.Fatal(err)
	}
	if err := CreateConfigChangeLog(db, 10, "server.example.com.enabled", false, true, "192.0.2.14"); err != nil {
		t.Fatal(err)
	}

	var entries []AuditLog
	if err := db.Order("id ASC").Find(&entries).Error; err != nil {
		t.Fatal(err)
	}
	if len(entries) != 5 {
		t.Fatalf("audit entry count = %d, want 5", len(entries))
	}
	security := entries[0]
	if security.UserID != 7 || security.Action != "security.test" || security.EntityType != AuditEntityUser || security.EntityID != 19 || security.Severity != AuditSeverityCritical || security.Category != AuditCategorySecurity {
		t.Fatalf("security audit entry = %+v", security)
	}
	metadata, err := security.GetMetadata()
	auditID, _ := metadata["audit_id"].(string)
	if err != nil || auditID == "" || security.AuditID != "" {
		t.Fatalf("security audit metadata = %#v, audit ID %q, error %v", metadata, security.AuditID, err)
	}
	success, failed := entries[1], entries[2]
	if success.Action != AuditActionLogin || success.Severity != AuditSeverityInfo || success.Description != "Successful login" || success.UserAgent != "browser" || success.Category != AuditCategoryAuthentication {
		t.Fatalf("successful login audit = %+v", success)
	}
	if failed.Action != AuditActionDenied || failed.Severity != AuditSeverityWarning || failed.Description != "Failed login attempt" || failed.EntityName != "bob" || failed.UserAgent != "cli" {
		t.Fatalf("failed login audit = %+v", failed)
	}
	registry := entries[3]
	if registry.UserID != 9 || registry.Action != AuditActionPull || registry.EntityType != AuditEntityRepository || registry.EntityID != 23 || registry.EntityName != "library/alpine" || registry.Category != AuditCategoryRegistry {
		t.Fatalf("registry access audit = %+v", registry)
	}
	change := entries[4]
	var before, after bool
	if err := json.Unmarshal([]byte(change.ChangesBefore), &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(change.ChangesAfter), &after); err != nil {
		t.Fatal(err)
	}
	if change.UserID != 10 || change.Action != AuditActionUpdate || change.EntityType != AuditEntityConfig || change.EntityName != "server.example.com.enabled" || change.Category != AuditCategoryConfiguration || before || !after {
		t.Fatalf("configuration change audit = %+v, before=%t after=%t", change, before, after)
	}
}

func TestAuditLogQueriesFilterOrderAndPaginate(t *testing.T) {
	db := auditCoverageDB(t)
	base := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	entries := []AuditLog{
		{UserID: 1, Action: "user.old", EntityType: AuditEntityUser, Category: AuditCategoryData, CreatedAt: base},
		{UserID: 1, Action: "user.middle", EntityType: AuditEntityUser, Category: AuditCategorySecurity, CreatedAt: base.Add(time.Minute)},
		{UserID: 1, Action: "user.new", EntityType: AuditEntityUser, Category: AuditCategorySecurity, CreatedAt: base.Add(2 * time.Minute)},
		{UserID: 2, Action: "other.user", EntityType: AuditEntityUser, Category: AuditCategorySecurity, CreatedAt: base.Add(3 * time.Minute)},
	}
	if err := db.Create(&entries).Error; err != nil {
		t.Fatal(err)
	}

	userLogs, err := GetUserAuditLogs(db, 1, 1, 1)
	if err != nil || len(userLogs) != 1 || userLogs[0].Action != "user.middle" {
		t.Fatalf("paginated user logs = %+v, error %v", userLogs, err)
	}
	securityLogs, err := GetSecurityAuditLogs(db, 2, 1)
	if err != nil || len(securityLogs) != 2 || securityLogs[0].Action != "user.new" || securityLogs[1].Action != "user.middle" {
		t.Fatalf("paginated security logs = %+v, error %v", securityLogs, err)
	}
	userLogs, err = GetUserAuditLogs(db, 999, 10, 0)
	if err != nil || len(userLogs) != 0 {
		t.Fatalf("logs for missing user = %+v, error %v", userLogs, err)
	}
}

func TestGetFailedLoginAttemptsCountsRecentDenialsForOneAddress(t *testing.T) {
	db := auditCoverageDB(t)
	now := time.Now().UTC()
	entries := []AuditLog{
		{UserID: 1, Action: AuditActionDenied, EntityType: AuditEntityUser, Category: AuditCategoryAuthentication, IPAddress: "192.0.2.20", CreatedAt: now.Add(-2 * time.Minute)},
		{UserID: 2, Action: AuditActionDenied, EntityType: AuditEntityUser, Category: AuditCategoryAuthentication, IPAddress: "192.0.2.20", CreatedAt: now.Add(-10 * time.Minute)},
		{UserID: 3, Action: AuditActionDenied, EntityType: AuditEntityUser, Category: AuditCategoryAuthentication, IPAddress: "192.0.2.21", CreatedAt: now.Add(-time.Minute)},
		{UserID: 4, Action: AuditActionLogin, EntityType: AuditEntityUser, Category: AuditCategoryAuthentication, IPAddress: "192.0.2.20", CreatedAt: now.Add(-time.Minute)},
	}
	if err := db.Create(&entries).Error; err != nil {
		t.Fatal(err)
	}
	count, err := GetFailedLoginAttempts(db, "192.0.2.20", 5)
	if err != nil {
		t.Fatalf("GetFailedLoginAttempts returned error: %v", err)
	}
	if count != 1 {
		t.Fatalf("failed login count = %d, want 1", count)
	}
	if count, err = GetFailedLoginAttempts(db, "192.0.2.20", 0); err != nil || count != 0 {
		t.Fatalf("nonpositive failed-login window count=%d err=%v", count, err)
	}
}
