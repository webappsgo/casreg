package model

import (
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestPrivacyOwnershipRegistryCoversUserOwnedTables(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:privacy-ownership-registry?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("run model migrations: %v", err)
	}

	entries := PrivacyOwnershipRegistry()
	byTable := make(map[string]PrivacyOwnershipEntry, len(entries))
	for _, entry := range entries {
		if entry.Table == "" {
			t.Fatal("privacy ownership registry contains an empty table name")
		}
		if _, exists := byTable[entry.Table]; exists {
			t.Errorf("privacy ownership registry contains duplicate table %q", entry.Table)
		}
		byTable[entry.Table] = entry
		if entry.Store != PrivacyStoreUsers && entry.Store != PrivacyStoreServer {
			t.Errorf("table %q has unsupported store %q", entry.Table, entry.Store)
		}
		if entry.OwnerColumn == "" {
			t.Errorf("table %q has no owner column", entry.Table)
		} else if !db.Migrator().HasColumn(entry.Table, entry.OwnerColumn) {
			t.Errorf("table %q does not have registered owner column %q", entry.Table, entry.OwnerColumn)
		}
		if entry.Exemption == "" && entry.CleanupAction == "" {
			t.Errorf("table %q has neither a cleanup action nor a written exemption", entry.Table)
		}
		if entry.Exemption != "" && entry.CleanupAction != "" {
			t.Errorf("table %q is both deletable and exempted", entry.Table)
		}
		if entry.Exemption == "" && entry.Store != PrivacyStoreUsers && !strings.HasPrefix(entry.CleanupAction, "outbox:") {
			t.Errorf("subject-owned table %q is outside the users store and has no explicit outbox cleanup action", entry.Table)
		}
		if !db.Migrator().HasTable(entry.Table) {
			t.Errorf("registered table %q is not part of the model schema", entry.Table)
		}
	}

	tables, err := db.Migrator().GetTables()
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if !db.Migrator().HasColumn(table, "user_id") {
			continue
		}
		if _, ok := byTable[table]; !ok {
			t.Errorf("table %q has a user_id column but is absent from the privacy ownership registry", table)
		}
	}
}

func TestDeleteRegisteredPrivacyRowsAppliesActionFilters(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:privacy-action-filters?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("run model migrations: %v", err)
	}

	now := time.Now().UTC()
	for _, verification := range []EmailVerification{
		{TokenHash: "user-token", UserType: "user", UserID: 7, Email: "user@example.test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{TokenHash: "admin-token", UserType: "server_admin", UserID: 7, Email: "admin@example.test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := db.Create(&verification).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, response := range []SupportCannedResponse{
		{OwnerID: 7, Scope: "personal", Title: "Personal", Content: "private"},
		{OwnerID: 7, Scope: "system", Title: "Shared", Content: "shared"},
	} {
		if err := db.Create(&response).Error; err != nil {
			t.Fatal(err)
		}
	}

	if err := deleteRegisteredPrivacyRows(db, 7); err != nil {
		t.Fatalf("delete registered privacy rows: %v", err)
	}
	var userVerifications, adminVerifications, personalResponses, systemResponses int64
	if err := db.Model(&EmailVerification{}).Where("user_type = ?", "user").Count(&userVerifications).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&EmailVerification{}).Where("user_type = ?", "server_admin").Count(&adminVerifications).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&SupportCannedResponse{}).Where("scope = ?", "personal").Count(&personalResponses).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&SupportCannedResponse{}).Where("scope = ?", "system").Count(&systemResponses).Error; err != nil {
		t.Fatal(err)
	}
	if userVerifications != 0 || adminVerifications != 1 || personalResponses != 0 || systemResponses != 1 {
		t.Fatalf("registered cleanup left user=%d admin=%d personal=%d system=%d; want 0,1,0,1", userVerifications, adminVerifications, personalResponses, systemResponses)
	}
}
