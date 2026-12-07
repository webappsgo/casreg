package model

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestCleanupSecurityHistoryAppliesRetentionAndPreservesActiveAndPermanentBlocks(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:security-cleanup?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&SecurityReport{}, &IPBlock{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -100)
	recent := now.AddDate(0, 0, -20)
	closedOld := SecurityReport{TrackingID: "sec_old", IDWindow: 1, Severity: "low", Component: "server", Status: "disclosed", BodyEnc: []byte("body"), BodyAlg: "aes-256-gcm", ContactEnc: []byte("contact"), TokenHash: "old", ClosedAt: &old}
	closedRecent := closedOld
	closedRecent.TrackingID, closedRecent.TokenHash, closedRecent.ClosedAt = "sec_recent", "recent", &recent
	open := closedOld
	open.TrackingID, open.TokenHash, open.ClosedAt = "sec_open", "open", nil
	if err := db.Create(&[]SecurityReport{closedOld, closedRecent, open}).Error; err != nil {
		t.Fatal(err)
	}
	expiredOld := IPBlock{Network: "192.0.2.10/32", Type: IPBlockTemporary, Reason: "expired", BlockedAt: old, ExpiresAt: &old}
	releasedPermanent := IPBlock{Network: "192.0.2.11/32", Type: IPBlockPermanent, Reason: "permanent", BlockedAt: old, ReleasedAt: &old}
	active := IPBlock{Network: "192.0.2.12/32", Type: IPBlockTemporary, Reason: "active", BlockedAt: old}
	recentReleased := IPBlock{Network: "192.0.2.13/32", Type: IPBlockExtended, Reason: "recent", BlockedAt: recent, ReleasedAt: &recent}
	if err := db.Create(&[]IPBlock{expiredOld, releasedPermanent, active, recentReleased}).Error; err != nil {
		t.Fatal(err)
	}
	if err := CleanupSecurityHistory(db, now, 90, 90); err != nil {
		t.Fatal(err)
	}
	var reports []SecurityReport
	if err := db.Find(&reports).Error; err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 {
		t.Fatalf("security reports remaining = %d, want recent closed and open", len(reports))
	}
	var blocks []IPBlock
	if err := db.Order("network ASC").Find(&blocks).Error; err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 3 {
		t.Fatalf("IP blocks remaining = %d, want permanent, active, and recent", len(blocks))
	}
	for _, block := range blocks {
		if block.Network == expiredOld.Network {
			t.Fatal("expired IP block history exceeded retention but remained")
		}
	}
}

func TestCleanupSecurityHistoryRejectsInvalidRetention(t *testing.T) {
	if err := CleanupSecurityHistory(nil, time.Now(), 90, 90); err == nil {
		t.Fatal("cleanup accepted a nil database")
	}
	if err := CleanupSecurityHistory(&gorm.DB{}, time.Now(), 0, 90); err == nil {
		t.Fatal("cleanup accepted an invalid report retention")
	}
}
