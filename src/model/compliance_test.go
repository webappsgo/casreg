package model

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestBreachPersistsStructuredFields(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Breach{}); err != nil {
		t.Fatal(err)
	}
	breach := Breach{Status: BreachDetected, Severity: "high", Type: "exposure", Summary: "Incident", Description: "Details", OccurredAt: time.Now().UTC(), DiscoveredAt: time.Now().UTC(), DetectedBy: "1", DetectionMethod: "manual", AffectedData: []string{"email"}, Compliance: []string{"gdpr"}, Timeline: []BreachEvent{{Action: "detected"}}, NotifyDeadline: time.Now().UTC()}
	if err := db.Create(&breach).Error; err != nil {
		t.Fatal(err)
	}
	var loaded Breach
	if err := db.First(&loaded, "breach_id = ?", breach.BreachID).Error; err != nil {
		t.Fatal(err)
	}
	if len(loaded.AffectedData) != 1 || loaded.AffectedData[0] != "email" || len(loaded.Compliance) != 1 || loaded.Compliance[0] != "gdpr" || len(loaded.Timeline) != 1 {
		t.Fatalf("structured breach fields did not round trip: %#v", loaded)
	}
}
