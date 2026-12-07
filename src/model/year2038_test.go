package model

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type year2038RoundTrip struct {
	ID           uint `gorm:"primaryKey"`
	EpochSeconds int64
	OccurredAt   time.Time
}

func TestSQLiteMigrationRoundTripsYear2038EpochAndTimestampValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&year2038RoundTrip{}); err != nil {
		t.Fatal(err)
	}
	for _, instant := range []time.Time{
		time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
	} {
		row := year2038RoundTrip{EpochSeconds: instant.Unix(), OccurredAt: instant}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("persist %s: %v", instant.Format(time.RFC3339), err)
		}
		var loaded year2038RoundTrip
		if err := db.First(&loaded, row.ID).Error; err != nil {
			t.Fatalf("load %s: %v", instant.Format(time.RFC3339), err)
		}
		if loaded.EpochSeconds != instant.Unix() {
			t.Errorf("epoch round trip = %d, want %d", loaded.EpochSeconds, instant.Unix())
		}
		if !loaded.OccurredAt.Equal(instant) {
			t.Errorf("timestamp round trip = %s, want %s", loaded.OccurredAt.Format(time.RFC3339), instant.Format(time.RFC3339))
		}
	}
}
