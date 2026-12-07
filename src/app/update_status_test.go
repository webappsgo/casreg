package app

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestPersistedUpdateStatusFreshnessAndLatestFailure(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "status.db")
	db, err := gorm.Open(sqlite.Open(databasePath), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.UpdateCheckState{}, &model.SchedulerTask{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	state := model.UpdateCheckState{
		ID: model.UpdateCheckStateID, Channel: "stable", CurrentVersion: "1.2.3",
		LatestVersion: "1.2.4", Available: true, CheckedAt: now.Add(-time.Hour).Unix(),
	}
	if err := model.SaveUpdateCheckState(db, state); err != nil {
		t.Fatal(err)
	}
	failed := "failed"
	if err := db.Create(&model.SchedulerTask{ID: "update_check", Name: "Update check", Schedule: "0 6 * * *", LastStatus: &failed}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: "1.2.3", DatabaseDir: filepath.Dir(databasePath), Database: config.DatabaseConfig{Type: "sqlite", URL: databasePath}}
	if got := persistedUpdateStatus(cfg, now); got != "available (last successful check: 2026-12-02T11:00:00Z); latest check failed" {
		t.Fatalf("fresh update status = %q", got)
	}
	if got := persistedUpdateStatus(cfg, now.Add(49*time.Hour)); got != "unknown (last successful check: 2026-12-02T11:00:00Z); latest check failed" {
		t.Fatalf("stale update status = %q", got)
	}
}
