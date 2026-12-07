package app

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestPersistManualUpdateCheckStoresSuccessfulResult(t *testing.T) {
	cfg := &config.Config{
		Version:  "1.2.2",
		Database: config.DatabaseConfig{Type: "sqlite", URL: filepath.Join(t.TempDir(), "updates.db")},
	}
	checkedAt := time.Date(2026, time.December, 2, 20, 0, 0, 0, time.FixedZone("offset", -5*60*60))
	if err := persistManualUpdateCheck(cfg, "beta", "20261203120000-beta", true, checkedAt); err != nil {
		t.Fatal(err)
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDatabase(db)
	state, err := model.LoadUpdateCheckState(db)
	if err != nil {
		t.Fatal(err)
	}
	if state.ID != model.UpdateCheckStateID || state.Channel != "beta" || state.CurrentVersion != cfg.Version || state.LatestVersion != "20261203120000-beta" || !state.Available || state.CheckedAt != checkedAt.UTC().Unix() {
		t.Fatalf("persisted update state = %+v", state)
	}
}
