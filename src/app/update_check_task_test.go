package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestScheduledUpdateCheckPersistsCurrentWhenNoReleaseExists(t *testing.T) {
	db := openScheduledUpdateTestDB(t, &model.UpdateCheckState{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/webappsgo/casreg/releases" {
			t.Errorf("release request path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	now := time.Date(2026, time.December, 4, 11, 0, 0, 0, time.UTC)
	cfg := scheduledUpdateTestConfig(t)
	if err := runScheduledUpdateCheck(context.Background(), cfg, db, server.Client(), server.URL, false, nil, now); err != nil {
		t.Fatal(err)
	}
	state, err := model.LoadUpdateCheckState(db)
	if err != nil {
		t.Fatal(err)
	}
	if state.Channel != "stable" || state.CurrentVersion != "1.2.3" || state.LatestVersion != "1.2.3" || state.Available || state.CheckedAt != now.Unix() {
		t.Fatalf("persisted update check = %+v", state)
	}
}

func TestScheduledUpdateCheckNotifiesOnceForAnEligibleRelease(t *testing.T) {
	db := openScheduledUpdateTestDB(t, &model.UpdateCheckState{}, &model.ServerAdmin{}, &model.AdminNotification{})
	admin := model.ServerAdmin{Username: "release-admin", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 4, 11, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"tag_name":     "v1.2.4",
			"published_at": now.Add(-time.Hour).Format(time.RFC3339),
			"prerelease":   false,
			"draft":        false,
			"assets":       []any{},
		}})
	}))
	defer server.Close()

	cfg := scheduledUpdateTestConfig(t)
	for range 2 {
		if err := runScheduledUpdateCheck(context.Background(), cfg, db, server.Client(), server.URL, false, nil, now); err != nil {
			t.Fatal(err)
		}
	}
	state, err := model.LoadUpdateCheckState(db)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Available || state.LatestVersion != "1.2.4" {
		t.Fatalf("persisted update check = %+v", state)
	}
	var notifications int64
	if err := db.Model(&model.AdminNotification{}).Where("admin_id = ?", admin.ID).Count(&notifications).Error; err != nil {
		t.Fatal(err)
	}
	if notifications != 1 {
		t.Fatalf("update notifications = %d, want one", notifications)
	}
}

func TestScheduledUpdateCheckPreservesStateWhenReleaseRequestFails(t *testing.T) {
	db := openScheduledUpdateTestDB(t, &model.UpdateCheckState{})
	now := time.Date(2026, time.December, 4, 11, 0, 0, 0, time.UTC)
	previous := model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: now.Add(-time.Hour).Unix()}
	if err := model.SaveUpdateCheckState(db, previous); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if err := runScheduledUpdateCheck(context.Background(), scheduledUpdateTestConfig(t), db, server.Client(), server.URL, false, nil, now); err == nil {
		t.Fatal("scheduled update check accepted a failed release request")
	}
	state, err := model.LoadUpdateCheckState(db)
	if err != nil {
		t.Fatal(err)
	}
	if *state != previous {
		t.Fatalf("failed check changed persisted state: got %+v, want %+v", state, previous)
	}
}

func TestScheduledUpdateCheckDoesNotTouchReleaseServiceWithPendingStage(t *testing.T) {
	db := openScheduledUpdateTestDB(t, &model.UpdateCheckState{})
	cfg := scheduledUpdateTestConfig(t)
	stagedPath := filepath.Join(cfg.DataDir, "update", stagedUpdateName)
	if err := os.MkdirAll(filepath.Dir(stagedPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, []byte("staged"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("release service was called while an update was pending")
	}))
	defer server.Close()

	now := time.Date(2026, time.December, 4, 11, 0, 0, 0, time.UTC)
	if err := runScheduledUpdateCheck(context.Background(), cfg, db, server.Client(), server.URL, true, make(chan processAction, 1), now); err != nil {
		t.Fatal(err)
	}
	if _, err := model.LoadUpdateCheckState(db); err == nil {
		t.Fatal("pending update check unexpectedly wrote a new state")
	}
}

func openScheduledUpdateTestDB(t *testing.T, models ...any) *gorm.DB {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), "scheduled-update.db")
	db, err := gorm.Open(sqlite.Open(databasePath), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(models...); err != nil {
		t.Fatal(err)
	}
	return db
}

func scheduledUpdateTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		Version:    "1.2.3",
		BuildEpoch: "1796382000",
		DataDir:    t.TempDir(),
		I18n:       config.I18nConfig{DefaultLanguage: "en"},
		Server: config.ServerConfig{
			AdminPath: "operator",
			Update:    config.UpdateConfig{Branch: "stable", DeferDays: 0},
		},
	}
}
