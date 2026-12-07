package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gorm.io/gorm"
)

func TestAdminBackupCreateAndTest(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:backup-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.BackupRecord{}, &model.AppSecret{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backup")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "assets", "logo.png"), []byte("fake-branding-image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: secret\n  backup:\n    encryption_password: secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.AppSecret{Name: "installation_secret", Value: "encoded"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: "test", ConfigDir: configDir, DataDir: dataDir, BackupDir: backupDir, Database: config.DatabaseConfig{Type: "postgres"}}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/backup", bytes.NewBufferString(`{}`))
	AdminBackupCreateAPI(cfg, db)(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create returned %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data model.BackupRecord `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Data.Verified || response.Data.Filename == "" {
		t.Fatalf("backup not marked verified: %#v", response.Data)
	}
	archivePath := filepath.Join(backupDir, response.Data.Filename)
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := model.VerifyBackupArchive(archive, "", defaultBackupLimits())
	if err != nil {
		t.Fatal(err)
	}
	if string(verified.Files["secrets.yml"]) == "" || bytes.Contains(verified.Files["secrets.yml"], []byte("secret")) {
		t.Fatalf("secret values were not blanked: %s", verified.Files["secrets.yml"])
	}
	if string(verified.Files["assets/logo.png"]) != "fake-branding-image" {
		t.Fatalf("data-directory branding asset missing from backup: %#v", verified.Files)
	}
}

func TestAdminBackupSettingsAPIReadsAndPersistsPartialSettings(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:backup-settings-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}, &model.SchedulerTask{}); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	initial := []byte("server:\n  update:\n    branch: stable\n  backup:\n    retention:\n      keep_weekly: 2\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "maintenance.yml"), initial, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Backup: config.BackupConfig{}, Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"}, "backup_hourly": {Enabled: false, Schedule: "@hourly", RetryDelay: "5m", Timeout: "1h"}}}}
	handler := AdminBackupSettingsAPI(cfg, db, nil)
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/backup/settings", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"keep_weekly": 2`) || !strings.Contains(get.Body.String(), `"enabled": false`) || strings.Contains(get.Body.String(), "password") {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/backup/settings", bytes.NewBufferString(`{"backup":{"retention":{"max_backups":3,"max_total_size":"50G"}},"import":{"max_files":5000}}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"max_backups": 3`) {
		t.Fatalf("PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	settings, err := os.ReadFile(filepath.Join(configDir, "server.d", "maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"branch: stable", "keep_weekly: 2", "max_backups: 3", "max_total_size: 50G", "max_files: 5000"} {
		if !strings.Contains(string(settings), expected) {
			t.Errorf("settings file lacks %q: %s", expected, settings)
		}
	}
}

func TestAdminBackupSettingsAPIRejectsUnknownAndInvalidValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:backup-settings-validation-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir()}
	handler := AdminBackupSettingsAPI(cfg, db, nil)
	for _, test := range []struct {
		body   string
		status int
	}{
		{`{"backup":{"retention":{"unknown":1}}}`, http.StatusBadRequest},
		{`{"backup":{"retention":{"max_backups":0}}}`, http.StatusUnprocessableEntity},
		{`{"backup":{"schedule":"61 * * * *"}}`, http.StatusUnprocessableEntity},
		{`{"backup":{"encryption":{"enabled":true}}}`, http.StatusBadRequest},
	} {
		request := httptest.NewRequest(http.MethodPatch, "/backup/settings", strings.NewReader(test.body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("body %s returned %d, want %d: %s", test.body, response.Code, test.status, response.Body.String())
		}
	}
}

func TestAdminBackupSettingsAPIUpdatesSchedulerAndCanonicalConfig(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:backup-settings-scheduler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}, &model.SchedulerTask{}); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	cfg := &config.Config{ConfigDir: configDir, Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"}}}}
	if err := db.Create(&model.SchedulerTask{ID: "backup_daily", Name: "Daily backup", TaskType: "local", Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"}).Error; err != nil {
		t.Fatal(err)
	}
	sched := scheduler.New(cfg, db, nil)
	if err := sched.Register("backup_daily", "Daily backup", "0 2 * * *", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/backup/settings", strings.NewReader(`{"backup":{"enabled":false,"schedule":"15 3 * * *"}}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	AdminBackupSettingsAPI(cfg, db, sched).ServeHTTP(response, patch)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	task, err := sched.TaskSettingsByID("backup_daily")
	if err != nil {
		t.Fatal(err)
	}
	if task.Enabled || task.Schedule != "15 3 * * *" {
		t.Fatalf("scheduler task not updated: %+v", task)
	}
	if cfg.Scheduler.Tasks["backup_daily"].Enabled || cfg.Scheduler.Tasks["backup_daily"].Schedule != task.Schedule {
		t.Fatalf("config scheduler task not synchronized: %+v", cfg.Scheduler.Tasks["backup_daily"])
	}
	settings, err := os.ReadFile(filepath.Join(configDir, "server.d", "maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settings), "schedule: 15 3 * * *") || !strings.Contains(string(settings), "enabled: false") {
		t.Fatalf("canonical scheduler settings missing: %s", settings)
	}
}
