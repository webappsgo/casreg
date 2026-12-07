package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gorm.io/gorm"
)

func TestBackupSettingsPatchFromFormBuildsCanonicalValues(t *testing.T) {
	values := url.Values{
		"backup.enabled": {"0", "1"}, "backup.hourly_enabled": {"0"}, "backup.schedule": {"0 3 * * *"},
		"backup.retention.max_backups": {"4"}, "backup.retention.keep_weekly": {"2"},
		"backup.retention.keep_monthly": {"1"}, "backup.retention.keep_yearly": {"3"},
		"backup.retention.max_total_size": {"50G"}, "import.max_archive_size": {"2G"},
		"import.max_expanded_size": {"8G"}, "import.max_files": {"20000"},
		"import.max_file_size": {"1G"}, "import.max_ratio": {"120"},
	}
	request := httptest.NewRequest("POST", "/backup/settings", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	patch, err := backupSettingsPatchFromForm(request)
	if err != nil {
		t.Fatalf("backupSettingsPatchFromForm returned error: %v", err)
	}
	backup := patch["backup"].(map[string]any)
	retention := backup["retention"].(map[string]any)
	imports := patch["import"].(map[string]any)
	if backup["enabled"] != true || backup["hourly_enabled"] != false || backup["schedule"] != "0 3 * * *" {
		t.Fatalf("unexpected backup settings: %#v", backup)
	}
	if retention["max_backups"] != 4 || retention["max_total_size"] != "50G" {
		t.Fatalf("unexpected retention settings: %#v", retention)
	}
	if imports["max_files"] != 20000 || imports["max_ratio"] != 120 {
		t.Fatalf("unexpected import settings: %#v", imports)
	}
}

func TestBackupSettingsPatchFromFormRejectsInvalidValue(t *testing.T) {
	values := url.Values{"backup.enabled": {"1"}, "backup.hourly_enabled": {"0"}, "backup.schedule": {"0 2 * * *"}, "backup.retention.max_backups": {"nope"}}
	request := httptest.NewRequest("POST", "/backup/settings", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := backupSettingsPatchFromForm(request); err == nil {
		t.Fatal("invalid retention count was accepted")
	}
}

func TestAdminBackupWebActionRequiresAdminPostAndCSRF(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	page := backupActionTestPage(cfg, db, nil, "test")

	unauthorized := httptest.NewRecorder()
	AdminBackupWebAction(cfg, db, nil, "test").ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/server/administration/backup", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous action status=%d location=%q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}

	method := httptest.NewRequest(http.MethodGet, "/server/administration/backup", nil)
	method.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	methodResponse := httptest.NewRecorder()
	page.ServeHTTP(methodResponse, method)
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET action status=%d Allow=%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}

	csrf := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader("backup_file=backup.tar.gz"))
	csrf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrf.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	csrfResponse := httptest.NewRecorder()
	page.ServeHTTP(csrfResponse, csrf)
	if csrfResponse.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF status=%d body=%s", csrfResponse.Code, csrfResponse.Body.String())
	}
}

func TestAdminBackupWebActionDispatchesVerifiedTestAndRestore(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.BackupRecord{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.BackupDir = t.TempDir()
	backupName := "backup-test.tar.gz"
	archive, _, err := model.BuildBackupArchive(
		[]model.BackupArchiveFile{{Path: "server.yml", Data: []byte("server: {}\n"), Mode: 0o600, Mtime: time.Now().UTC()}},
		model.BackupArchiveManifest{Type: "full"}, "", time.Now().UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.BackupDir, backupName), archive, 0o600); err != nil {
		t.Fatal(err)
	}

	testPage := backupActionTestPage(cfg, db, nil, "test")
	testResponse := postBackupPageForm(t, testPage, cfg, token, url.Values{"backup_file": {backupName}})
	if testResponse.Code != http.StatusSeeOther || testResponse.Header().Get("Location") != "/server/administration/backup?notice=tested" {
		t.Fatalf("test action status=%d location=%q body=%s", testResponse.Code, testResponse.Header().Get("Location"), testResponse.Body.String())
	}

	restorePage := backupActionTestPage(cfg, db, nil, "restore")
	restoreResponse := postBackupPageForm(t, restorePage, cfg, token, url.Values{
		"backup_file": {backupName}, "confirm": {"RESTORE"},
	})
	if restoreResponse.Code != http.StatusSeeOther || restoreResponse.Header().Get("Location") != "/server/administration/backup?error=restore-lifecycle-unavailable" {
		t.Fatalf("restore action status=%d location=%q body=%s", restoreResponse.Code, restoreResponse.Header().Get("Location"), restoreResponse.Body.String())
	}
	var count int64
	if err := db.Model(&model.AuditLog{}).Where("action = ?", "backup.restore_requested").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("restore audit count=%d error=%v", count, err)
	}
}

func TestAdminBackupWebActionSavesSettingsAndUpdatesScheduler(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"backup_daily":  {Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"},
		"backup_hourly": {Enabled: false, Schedule: "@hourly", RetryDelay: "5m", Timeout: "1h"},
	}
	for _, task := range []model.SchedulerTask{
		{ID: "backup_daily", Name: "Daily backup", TaskType: "local", Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"},
		{ID: "backup_hourly", Name: "Hourly backup", TaskType: "local", Enabled: false, Schedule: "@hourly", RetryDelay: "5m", Timeout: "1h"},
	} {
		if err := db.Create(&task).Error; err != nil {
			t.Fatal(err)
		}
	}
	sched := scheduler.New(cfg, db, nil)
	for _, task := range []struct {
		id, name, schedule string
		enabled            bool
	}{
		{"backup_daily", "Daily backup", "0 2 * * *", true},
		{"backup_hourly", "Hourly backup", "@hourly", false},
	} {
		if err := sched.Register(task.id, task.name, task.schedule, "local", task.enabled, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	page := backupActionTestPage(cfg, db, sched, "settings")
	values := url.Values{
		"backup.enabled": {"0"}, "backup.hourly_enabled": {"0"}, "backup.schedule": {"0 2 * * *"},
		"backup.retention.max_backups": {"4"}, "backup.retention.keep_weekly": {"2"},
		"backup.retention.keep_monthly": {"1"}, "backup.retention.keep_yearly": {"3"},
		"backup.retention.max_total_size": {"50G"}, "import.max_archive_size": {"2G"},
		"import.max_expanded_size": {"8G"}, "import.max_files": {"20000"},
		"import.max_file_size": {"1G"}, "import.max_ratio": {"120"},
	}
	response := postBackupPageForm(t, page, cfg, token, values)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/backup?notice=settings-saved" {
		t.Fatalf("settings action status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	daily, err := sched.TaskSettingsByID("backup_daily")
	if err != nil || daily.Enabled {
		t.Fatalf("daily backup task after save=%+v error=%v", daily, err)
	}
	if cfg.Scheduler.Tasks["backup_daily"].Enabled {
		t.Fatal("configuration retained the enabled daily schedule after it was disabled")
	}
}

func backupActionTestPage(cfg *config.Config, db *gorm.DB, sched *scheduler.Scheduler, action string) http.Handler {
	router := chi.NewRouter()
	router.Post("/server/{admin_path}/backup", AdminBackupWebAction(cfg, db, sched, action))
	return protectedAdminPage(cfg, db, router)
}

func postBackupPageForm(t *testing.T, page http.Handler, cfg *config.Config, adminToken string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values.Set("csrf_token", csrf)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	return response
}
