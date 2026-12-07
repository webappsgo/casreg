package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gorm.io/gorm"
)

type adminBackupPageView struct {
	adminPageView
	Backups           []model.BackupRecord
	Settings          map[string]any
	RetentionFields   []string
	EncryptionEnabled bool
}

// AdminBackupWebAction handles the session-authenticated backup forms. Mount
// action values settings, password, password/remove, create, test, restore,
// and delete on their matching POST routes.
func AdminBackupWebAction(cfg *config.Config, db *gorm.DB, sched *scheduler.Scheduler, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		base := pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/backup")
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
			return
		}
		fail := func(code string) { http.Redirect(w, r, base+"?error="+code, http.StatusSeeOther) }
		pass := func(code string) { http.Redirect(w, r, base+"?notice="+code, http.StatusSeeOther) }
		switch action {
		case "settings":
			patch, err := backupSettingsPatchFromForm(r)
			if err != nil {
				fail("invalid")
				return
			}
			body, err := json.Marshal(patch)
			if err != nil {
				fail("invalid")
				return
			}
			response := invokeBackupAPI(r, http.MethodPatch, "/settings", body, AdminBackupSettingsAPI(cfg, db, sched))
			if response.Code < 200 || response.Code >= 300 {
				fail(backupAPIErrorCode(response))
				return
			}
			pass("settings-saved")
		case "password":
			if admin.CheckPassword(r.FormValue("current_password")) != nil {
				fail("password-auth")
				return
			}
			password, confirm := r.FormValue("password"), r.FormValue("confirm_password")
			if password == "" || password != confirm {
				fail("password-confirm")
				return
			}
			if cfg == nil || config.WriteBackupEncryptionPassword(cfg.ConfigDir, cfg.Security.EncryptionKey, password) != nil {
				fail("password-save")
				return
			}
			cfg.Backup.EncryptionPassword = password
			writeBackupAudit(db, r, "config.updated", "backup.encryption_password", "Backup encryption password updated")
			pass("password-saved")
		case "password/remove":
			if admin.CheckPassword(r.FormValue("current_password")) != nil {
				fail("password-auth")
				return
			}
			if complianceModeEnabled(cfg) {
				fail("compliance-password")
				return
			}
			if cfg == nil || config.WriteBackupEncryptionPassword(cfg.ConfigDir, cfg.Security.EncryptionKey, "") != nil {
				fail("password-save")
				return
			}
			cfg.Backup.EncryptionPassword = ""
			writeBackupAudit(db, r, "config.updated", "backup.encryption_password", "Backup encryption password removed")
			pass("password-removed")
		case "create":
			body, _ := json.Marshal(backupCreateRequest{Password: r.FormValue("password")})
			response := invokeBackupAPI(r, http.MethodPost, "", body, AdminBackupCreateAPI(cfg, db))
			if response.Code < 200 || response.Code >= 300 {
				fail(backupAPIErrorCode(response))
				return
			}
			pass("created")
		case "test":
			body, _ := json.Marshal(backupTestRequest{BackupFile: r.FormValue("backup_file"), Password: r.FormValue("password")})
			response := invokeBackupAPI(r, http.MethodPost, "/test", body, AdminBackupTestAPI(cfg))
			if response.Code < 200 || response.Code >= 300 {
				fail(backupAPIErrorCode(response))
				return
			}
			pass("tested")
		case "restore":
			request := backupRestoreRequest{BackupFile: r.FormValue("backup_file"), Password: r.FormValue("password"), ScheduledBackupPassword: r.FormValue("scheduled_backup_password"), Confirm: r.FormValue("confirm")}
			if request.Confirm != "RESTORE" {
				fail("restore-confirm")
				return
			}
			body, _ := json.Marshal(request)
			response := invokeBackupAPI(r, http.MethodPost, "/restore", body, AdminBackupRestoreAPI(cfg, db))
			if response.Code < 200 || response.Code >= 300 {
				fail(backupAPIErrorCode(response))
				return
			}
			pass("restored")
		case "delete":
			id := chi.URLParam(r, "id")
			if id == "" || r.FormValue("confirm") != id {
				fail("delete-confirm")
				return
			}
			response := invokeBackupAPIWithID(r, http.MethodDelete, "/"+id, nil, id, AdminBackupItemAPI(cfg, db))
			if response.Code < 200 || response.Code >= 300 {
				fail(backupAPIErrorCode(response))
				return
			}
			pass("deleted")
		default:
			http.NotFound(w, r)
		}
	}
}

func invokeBackupAPI(r *http.Request, method, suffix string, body []byte, handler http.HandlerFunc) *httptest.ResponseRecorder {
	return invokeBackupAPIWithID(r, method, suffix, body, "", handler)
}

func invokeBackupAPIWithID(r *http.Request, method, suffix string, body []byte, id string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "/api"+suffix, bytes.NewReader(body)).WithContext(r.Context())
	if id != "" {
		route := chi.NewRouteContext()
		route.URLParams.Add("id", id)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func backupAPIErrorCode(response *httptest.ResponseRecorder) string {
	var envelope struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(response.Body.Bytes(), &envelope) == nil && envelope.Error != "" {
		return strings.ToLower(strings.ReplaceAll(envelope.Error, "_", "-"))
	}
	return "action-failed"
}

func backupSettingsPatchFromForm(r *http.Request) (map[string]any, error) {
	patch := map[string]any{"backup": map[string]any{"retention": map[string]any{}}, "import": map[string]any{}}
	backup := patch["backup"].(map[string]any)
	retention := backup["retention"].(map[string]any)
	imports := patch["import"].(map[string]any)
	for _, key := range []string{"enabled", "hourly_enabled"} {
		values := r.Form["backup."+key]
		if len(values) == 0 {
			return nil, fmt.Errorf("missing boolean")
		}
		value := values[len(values)-1]
		if value != "0" && value != "1" {
			return nil, fmt.Errorf("invalid boolean")
		}
		backup[key] = value == "1"
	}
	backup["schedule"] = strings.TrimSpace(r.FormValue("backup.schedule"))
	for _, key := range []string{"max_backups", "keep_weekly", "keep_monthly", "keep_yearly"} {
		number, err := strconv.Atoi(r.FormValue("backup.retention." + key))
		if err != nil {
			return nil, err
		}
		retention[key] = number
	}
	retention["max_total_size"] = strings.TrimSpace(r.FormValue("backup.retention.max_total_size"))
	for _, key := range []string{"max_archive_size", "max_expanded_size", "max_file_size"} {
		imports[key] = strings.TrimSpace(r.FormValue("import." + key))
	}
	for _, key := range []string{"max_files", "max_ratio"} {
		number, err := strconv.Atoi(r.FormValue("import." + key))
		if err != nil {
			return nil, err
		}
		imports[key] = number
	}
	return patch, nil
}

// AdminBackupPage renders backup inventory, settings, and no-JavaScript action forms.
func AdminBackupPage(cfg *config.Config, db *gorm.DB, assets fs.FS, sched *scheduler.Scheduler) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(assets, "server/template/page/admin_backup.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Backup page unavailable", http.StatusInternalServerError)
			return
		}
		lang := accountLanguage(cfg, r)
		view := adminBackupPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(lang, "admin.backup.title")), EncryptionEnabled: cfg != nil && cfg.Backup.EncryptionPassword != ""}
		view.CurrentPage = "backup"
		view.Description = i18n.Translate(lang, "admin.backup.description")
		if notice := r.URL.Query().Get("notice"); notice != "" {
			view.Notice = i18n.Translate(lang, "admin.backup.notice."+notice)
		}
		if failure := r.URL.Query().Get("error"); failure != "" {
			view.Error = i18n.Translate(lang, "admin.backup.error."+failure)
			if view.Error == "admin.backup.error."+failure {
				view.Error = i18n.Translate(lang, "admin.backup.error.action-failed")
			}
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if db == nil || db.Order("snapshot_at DESC, id DESC").Limit(200).Find(&view.Backups).Error != nil {
			http.Error(w, "Backup records are unavailable", http.StatusInternalServerError)
			return
		}
		if cfg == nil {
			http.Error(w, "Backup service is unavailable", http.StatusServiceUnavailable)
			return
		}
		file, err := readBackupSettingsFile(cfg.ConfigDir)
		if err != nil {
			http.Error(w, "Backup settings are unavailable", http.StatusInternalServerError)
			return
		}
		view.Settings = backupSettingsView(cfg, file, sched)
		view.RetentionFields = []string{"max_backups", "keep_weekly", "keep_monthly", "keep_yearly"}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}
