package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type backupCreateRequest struct {
	Password string `json:"password"`
}

type backupTestRequest struct {
	BackupFile string `json:"backup_file"`
	Password   string `json:"password"`
}

type backupRestoreRequest struct {
	BackupFile              string `json:"backup_file"`
	Password                string `json:"password"`
	ScheduledBackupPassword string `json:"scheduled_backup_password"`
	Confirm                 string `json:"confirm"`
}

// AdminBackupListAPI lists verified backup metadata without exposing paths.
func AdminBackupListAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var backups []model.BackupRecord
		if err := db.Order("snapshot_at DESC, id DESC").Find(&backups).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_LIST_FAILED", "Backups are unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, backups)
	}
}

// AdminBackupCreateAPI creates and verifies a point-in-time full backup.
func AdminBackupCreateAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request backupCreateRequest
		if err := decodeIdentityRequest(w, r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Backup request is invalid", nil)
			return
		}
		password := request.Password
		if password == "" && cfg != nil {
			password = cfg.Backup.EncryptionPassword
		}
		if complianceModeEnabled(cfg) && password == "" {
			writeError(w, r, http.StatusConflict, "COMPLIANCE_REQUIRES_ENCRYPTION", "Compliance mode requires an encryption password", nil)
			return
		}
		files, err := collectBackupFiles(cfg, db)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup contents could not be collected", nil)
			return
		}
		now := time.Now().UTC()
		data, manifest, err := model.BuildBackupArchive(files, model.BackupArchiveManifest{AppVersion: cfg.Version, CreatedBy: backupActorID(r), Type: "full"}, password, now)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup archive could not be created", nil)
			return
		}
		limits := defaultBackupLimits()
		verified, err := model.VerifyBackupArchive(data, password, limits)
		if err != nil || len(verified.Files) != len(manifest.Files) {
			writeBackupAudit(db, r, "backup.verification_failed", "", "archive verification failed")
			writeError(w, r, http.StatusInternalServerError, "BACKUP_VERIFY_FAILED", "Backup verification failed", nil)
			return
		}
		if cfg == nil || strings.TrimSpace(cfg.BackupDir) == "" {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup directory is unavailable", nil)
			return
		}
		if err := os.MkdirAll(cfg.BackupDir, 0o700); err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup directory is unavailable", nil)
			return
		}
		if err := os.Chmod(cfg.BackupDir, 0o700); err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup directory permissions could not be secured", nil)
			return
		}
		extension := ".tar.gz"
		if manifest.Encrypted {
			extension += ".enc"
		}
		name := fmt.Sprintf("%s_backup_%s_%s%s", config.InternalName, now.Format("2006-01-02"), now.Format("150405"), extension)
		fullPath := filepath.Join(cfg.BackupDir, name)
		if err := writeBackupFile(fullPath, data); err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup archive could not be stored", nil)
			return
		}
		id := uuid.NewString()
		record := model.BackupRecord{BackupID: id, Filename: name, Type: "full", Size: int64(len(data)), SHA256: manifest.SHA256, SnapshotAt: manifest.SnapshotAt, Verified: true}
		if err := db.Create(&record).Error; err != nil {
			_ = os.Remove(fullPath)
			writeError(w, r, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup metadata could not be stored", nil)
			return
		}
		writeBackupAudit(db, r, "backup.created", name, "full backup verified")
		writeSuccess(w, r, http.StatusCreated, record)
	}
}

// AdminBackupItemAPI reads metadata or safely deletes an unreferenced archive.
func AdminBackupItemAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var record model.BackupRecord
		if err := db.Where("backup_id = ?", chi.URLParam(r, "id")).First(&record).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup does not exist", nil)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			writeSuccess(w, r, http.StatusOK, record)
			return
		}
		if r.Method != http.MethodDelete {
			methodNotAllowed(w, r, "GET, HEAD, DELETE")
			return
		}
		var dependents []model.BackupRecord
		if err := db.Where("base_backup = ?", record.Filename).Find(&dependents).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_DELETE_FAILED", "Backup dependencies are unavailable", nil)
			return
		}
		if len(dependents) > 0 {
			ids := make([]string, 0, len(dependents))
			for _, dependent := range dependents {
				ids = append(ids, dependent.BackupID)
			}
			writeBackupAudit(db, r, "backup.delete_rejected", record.Filename, "retained incremental depends on base")
			writeError(w, r, http.StatusConflict, "BACKUP_BASE_IN_USE", "Backup is the base of a retained incremental", map[string]any{"dependent_backup_ids": ids})
			return
		}
		fullPath, err := backupRecordPath(cfg, record.Filename)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_DELETE_FAILED", "Backup path is invalid", nil)
			return
		}
		if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_DELETE_FAILED", "Backup archive could not be removed", nil)
			return
		}
		if err := db.Delete(&record).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_DELETE_FAILED", "Backup metadata could not be removed", nil)
			return
		}
		writeBackupAudit(db, r, "backup.deleted", record.Filename, "backup deleted")
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

// AdminBackupDownloadAPI streams a verified archive selected by opaque ID.
func AdminBackupDownloadAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var record model.BackupRecord
		if err := db.Where("backup_id = ? AND verified = ?", chi.URLParam(r, "id"), true).First(&record).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup does not exist", nil)
			return
		}
		fullPath, err := backupRecordPath(cfg, record.Filename)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup does not exist", nil)
			return
		}
		file, err := os.Open(fullPath)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup does not exist", nil)
			return
		}
		defer func() { _ = file.Close() }()
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+record.Filename+"\"")
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = io.Copy(w, file)
	}
}

// AdminBackupTestAPI verifies an archive without changing live files.
func AdminBackupTestAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request backupTestRequest
		if err := decodeIdentityRequest(w, r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Backup test request is invalid", nil)
			return
		}
		if cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "Backup service is unavailable", nil)
			return
		}
		name := request.BackupFile
		if name == "" {
			name = newestFullBackup(cfg.BackupDir)
		}
		fullPath, err := backupRecordPath(cfg, name)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup archive does not exist", nil)
			return
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup archive does not exist", nil)
			return
		}
		verified, err := model.VerifyBackupArchive(data, request.Password, defaultBackupLimits())
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "BACKUP_VERIFICATION_FAILED", "Backup archive failed verification", map[string]string{"reason": backupVerificationReason(err)})
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"verified": true, "filename": name, "files": len(verified.Files), "sha256": verified.Manifest.SHA256})
	}
}

// AdminBackupRestoreAPI validates authorization inputs and archive integrity.
// The application lifecycle owns the maintenance-mode restore transition.
func AdminBackupRestoreAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request backupRestoreRequest
		if err := decodeIdentityRequest(w, r, &request); err != nil || request.Confirm != "RESTORE" {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Typed confirmation RESTORE is required", nil)
			return
		}
		if cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "Backup service is unavailable", nil)
			return
		}
		fullPath, err := backupRecordPath(cfg, request.BackupFile)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup archive does not exist", nil)
			return
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup archive does not exist", nil)
			return
		}
		verified, err := model.VerifyBackupArchive(data, request.Password, defaultBackupLimits())
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "BACKUP_VERIFICATION_FAILED", "Backup archive failed verification", map[string]string{"reason": backupVerificationReason(err)})
			return
		}
		if verified.Manifest.Encrypted && request.ScheduledBackupPassword == "" {
			writeError(w, r, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "A new scheduled backup password is required", nil)
			return
		}
		writeBackupAudit(db, r, "backup.restore_requested", request.BackupFile, "archive verified; lifecycle restore must be started")
		writeError(w, r, http.StatusServiceUnavailable, "RESTORE_LIFECYCLE_UNAVAILABLE", "Restore requires the server maintenance lifecycle", nil)
	}
}

// AdminBackupSettingsAPI reads and updates canonical backup/import settings.
// A scheduler is required when backup task settings change so the live tasks,
// scheduler database, and maintenance.yml remain aligned.
func AdminBackupSettingsAPI(cfg *config.Config, db *gorm.DB, sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || cfg.ConfigDir == "" {
			writeError(w, r, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "Backup configuration is unavailable", nil)
			return
		}
		file, err := readBackupSettingsFile(cfg.ConfigDir)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_SETTINGS_UNAVAILABLE", "Backup settings are unavailable", nil)
			return
		}
		current := backupSettingsView(cfg, file, sched)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": current})
			return
		}
		if r.Method != http.MethodPatch {
			methodNotAllowed(w, r, "GET, HEAD, PATCH")
			return
		}
		var patch map[string]any
		if err := decodeSettingsJSON(w, r, &patch); err != nil || patch == nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Backup settings must be a JSON object", nil)
			return
		}
		if err := validateBackupSettingsPatch(patch); err != nil {
			writeError(w, r, http.StatusBadRequest, "UNKNOWN_SETTING", err.Error(), nil)
			return
		}
		updated := mergeBackupSettings(current, patch)
		if err := validateBackupSettings(updated); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		dailyChanged := nestedField(patch, "backup", "enabled") != nil || nestedField(patch, "backup", "schedule") != nil
		hourlyChanged := nestedField(patch, "backup", "hourly_enabled") != nil
		if (dailyChanged || hourlyChanged) && sched == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Backup scheduler settings cannot be changed right now", nil)
			return
		}
		var oldDaily, oldHourly model.SchedulerTask
		if dailyChanged {
			oldDaily, err = sched.TaskSettingsByID("backup_daily")
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Daily backup task is unavailable", nil)
				return
			}
		}
		if hourlyChanged {
			oldHourly, err = sched.TaskSettingsByID("backup_hourly")
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Hourly backup task is unavailable", nil)
				return
			}
		}
		oldBytes, oldExists, err := readBackupMaintenanceBytes(cfg.ConfigDir)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_SETTINGS_UNAVAILABLE", "Backup settings are unavailable", nil)
			return
		}
		persisted := backupSettingsConfigPatch(patch)
		if err := writeBackupMaintenanceConfig(cfg.ConfigDir, persisted); err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_SETTINGS_SAVE_FAILED", "Backup settings could not be saved", nil)
			return
		}
		if dailyChanged {
			if err := updateBackupSchedulerTask(cfg, sched, "backup_daily", updated, true); err != nil {
				_ = restoreBackupMaintenanceBytes(cfg.ConfigDir, oldBytes, oldExists)
				writeError(w, r, http.StatusUnprocessableEntity, "SCHEDULER_UPDATE_FAILED", "Daily backup schedule could not be applied", nil)
				return
			}
		}
		if hourlyChanged {
			if err := updateBackupSchedulerTask(cfg, sched, "backup_hourly", updated, false); err != nil {
				if dailyChanged {
					_ = restoreBackupSchedulerTask(cfg, sched, oldDaily)
				}
				_ = restoreBackupSchedulerTask(cfg, sched, oldHourly)
				_ = restoreBackupMaintenanceBytes(cfg.ConfigDir, oldBytes, oldExists)
				writeError(w, r, http.StatusUnprocessableEntity, "SCHEDULER_UPDATE_FAILED", "Hourly backup schedule could not be applied", nil)
				return
			}
		}
		writeBackupAudit(db, r, "config.updated", "backup", "Backup settings updated")
		writeSuccess(w, r, http.StatusOK, map[string]any{"settings": updated})
	}
}

func backupSettingsView(cfg *config.Config, file map[string]any, sched *scheduler.Scheduler) map[string]any {
	defaultDaily := config.SchedulerTaskConfig{Enabled: true, Schedule: "0 2 * * *", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"}
	defaultHourly := config.SchedulerTaskConfig{Enabled: false, Schedule: "@hourly", RetryDelay: "5m", Timeout: "1h"}
	daily, hourly := defaultDaily, defaultHourly
	if cfg.Scheduler.Tasks != nil {
		if task, ok := cfg.Scheduler.Tasks["backup_daily"]; ok {
			daily = task
		}
		if task, ok := cfg.Scheduler.Tasks["backup_hourly"]; ok {
			hourly = task
		}
	}
	if sched != nil {
		if task, err := sched.TaskSettingsByID("backup_daily"); err == nil {
			daily.Enabled, daily.Schedule = task.Enabled, task.Schedule
		}
		if task, err := sched.TaskSettingsByID("backup_hourly"); err == nil {
			hourly.Enabled, hourly.Schedule = task.Enabled, task.Schedule
		}
	}
	server := backupMap(file["server"])
	schedulerMap := backupMap(server["scheduler"])
	tasks := backupMap(schedulerMap["tasks"])
	if task := backupMap(tasks["backup_daily"]); task != nil {
		if value, ok := task["enabled"].(bool); ok {
			daily.Enabled = value
		}
		if value, ok := task["schedule"].(string); ok && value != "" {
			daily.Schedule = value
		}
	}
	if task := backupMap(tasks["backup_hourly"]); task != nil {
		if value, ok := task["enabled"].(bool); ok {
			hourly.Enabled = value
		}
		if value, ok := task["schedule"].(string); ok && value != "" {
			hourly.Schedule = value
		}
	}
	backup := backupMap(server["backup"])
	retention := backupMap(backup["retention"])
	retentionValues := map[string]any{"max_backups": 1, "keep_weekly": 0, "keep_monthly": 0, "keep_yearly": 0, "max_total_size": "10%"}
	for key := range retentionValues {
		if value, ok := retention[key]; ok {
			retentionValues[key] = value
		}
	}
	imports := backupMap(server["import"])
	importValues := map[string]any{"max_archive_size": "1G", "max_expanded_size": "4G", "max_files": 10000, "max_file_size": "512M", "max_ratio": 100}
	for key := range importValues {
		if value, ok := imports[key]; ok {
			importValues[key] = value
		}
	}
	return map[string]any{
		"backup": map[string]any{
			"enabled": daily.Enabled, "hourly_enabled": hourly.Enabled, "schedule": daily.Schedule,
			"retention":  retentionValues,
			"encryption": map[string]any{"enabled": cfg.Backup.EncryptionPassword != ""},
		},
		"import": importValues,
	}
}

func validateBackupSettingsPatch(patch map[string]any) error {
	for section, raw := range patch {
		values, ok := raw.(map[string]any)
		if !ok || section != "backup" && section != "import" {
			return fmt.Errorf("unknown backup settings key %q", section)
		}
		if section == "backup" {
			for key, value := range values {
				switch key {
				case "enabled", "hourly_enabled":
					if _, ok := value.(bool); !ok {
						return fmt.Errorf("backup.%s must be a boolean", key)
					}
				case "schedule":
					if _, ok := value.(string); !ok {
						return fmt.Errorf("backup.schedule must be a string")
					}
				case "retention":
					retention, ok := value.(map[string]any)
					if !ok {
						return fmt.Errorf("backup.retention must be an object")
					}
					for name := range retention {
						if name != "max_backups" && name != "keep_weekly" && name != "keep_monthly" && name != "keep_yearly" && name != "max_total_size" {
							return fmt.Errorf("unknown backup.retention key %q", name)
						}
					}
				default:
					return fmt.Errorf("unknown backup setting %q", key)
				}
			}
		} else {
			for key := range values {
				if key != "max_archive_size" && key != "max_expanded_size" && key != "max_files" && key != "max_file_size" && key != "max_ratio" {
					return fmt.Errorf("unknown import setting %q", key)
				}
			}
		}
	}
	return nil
}

func validateBackupSettings(settings map[string]any) error {
	backup := backupMap(settings["backup"])
	if !isFiveFieldCron(backup["schedule"].(string)) {
		return errors.New("backup.schedule must be a valid five-field cron expression")
	}
	retention := backupMap(backup["retention"])
	for name, minimum := range map[string]int64{"max_backups": 1, "keep_weekly": 0, "keep_monthly": 0, "keep_yearly": 0} {
		value, ok := backupInteger(retention[name])
		if !ok || value < minimum {
			return fmt.Errorf("backup.retention.%s must be at least %d", name, minimum)
		}
	}
	if _, ok := backupSize(retention["max_total_size"], true); !ok {
		return errors.New("backup.retention.max_total_size must be 0, a percentage, or a size")
	}
	imports := backupMap(settings["import"])
	for _, name := range []string{"max_archive_size", "max_expanded_size", "max_file_size"} {
		if _, ok := backupSize(imports[name], false); !ok {
			return fmt.Errorf("import.%s must be a valid size", name)
		}
	}
	for name, minimum := range map[string]int64{"max_files": 1, "max_ratio": 1} {
		value, ok := backupInteger(imports[name])
		if !ok || value < minimum {
			return fmt.Errorf("import.%s must be at least %d", name, minimum)
		}
	}
	return nil
}

func mergeBackupSettings(current, patch map[string]any) map[string]any {
	merged := map[string]any{"backup": cloneBackupMap(backupMap(current["backup"])), "import": cloneBackupMap(backupMap(current["import"]))}
	for section, raw := range patch {
		updates := backupMap(raw)
		base := backupMap(merged[section])
		for key, value := range updates {
			if key == "retention" {
				retention := backupMap(base["retention"])
				for name, item := range backupMap(value) {
					retention[name] = item
				}
				base[key] = retention
			} else {
				base[key] = value
			}
		}
		merged[section] = base
	}
	return merged
}

func backupSettingsConfigPatch(patch map[string]any) map[string]any {
	server := map[string]any{}
	if backup, ok := patch["backup"].(map[string]any); ok {
		serverBackup := map[string]any{}
		if retention, exists := backup["retention"]; exists {
			serverBackup["retention"] = retention
		}
		if len(serverBackup) > 0 {
			server["backup"] = serverBackup
		}
		tasks := map[string]any{}
		if enabled, ok := backup["enabled"]; ok {
			tasks["backup_daily"] = map[string]any{"enabled": enabled}
		}
		if schedule, ok := backup["schedule"]; ok {
			daily := backupMap(tasks["backup_daily"])
			daily["schedule"] = schedule
			tasks["backup_daily"] = daily
		}
		if enabled, ok := backup["hourly_enabled"]; ok {
			tasks["backup_hourly"] = map[string]any{"enabled": enabled}
		}
		if len(tasks) > 0 {
			server["scheduler"] = map[string]any{"tasks": tasks}
		}
	}
	if imports, ok := patch["import"]; ok {
		server["import"] = imports
	}
	return map[string]any{"server": server}
}

func updateBackupSchedulerTask(cfg *config.Config, sched *scheduler.Scheduler, id string, settings map[string]any, daily bool) error {
	current := config.SchedulerTaskConfig{Enabled: daily, Schedule: "@hourly", RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"}
	if daily {
		current.Schedule = "0 2 * * *"
	}
	if task, err := sched.TaskSettingsByID(id); err == nil {
		current.Enabled, current.Schedule, current.RetryOnFail, current.RetryDelay, current.Timeout = task.Enabled, task.Schedule, task.RetryOnFail, task.RetryDelay, task.Timeout
	} else if value, ok := cfg.Scheduler.Tasks[id]; ok {
		current = value
	}
	if current.Schedule == "" {
		current.Schedule = "@hourly"
		if daily {
			current.Schedule = "0 2 * * *"
		}
	}
	if current.RetryDelay == "" {
		current.RetryDelay = "5m"
	}
	if current.Timeout == "" {
		current.Timeout = "1h"
	}
	section := backupMap(settings["backup"])
	var enabled *bool
	schedule := current.Schedule
	if daily {
		if value, ok := section["enabled"].(bool); ok {
			enabled = &value
		}
		if value, ok := section["schedule"].(string); ok {
			schedule = value
		}
	} else if value, ok := section["hourly_enabled"].(bool); ok {
		enabled = &value
	}
	if err := sched.UpdateTaskConfiguration(id, schedule, current.RetryOnFail, current.RetryDelay, current.Timeout, enabled); err != nil {
		return err
	}
	if cfg.Scheduler.Tasks == nil {
		cfg.Scheduler.Tasks = make(map[string]config.SchedulerTaskConfig)
	}
	current.Schedule = schedule
	if enabled != nil {
		current.Enabled = *enabled
	}
	cfg.Scheduler.Tasks[id] = current
	return nil
}

func restoreBackupSchedulerTask(cfg *config.Config, sched *scheduler.Scheduler, task model.SchedulerTask) error {
	enabled := task.Enabled
	if err := sched.UpdateTaskConfiguration(task.ID, task.Schedule, task.RetryOnFail, task.RetryDelay, task.Timeout, &enabled); err != nil {
		return err
	}
	if cfg.Scheduler.Tasks == nil {
		cfg.Scheduler.Tasks = make(map[string]config.SchedulerTaskConfig)
	}
	cfg.Scheduler.Tasks[task.ID] = config.SchedulerTaskConfig{Enabled: task.Enabled, Schedule: task.Schedule, RetryOnFail: task.RetryOnFail, RetryDelay: task.RetryDelay, Timeout: task.Timeout}
	return nil
}

func readBackupSettingsFile(configDir string) (map[string]any, error) {
	path := filepath.Join(configDir, "server.d", "maintenance.yml")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func readBackupMaintenanceBytes(configDir string) ([]byte, bool, error) {
	path := filepath.Join(configDir, "server.d", "maintenance.yml")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return data, err == nil, err
}

func writeBackupMaintenanceConfig(configDir string, updates map[string]any) error {
	if len(updates["server"].(map[string]any)) == 0 {
		return nil
	}
	path := filepath.Join(configDir, "server.d", "maintenance.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(filepath.Dir(path)); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("maintenance config directory is unsafe")
	}
	values, err := readBackupSettingsFile(configDir)
	if err != nil {
		return err
	}
	mergeBackupYAML(values, updates)
	data, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writeBackupConfigBytes(path, data)
}

func restoreBackupMaintenanceBytes(configDir string, data []byte, existed bool) error {
	path := filepath.Join(configDir, "server.d", "maintenance.yml")
	if !existed {
		return os.Remove(path)
	}
	return writeBackupConfigBytes(path, data)
}

func writeBackupConfigBytes(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("maintenance config file cannot be a symlink")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".maintenance-*.yml")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func mergeBackupYAML(target, updates map[string]any) {
	for key, value := range updates {
		if updateMap, ok := value.(map[string]any); ok {
			current, ok := target[key].(map[string]any)
			if !ok {
				current = map[string]any{}
				target[key] = current
			}
			mergeBackupYAML(current, updateMap)
		} else {
			target[key] = value
		}
	}
}

func backupMap(value any) map[string]any {
	if result, ok := value.(map[string]any); ok && result != nil {
		return result
	}
	return map[string]any{}
}

func cloneBackupMap(value map[string]any) map[string]any {
	clone := make(map[string]any, len(value))
	for key, item := range value {
		if nested, ok := item.(map[string]any); ok {
			clone[key] = cloneBackupMap(nested)
		} else {
			clone[key] = item
		}
	}
	return clone
}

func nestedField(value map[string]any, section, key string) any {
	return backupMap(value[section])[key]
}

func backupInteger(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	case uint64:
		if number <= uint64(^uint64(0)>>1) {
			return int64(number), true
		}
	case float64:
		if number >= 0 && number == float64(int64(number)) {
			return int64(number), true
		}
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	}
	return 0, false
}

func backupSize(value any, allowDisabled bool) (int64, bool) {
	textValue, ok := value.(string)
	if !ok {
		if number, valid := backupInteger(value); valid && allowDisabled && number == 0 {
			return 0, true
		}
		return 0, false
	}
	textValue = strings.TrimSpace(strings.ToUpper(textValue))
	if allowDisabled && (textValue == "0" || textValue == "NONE" || textValue == "FALSE" || textValue == "NO" || textValue == "OFF" || textValue == "DISABLED") {
		return 0, true
	}
	if strings.HasSuffix(textValue, "%") {
		if !allowDisabled {
			return 0, false
		}
		value, err := strconv.Atoi(strings.TrimSuffix(textValue, "%"))
		return int64(value), err == nil && value > 0 && value <= 100
	}
	for _, unit := range []struct {
		suffix     string
		multiplier int64
	}{{"TIB", 1 << 40}, {"TB", 1_000_000_000_000}, {"TI", 1 << 40}, {"T", 1 << 40}, {"GIB", 1 << 30}, {"GB", 1_000_000_000}, {"GI", 1 << 30}, {"G", 1 << 30}, {"MIB", 1 << 20}, {"MB", 1_000_000}, {"MI", 1 << 20}, {"M", 1 << 20}, {"KIB", 1 << 10}, {"KB", 1_000}, {"KI", 1 << 10}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(textValue, unit.suffix) {
			number, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(textValue, unit.suffix)), 10, 64)
			return number * unit.multiplier, err == nil && number > 0 && number <= int64(^uint64(0)>>1)/unit.multiplier
		}
	}
	valueBytes, err := strconv.ParseInt(textValue, 10, 64)
	return valueBytes, err == nil && valueBytes > 0
}

func isFiveFieldCron(value string) bool {
	fields := strings.Fields(value)
	if len(fields) != 5 {
		return false
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, field := range fields {
		if !validCronField(field, limits[i][0], limits[i][1]) {
			return false
		}
	}
	return true
}

func validCronField(field string, minimum, maximum int) bool {
	for _, item := range strings.Split(field, ",") {
		if item == "" {
			return false
		}
		parts := strings.Split(item, "/")
		if len(parts) > 2 {
			return false
		}
		if len(parts) == 2 {
			step, err := strconv.Atoi(parts[1])
			if err != nil || step < 1 || step > maximum-minimum+1 {
				return false
			}
		}
		base := parts[0]
		if base == "*" {
			continue
		}
		bounds := strings.Split(base, "-")
		if len(bounds) > 2 {
			return false
		}
		start, err := strconv.Atoi(bounds[0])
		if err != nil || start < minimum || start > maximum {
			return false
		}
		if len(bounds) == 2 {
			end, err := strconv.Atoi(bounds[1])
			if err != nil || end < start || end > maximum {
				return false
			}
		}
	}
	return true
}

func collectBackupFiles(cfg *config.Config, db *gorm.DB) ([]model.BackupArchiveFile, error) {
	if cfg == nil || cfg.ConfigDir == "" {
		return nil, errors.New("configuration directory is unavailable")
	}
	if info, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.yml")); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("server.yml is required for a backup")
	}
	files := make([]model.BackupArchiveFile, 0)
	addFile := func(fullPath, archivePath string, scrubSecrets bool) error {
		info, err := os.Lstat(fullPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup source is unavailable")
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		if scrubSecrets {
			data, err = scrubBackupSecrets(data)
			if err != nil {
				return err
			}
		}
		files = append(files, model.BackupArchiveFile{Path: archivePath, Data: data, Mode: int64(info.Mode().Perm()), Mtime: info.ModTime()})
		return nil
	}
	if err := addFile(filepath.Join(cfg.ConfigDir, "server.yml"), "server.yml", false); err != nil {
		return nil, err
	}
	if err := addFile(filepath.Join(cfg.ConfigDir, "secrets.yml"), "secrets.yml", true); err != nil {
		return nil, err
	}
	for _, source := range []struct {
		root string
		path string
	}{
		{root: cfg.ConfigDir, path: "server.d"},
		{root: cfg.ConfigDir, path: "template"},
		{root: cfg.ConfigDir, path: "security"},
		{root: cfg.DataDir, path: "assets"},
	} {
		if source.root == "" {
			continue
		}
		root := filepath.Join(source.root, source.path)
		if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		err := filepath.Walk(root, func(name string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if name == root || info.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("backup source contains a non-regular file")
			}
			relative, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			return addFile(name, filepath.ToSlash(filepath.Join(source.path, relative)), false)
		})
		if err != nil {
			return nil, err
		}
	}
	if cfg.Database.Type == "sqlite" && cfg.DatabaseDir != "" {
		for _, name := range []string{"server.db", "users.db"} {
			if err := addFile(filepath.Join(cfg.DatabaseDir, name), name, false); err != nil {
				return nil, err
			}
		}
	}
	var secrets []model.AppSecret
	if err := db.Order("name ASC").Find(&secrets).Error; err != nil {
		return nil, err
	}
	values := make(map[string]string, len(secrets))
	for _, secret := range secrets {
		values[secret.Name] = secret.Value
	}
	secretData, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	files = append(files, model.BackupArchiveFile{Path: "app_secrets.json", Data: secretData, Mode: 0o600, Mtime: time.Now().UTC()})
	if len(files) == 0 {
		return nil, errors.New("no backup sources found")
	}
	return files, nil
}

func scrubBackupSecrets(data []byte) ([]byte, error) {
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, errors.New("secrets configuration is invalid")
	}
	server, ok := root["server"].(map[string]any)
	if ok {
		server["token"] = ""
		if backup, exists := server["backup"].(map[string]any); exists {
			backup["encryption_password"] = ""
		}
	}
	output, err := yaml.Marshal(root)
	return output, err
}

func backupRecordPath(cfg *config.Config, name string) (string, error) {
	if cfg == nil || cfg.BackupDir == "" || name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") {
		return "", errors.New("invalid backup file name")
	}
	root, err := filepath.Abs(cfg.BackupDir)
	if err != nil {
		return "", err
	}
	fullPath := filepath.Join(root, name)
	relative, err := filepath.Rel(root, fullPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid backup path")
	}
	return fullPath, nil
}

func writeBackupFile(filename string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(filename), ".backup-partial-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer func() { _ = os.Remove(temporaryName) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Link(temporaryName, filename)
}

func newestFullBackup(directory string) string {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return ""
	}
	type candidate struct {
		name string
		date string
		mod  time.Time
	}
	var candidates []candidate
	prefix := config.InternalName + "_backup_"
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) || !strings.Contains(entry.Name(), ".tar.gz") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{name: entry.Name(), date: entry.Name()[len(prefix):], mod: info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].date == candidates[j].date {
			return candidates[i].mod.After(candidates[j].mod)
		}
		return candidates[i].date > candidates[j].date
	})
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0].name
}

func defaultBackupLimits() model.BackupArchiveLimits {
	return model.BackupArchiveLimits{MaxCompressed: 20 << 30, MaxExpanded: 50 << 30, MaxFiles: 1_000_000, MaxPathLength: 4096}
}

func complianceModeEnabled(cfg *config.Config) bool {
	return cfg != nil && (cfg.Compliance.GDPR || cfg.Compliance.CCPA || cfg.Compliance.HIPAA || cfg.Compliance.SOC2 || cfg.Compliance.PCIDSS || cfg.Compliance.ISO27001 || cfg.Compliance.FedRAMP || cfg.Compliance.LGPD || cfg.Compliance.PIPEDA || cfg.Compliance.APPI || cfg.Compliance.PDPA)
}

func backupActorID(r *http.Request) string {
	if admin := middleware.GetServerAdminFromContext(r.Context()); admin != nil {
		return fmt.Sprint(admin.ID)
	}
	return "system"
}

func backupVerificationReason(err error) string {
	if strings.Contains(err.Error(), "password_mismatch") {
		return "password_mismatch"
	}
	return "corrupt_archive"
}

func writeBackupAudit(db *gorm.DB, r *http.Request, action, name, detail string) {
	admin := middleware.GetServerAdminFromContext(r.Context())
	actorID := uint(0)
	if admin != nil {
		actorID = admin.ID
	}
	_ = db.Create(&model.AuditLog{ActorKind: "admin", ActorID: actorID, Action: action, EntityType: "backup", EntityName: name, Description: detail, IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration}).Error
}
