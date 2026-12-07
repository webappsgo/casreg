package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gorm.io/gorm"
)

const updateCheckSchedule = "0 6 * * *"

func registerUpdateCheckTask(sched *scheduler.Scheduler, cfg *config.Config, db *gorm.DB, startedElevated bool, processActions chan<- processAction) error {
	if sched == nil || cfg == nil || db == nil {
		return errors.New("update check scheduler, configuration, and database are required")
	}
	return sched.Register("update_check", "Server update check", updateCheckSchedule, "global", true, func(ctx context.Context) error {
		return runScheduledUpdateCheck(ctx, cfg, db, http.DefaultClient, "https://api.github.com", startedElevated, processActions, time.Now().UTC())
	})
}

func runScheduledUpdateCheck(ctx context.Context, cfg *config.Config, db *gorm.DB, client *http.Client, apiBaseURL string, startedElevated bool, processActions chan<- processAction, now time.Time) error {
	if cfg == nil || db == nil {
		return errors.New("update check configuration and database are required")
	}
	if pending, pendingErr := serverUpdateAlreadyPending(cfg); pendingErr != nil {
		return pendingErr
	} else if pending {
		return nil
	}
	buildEpoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64)
	if err != nil || buildEpoch < 0 {
		return errors.New("build epoch is invalid")
	}
	channel := strings.TrimSpace(cfg.Server.Update.Branch)
	if channel == "" {
		channel = "stable"
	}
	candidate, err := checkForUpdate(ctx, client, apiBaseURL, updateRepository, cfg.Version, channel, buildEpoch, cfg.Server.Update.DeferDays, true, now.UTC())
	if err != nil {
		return fmt.Errorf("check scheduled server update: %w", err)
	}
	latestVersion := cfg.Version
	if candidate != nil {
		latestVersion = candidate.Version
	}
	state := model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: channel, CurrentVersion: cfg.Version, LatestVersion: latestVersion, Available: candidate != nil, CheckedAt: now.UTC().Unix()}
	if err := model.SaveUpdateCheckState(db, state); err != nil {
		return fmt.Errorf("save scheduled update check result: %w", err)
	}
	if candidate == nil {
		return nil
	}
	if !cfg.Server.Update.AutoInstall {
		return notifyUpdateAvailableOnce(db, cfg, candidate.Version, channel)
	}
	if !startedElevated || runtime.GOOS == "windows" {
		if !startedElevated && runtime.GOOS != "windows" {
			if err := recordScheduledUpdateAudit(db, "update.install_skipped", candidate.Version, "not_elevated"); err != nil {
				return err
			}
		}
		return notifyUpdateAvailableOnce(db, cfg, candidate.Version, channel)
	}
	if processActions == nil {
		return errors.New("update installation restart channel is unavailable")
	}
	if err := stageServerUpdate(ctx, cfg, candidate, client, os.Geteuid()); err != nil {
		auditErr := recordScheduledUpdateAudit(db, "update.failed", candidate.Version, "staging_failed")
		notificationErr := notifyUpdateFailedOnce(db, cfg, candidate.Version)
		if auditErr != nil || notificationErr != nil {
			return fmt.Errorf("stage scheduled server update: %w", errors.Join(err, auditErr, notificationErr))
		}
		return fmt.Errorf("stage scheduled server update: %w", err)
	}
	if err := recordScheduledUpdateAudit(db, "update.staged", candidate.Version, ""); err != nil {
		return err
	}
	if err := notifyUpdateStagedOnce(db, cfg, candidate.Version); err != nil {
		return err
	}
	select {
	case processActions <- processActionApplyUpdate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func serverUpdateAlreadyPending(cfg *config.Config) (bool, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return false, errors.New("update data directory is not configured")
	}
	stagedPath := filepath.Join(cfg.DataDir, "update", stagedUpdateName)
	if _, err := os.Lstat(stagedPath); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("inspect staged update before scheduled check: %w", err)
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable before scheduled check: %w", err)
	}
	current, err := resolveInstalledBinaryPath(executable)
	if err != nil {
		return false, fmt.Errorf("resolve installed executable before scheduled check: %w", err)
	}
	if _, err := os.Lstat(current + ".update-pending.json"); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("inspect pending update before scheduled check: %w", err)
	}
	return false, nil
}

func notifyUpdateAvailableOnce(db *gorm.DB, cfg *config.Config, latestVersion, channel string) error {
	message := fmt.Sprintf("Version %s is available.", latestVersion)
	if cfg.Server.Update.AutoInstall && runtime.GOOS == "windows" {
		message += fmt.Sprintf(" Run '%s --update yes' from an elevated prompt.", config.InternalName)
	} else if cfg.Server.Update.AutoInstall {
		message += fmt.Sprintf(" Run '%s --update yes' (with sudo for a system install).", config.InternalName)
	}
	title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events.update_available")
	var count int64
	if err := db.Model(&model.AdminNotification{}).Where("type = ? AND title = ? AND message = ?", model.NotificationTypeOperational, title, message).Count(&count).Error; err != nil {
		return fmt.Errorf("check existing update notification: %w", err)
	}
	if count > 0 {
		return nil
	}
	metadata, err := json.Marshal(map[string]string{"event": "update_available", "version": latestVersion, "channel": channel})
	if err != nil {
		return fmt.Errorf("encode update notification metadata: %w", err)
	}
	link := "/server"
	if cfg.Server.AdminPath != "" {
		link += "/" + strings.Trim(cfg.Server.AdminPath, "/")
	}
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: title, Message: message, Severity: model.NotificationSeverityInfo, Link: link, Metadata: string(metadata)}); err != nil {
		return fmt.Errorf("notify server administrators of available update: %w", err)
	}
	return nil
}

func notifyUpdateStagedOnce(db *gorm.DB, cfg *config.Config, stagedVersion string) error {
	message := fmt.Sprintf("Version %s is staged and will be applied after restart.", stagedVersion)
	title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events.update_staged")
	var count int64
	if err := db.Model(&model.AdminNotification{}).Where("type = ? AND title = ? AND message = ?", model.NotificationTypeOperational, title, message).Count(&count).Error; err != nil {
		return fmt.Errorf("check existing staged update notification: %w", err)
	}
	if count > 0 {
		return nil
	}
	metadata, err := json.Marshal(map[string]string{"event": "update_staged", "version": stagedVersion})
	if err != nil {
		return fmt.Errorf("encode staged update notification metadata: %w", err)
	}
	link := "/server"
	if cfg.Server.AdminPath != "" {
		link += "/" + strings.Trim(cfg.Server.AdminPath, "/")
	}
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: title, Message: message, Severity: model.NotificationSeverityInfo, Link: link, Metadata: string(metadata)}); err != nil {
		return fmt.Errorf("notify server administrators of staged update: %w", err)
	}
	return nil
}

func notifyUpdateFailedOnce(db *gorm.DB, cfg *config.Config, attemptedVersion string) error {
	message := fmt.Sprintf("Automatic update to version %s failed while staging.", attemptedVersion)
	title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events.update_failed")
	var count int64
	if err := db.Model(&model.AdminNotification{}).Where("type = ? AND title = ? AND message = ?", model.NotificationTypeOperational, title, message).Count(&count).Error; err != nil {
		return fmt.Errorf("check existing failed update notification: %w", err)
	}
	if count > 0 {
		return nil
	}
	metadata, err := json.Marshal(map[string]string{"event": "update_failed", "version": attemptedVersion, "failure_stage": "staging"})
	if err != nil {
		return fmt.Errorf("encode failed update notification metadata: %w", err)
	}
	link := "/server"
	if cfg.Server.AdminPath != "" {
		link += "/" + strings.Trim(cfg.Server.AdminPath, "/")
	}
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: title, Message: message, Severity: model.NotificationSeverityError, Link: link, Metadata: string(metadata)}); err != nil {
		return fmt.Errorf("notify server administrators of failed update: %w", err)
	}
	return nil
}

func recordScheduledUpdateAudit(db *gorm.DB, action, version, reason string) error {
	description := "version=" + version
	if reason != "" {
		description += " reason=" + reason
	}
	if err := model.CreateAuditLog(db, 0, action, model.AuditEntitySystem, 0, "server update", description, "", model.AuditCategorySystem); err != nil {
		return fmt.Errorf("record %s audit event: %w", action, err)
	}
	return nil
}
