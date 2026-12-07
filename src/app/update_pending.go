package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func processStartupServerUpdate(ctx context.Context, cfg *config.Config, db *gorm.DB) (startupUpdateResult, error) {
	if cfg == nil {
		return startupUpdateResult{}, errors.New("startup update configuration is required")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		return startupUpdateResult{}, nil
	}
	if runtime.GOOS == "windows" && db == nil {
		return startupUpdateResult{}, errors.New("windows startup update recovery requires the database")
	}
	executable, err := os.Executable()
	if err != nil {
		return startupUpdateResult{}, fmt.Errorf("resolve executable for startup update: %w", err)
	}
	serviceUID := uint32(os.Geteuid())
	attemptKey := strings.ToUpper(config.InternalName) + "_UPDATE_ATTEMPT"
	attempt := os.Getenv(attemptKey)
	if attempt != "" {
		if err := os.Unsetenv(attemptKey); err != nil {
			return startupUpdateResult{}, fmt.Errorf("clear server update attempt marker: %w", err)
		}
	}
	hooks := updateLifecycleHooks{
		Record: func(action string, fields map[string]string) error {
			description := "Server update lifecycle event"
			if reason := fields["reason"]; reason != "" {
				description += ": " + reason
			}
			return model.CreateAuditLog(db, 0, action, model.AuditEntitySystem, 0, "server update", description, "", model.AuditCategorySystem)
		},
		Notify: func(event string, fields map[string]string) error {
			version := fields["attempted_version"]
			if version == "" {
				version = fields["new_version"]
			}
			if version == "" {
				version = fields["version"]
			}
			message := fmt.Sprintf("Update %s failed during %s.", version, fields["failure_stage"])
			title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events."+event)
			metadata, marshalErr := json.Marshal(map[string]string{"event": event, "version": version, "failure_stage": fields["failure_stage"]})
			if marshalErr != nil {
				return marshalErr
			}
			return model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: title, Message: message, Severity: model.NotificationSeverityError, Metadata: string(metadata)})
		},
	}
	if db == nil {
		outbox, outboxErr := updateLifecycleOutboxForExecutable(executable)
		if outboxErr != nil {
			return startupUpdateResult{}, outboxErr
		}
		hooks = outbox.hooks()
	}
	result, err := processPendingServerUpdate(ctx, cfg, executable, "https://api.github.com", cfg.Version, http.DefaultClient, int(serviceUID), attempt, hooks)
	var stagedErr stagedUpdateError
	if errors.As(err, &stagedErr) {
		logrus.WithError(stagedErr).Warn("Staged server update was discarded; continuing with the current binary")
		return startupUpdateResult{}, nil
	}
	return result, err
}

type stagedUpdateError struct{ cause error }

func (e stagedUpdateError) Error() string { return e.cause.Error() }
func (e stagedUpdateError) Unwrap() error { return e.cause }

type pendingServerUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
}

type startupUpdateResult struct {
	Reexec           bool
	SkipRecovery     bool
	AttemptVersion   string
	WatchdogVersion  string
	ServiceRestarted bool
}

type updateLifecycleHooks struct {
	Record func(action string, fields map[string]string) error
	Notify func(event string, fields map[string]string) error
}

// processPendingServerUpdate finalizes or rolls back an earlier attempt, then
// applies one staged candidate. App startup owns the returned re-exec and
// readiness-watchdog orchestration.
func processPendingServerUpdate(ctx context.Context, cfg *config.Config, executable, apiBase, currentVersion string, client *http.Client, serviceUID int, attemptMarker string, hooks updateLifecycleHooks) (startupUpdateResult, error) {
	if cfg == nil {
		return startupUpdateResult{}, errors.New("update configuration is required")
	}
	if runtime.GOOS == "windows" {
		current, err := resolveInstalledBinaryPath(executable)
		if err != nil {
			return startupUpdateResult{}, err
		}
		pending := current + ".update-pending.json"
		staged := filepath.Join(cfg.DataDir, "update", stagedUpdateName)
		pendingRecord, readErr := readPendingServerUpdate(pending)
		if readErr != nil {
			return startupUpdateResult{}, readErr
		}
		serviceProcess, serviceErr := windowsServiceProcess()
		if serviceErr != nil {
			return startupUpdateResult{}, serviceErr
		}
		if pendingRecord != nil {
			if serviceProcess {
				if pendingRecord.Attempt != currentVersion || currentVersion != pendingRecord.AttemptedVersion {
					return startupUpdateResult{}, errors.New("windows pending update does not match the running service version")
				}
				updateDir := filepath.Join(cfg.DataDir, "update")
				readyPath := filepath.Join(updateDir, currentVersion+".ready")
				consumedPath := filepath.Join(updateDir, currentVersion+".attempt.consumed")
				attemptPath := filepath.Join(updateDir, currentVersion+".attempt")
				ready, readyErr := readWindowsServiceMarker(readyPath, currentVersion)
				consumed, consumedErr := readWindowsServiceMarker(consumedPath, currentVersion)
				if readyErr != nil && !os.IsNotExist(readyErr) {
					return startupUpdateResult{}, readyErr
				}
				if consumedErr != nil && !os.IsNotExist(consumedErr) {
					return startupUpdateResult{}, consumedErr
				}
				if consumed {
					if ready {
						return startupUpdateResult{SkipRecovery: true}, nil
					}
					return startupUpdateResult{}, errors.New("windows update attempt already started but did not reach readiness; elevated recovery is required")
				}
				if ready {
					return startupUpdateResult{}, errors.New("windows readiness marker exists without a consumed attempt marker")
				}
				if err := consumeWindowsServiceAttemptMarker(attemptPath, consumedPath, currentVersion); err != nil {
					return startupUpdateResult{}, err
				}
				return startupUpdateResult{SkipRecovery: true, WatchdogVersion: currentVersion}, nil
			}
			readyPath := filepath.Join(cfg.DataDir, "update", pendingRecord.AttemptedVersion+".ready")
			ready, readyErr := os.ReadFile(readyPath)
			attemptConsumed, attemptErr := readWindowsServiceMarker(filepath.Join(cfg.DataDir, "update", pendingRecord.AttemptedVersion+".attempt.consumed"), pendingRecord.AttemptedVersion)
			if attemptErr != nil && !os.IsNotExist(attemptErr) {
				return startupUpdateResult{}, attemptErr
			}
			if readyErr == nil && strings.TrimSpace(string(ready)) == pendingRecord.AttemptedVersion && currentVersion == pendingRecord.AttemptedVersion && attemptConsumed {
				if err := recordUpdateLifecycle(hooks, "update.installed", map[string]string{"previous_version": pendingRecord.PreviousVersion, "new_version": pendingRecord.AttemptedVersion}); err != nil {
					return startupUpdateResult{}, err
				}
				if err := removePendingUpdate(current, cfg.DataDir, pending, pendingRecord.AttemptedVersion); err != nil {
					return startupUpdateResult{}, err
				}
				if err := startWindowsUpdateService(ctx); err != nil {
					return startupUpdateResult{}, err
				}
				return startupUpdateResult{ServiceRestarted: true}, nil
			}
			if err := rollbackPendingServerUpdate(current, pending); err != nil {
				return startupUpdateResult{}, err
			}
			fields := map[string]string{"previous_version": pendingRecord.PreviousVersion, "attempted_version": pendingRecord.AttemptedVersion, "failure_stage": "readiness", "reason": "ready marker missing or mismatched"}
			if err := recordUpdateLifecycle(hooks, "update.rolled_back", fields); err != nil {
				return startupUpdateResult{}, err
			}
			if hooks.Notify != nil {
				if err := hooks.Notify("update_failed", fields); err != nil {
					return startupUpdateResult{}, err
				}
			}
			return startupUpdateResult{ServiceRestarted: true}, nil
		}
		if _, err := os.Lstat(staged); err == nil {
			return startupUpdateResult{}, errors.New("automatic staged update installation is disabled on Windows")
		} else if !os.IsNotExist(err) {
			return startupUpdateResult{}, err
		}
		return startupUpdateResult{}, nil
	}
	current, err := resolveInstalledBinaryPath(executable)
	if err != nil {
		return startupUpdateResult{}, err
	}
	if os.Geteuid() != 0 {
		return startupUpdateResult{}, errors.New("staged update processing requires root")
	}
	pendingPath := current + ".update-pending.json"
	pending, err := readPendingServerUpdate(pendingPath)
	if err != nil {
		return startupUpdateResult{}, err
	}
	if pending != nil && pending.InstallPath != current {
		return startupUpdateResult{}, errors.New("pending update record targets a different installed binary")
	}
	if attemptMarker != "" {
		if pending != nil && attemptMarker == currentVersion && pending.AttemptedVersion == currentVersion && pending.InstallPath == current {
			return startupUpdateResult{SkipRecovery: true, WatchdogVersion: currentVersion}, nil
		}
		return startupUpdateResult{}, errors.New("update attempt marker does not match a pending update")
	}
	if pending != nil {
		ready := filepath.Join(cfg.DataDir, "update", pending.AttemptedVersion+".ready")
		if marker, err := os.ReadFile(ready); err == nil && strings.TrimSpace(string(marker)) == pending.AttemptedVersion && currentVersion == pending.AttemptedVersion {
			if err := recordUpdateLifecycle(hooks, "update.installed", map[string]string{"previous_version": pending.PreviousVersion, "new_version": pending.AttemptedVersion}); err != nil {
				return startupUpdateResult{}, err
			}
			if err := removePendingUpdate(current, cfg.DataDir, pendingPath, pending.AttemptedVersion); err != nil {
				return startupUpdateResult{}, err
			}
		} else {
			if err := recordUpdateLifecycle(hooks, "update.rollback_started", map[string]string{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "ready marker missing or mismatched"}); err != nil {
				return startupUpdateResult{}, err
			}
			if err := rollbackPendingServerUpdate(current, pendingPath); err != nil {
				if hooks.Notify != nil {
					_ = hooks.Notify("update_failed", map[string]string{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "rollback", "reason": "automatic rollback failed; manual recovery required"})
				}
				return startupUpdateResult{}, fmt.Errorf("pending update rollback failed; manual recovery required: %w", err)
			}
			fields := map[string]string{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "ready marker missing or mismatched"}
			if err := recordUpdateLifecycle(hooks, "update.rolled_back", fields); err != nil {
				return startupUpdateResult{}, err
			}
			if hooks.Notify != nil {
				if err := hooks.Notify("update_failed", fields); err != nil {
					return startupUpdateResult{}, err
				}
			}
			return startupUpdateResult{}, errors.New("previous update failed readiness and was rolled back; restart required")
		}
	}
	stagedPath := filepath.Join(cfg.DataDir, "update", stagedUpdateName)
	if _, err := os.Lstat(stagedPath); os.IsNotExist(err) {
		return startupUpdateResult{}, nil
	} else if err != nil {
		return startupUpdateResult{}, fmt.Errorf("inspect staged update: %w", err)
	}
	if runtime.GOOS != "windows" {
		expectedUID, uidErr := expectedUnixServiceUID()
		if uidErr != nil {
			return startupUpdateResult{}, fmt.Errorf("resolve expected service account for staged update: %w", uidErr)
		}
		serviceUID = expectedUID
	}
	protectedDir := filepath.Dir(current)
	protected, err := copyStagedBinary(stagedPath, protectedDir, uint32(serviceUID))
	if err != nil {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	keepProtected := false
	defer func() {
		if !keepProtected {
			_ = os.Remove(protected)
		}
	}()
	release, err := findExactUpdateRelease(ctx, client, apiBase, updateRepository, currentVersion)
	if err != nil {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	assetName := config.InternalName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	checksumURL := ""
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if checksumURL == "" {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, errors.New("release checksum manifest is missing"))
	}
	expected, err := fetchChecksum(ctx, client, checksumURL, assetName)
	if err != nil {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	if err := verifyChecksum(protected, expected); err != nil {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	if !releaseVersionNewer(release.Version, currentVersion) {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, errors.New("staged version is not newer than the running version"))
	}
	if err := writePendingServerUpdate(pendingPath, pendingServerUpdate{PreviousVersion: currentVersion, AttemptedVersion: release.Version, InstallPath: current}); err != nil {
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	if err := replaceBinary(current, protected); err != nil {
		_ = os.Remove(pendingPath)
		return startupUpdateResult{}, failStagedUpdate(hooks, cfg.DataDir, err)
	}
	keepProtected = true
	if err := removeStagedUpdateFiles(cfg.DataDir); err != nil {
		return startupUpdateResult{}, err
	}
	if err := recordUpdateLifecycle(hooks, "update.applied", map[string]string{"version": release.Version}); err != nil {
		return startupUpdateResult{}, err
	}
	return startupUpdateResult{Reexec: true, AttemptVersion: release.Version, WatchdogVersion: release.Version}, nil
}

func readPendingServerUpdate(path string) (*pendingServerUpdate, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("pending update record must be a regular file")
	}
	if err := validatePendingServerUpdateFileMode(info.Mode()); err != nil {
		return nil, err
	}
	if err := validatePendingServerUpdateOwner(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read pending update record: %w", err)
	}
	var record pendingServerUpdate
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("decode pending update record: %w", err)
	}
	if record.PreviousVersion == "" || record.AttemptedVersion == "" || record.InstallPath == "" {
		return nil, errors.New("pending update record is incomplete")
	}
	return &record, nil
}

func writePendingServerUpdate(path string, record pendingServerUpdate) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-pending-")
	if err != nil {
		return fmt.Errorf("create pending update record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish pending update record: %w", err)
	}
	return syncStagedUpdateDirectory(filepath.Dir(path))
}

func recordUpdateLifecycle(hooks updateLifecycleHooks, action string, fields map[string]string) error {
	if hooks.Record == nil {
		return nil
	}
	return hooks.Record(action, fields)
}

func failStagedUpdate(hooks updateLifecycleHooks, dataDir string, cause error) error {
	_ = removeStagedUpdateFiles(dataDir)
	fields := map[string]string{"failure_stage": "verify_or_apply", "reason": "staged update validation or installation failed"}
	if hooks.Record != nil {
		_ = hooks.Record("update.failed", fields)
	}
	if hooks.Notify != nil {
		_ = hooks.Notify("update_failed", fields)
	}
	return stagedUpdateError{cause: cause}
}

func removeStagedUpdateFiles(dataDir string) error {
	dir := filepath.Join(dataDir, "update")
	for _, name := range []string{stagedUpdateName, config.InternalName + ".sha256"} {
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove staged update file: %w", err)
		}
	}
	return nil
}

func findExactUpdateRelease(ctx context.Context, client *http.Client, apiBase, repository, version string) (*updateRelease, error) {
	base, err := url.Parse(apiBase)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("invalid GitHub API base URL")
	}
	if base.Scheme != "https" && (base.Scheme != "http" || !isLoopbackHost(base.Hostname())) {
		return nil, errors.New("github API base URL must use HTTPS")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/repos/" + repository + "/releases"
	releases, err := fetchGitHubReleases(ctx, client, base)
	if err != nil {
		return nil, err
	}
	for _, release := range releases {
		if release.Draft || releaseVersion(release.TagName) != version {
			continue
		}
		return &updateRelease{TagName: release.TagName, Version: version, PublishedAt: release.PublishedAt, Assets: release.Assets}, nil
	}
	return nil, errors.New("staged version is not present in the official release feed")
}

func releaseVersionNewer(candidate, current string) bool {
	candidateStable, cOK := parseStableReleaseTag("v" + strings.TrimPrefix(candidate, "v"))
	currentStable, pOK := parseStableReleaseTag("v" + strings.TrimPrefix(current, "v"))
	if cOK && pOK {
		return compareNumericVersions(candidateStable, currentStable) > 0
	}
	candidateBeta, cOK := parseBetaReleaseTag(candidate)
	currentBeta, pOK := parseBetaReleaseTag(current)
	return cOK && pOK && candidateBeta.After(currentBeta)
}

func removePendingUpdate(current, dataDir, pendingPath, version string) error {
	for _, suffix := range []string{".ready", ".attempt", ".attempt.consumed"} {
		if err := os.Remove(filepath.Join(dataDir, "update", version+suffix)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove update marker: %w", err)
		}
	}
	if err := os.Remove(current + ".previous"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove finalized previous binary: %w", err)
	}
	if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove finalized pending update record: %w", err)
	}
	return syncStagedUpdateDirectory(filepath.Dir(current))
}
