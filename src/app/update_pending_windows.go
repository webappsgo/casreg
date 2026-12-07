//go:build windows

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsFileAddFile   windows.ACCESS_MASK = 0x0002
	windowsFileAllAccess windows.ACCESS_MASK = 0x001F01FF
)

func expectedUnixServiceUID() (int, error) {
	return 0, errors.New("Unix service identity is unavailable on Windows")
}

func validatePendingServerUpdateFileMode(os.FileMode) error { return nil }

func validatePendingServerUpdateOwner(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect pending update ACL: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	serviceSID, err := windowsServiceAccountSID()
	if err != nil {
		return err
	}
	if owner.Equals(serviceSID) {
		return errors.New("pending update record must not be owned by the service identity")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("pending update record has no protected ACL")
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	hasAdmin, hasSystem, hasService := false, false, false
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if aceSID.Equals(adminSID) && ace.Mask&(windows.GENERIC_ALL|windowsFileAllAccess) != 0 {
			hasAdmin = true
		}
		if aceSID.Equals(systemSID) && ace.Mask&(windows.GENERIC_ALL|windowsFileAllAccess) != 0 {
			hasSystem = true
		}
		if aceSID.Equals(serviceSID) {
			writeMask := windows.ACCESS_MASK(windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.FILE_GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)
			readMask := windows.ACCESS_MASK(windows.GENERIC_READ | windows.FILE_GENERIC_READ)
			if ace.Mask&writeMask != 0 {
				return errors.New("pending update ACL grants the service identity write access")
			}
			if ace.Mask&readMask != 0 {
				hasService = true
			}
		}
		for _, sidType := range []windows.WELL_KNOWN_SID_TYPE{windows.WinWorldSid, windows.WinBuiltinUsersSid, windows.WinAuthenticatedUserSid} {
			broadSID, err := windows.CreateWellKnownSid(sidType)
			if err == nil && aceSID.Equals(broadSID) {
				return errors.New("pending update ACL grants access to a broad Windows principal")
			}
		}
	}
	if !hasAdmin || !hasSystem || !hasService {
		return errors.New("pending update ACL must grant Administrators and SYSTEM full access and the service identity read access")
	}
	return nil
}

func writeWindowsServiceAttemptMarker(dataDir, version string) error {
	if !updateVersionMarkerPattern.MatchString(version) {
		return errors.New("invalid Windows update attempt version")
	}
	updateDir := filepath.Join(dataDir, "update")
	directoryInfo, err := inspectWindowsPath(updateDir)
	if err != nil || directoryInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("Windows update directory must be a real directory")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows update attempt marker requires an elevated process")
	}
	serviceSID, err := windowsServiceAccountSID()
	if err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(updateDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect Windows update directory owner: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("Windows update directory ACL is unavailable")
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	serviceWrite, adminWrite, systemWrite := false, false, false
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask&windowsFileAddFile == 0 && ace.Mask&windows.FILE_GENERIC_WRITE == 0 && ace.Mask&windowsFileAllAccess == 0 {
			continue
		}
		if aceSID.Equals(serviceSID) {
			serviceWrite = true
		}
		if aceSID.Equals(adminSID) {
			adminWrite = true
		}
		if aceSID.Equals(systemSID) {
			systemWrite = true
		}
	}
	if !serviceWrite || !adminWrite || !systemWrite {
		return errors.New("Windows update directory must retain its service, administrator, and SYSTEM write ACLs")
	}
	marker := filepath.Join(updateDir, version+".attempt")
	if _, err := os.Lstat(marker); err == nil {
		return errors.New("Windows update attempt marker already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	temporary, err := os.CreateTemp(updateDir, ".attempt-")
	if err != nil {
		return fmt.Errorf("create Windows update attempt marker: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if _, err := temporary.WriteString(version + "\n"); err != nil {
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
	if err := windows.SetNamedSecurityInfo(temporaryPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
		return fmt.Errorf("assign Windows update attempt marker to service account: %w", err)
	}
	if err := os.Rename(temporaryPath, marker); err != nil {
		return fmt.Errorf("publish Windows update attempt marker: %w", err)
	}
	return nil
}

func isWindowsServiceInstallPath(current string) (bool, error) {
	paths, err := resolveWindowsServicePaths()
	if err != nil {
		return false, err
	}
	resolved, err := filepath.Abs(current)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(filepath.Clean(resolved), filepath.Clean(paths.binaryPath)), nil
}

func validateWindowsServiceManualInstall(current string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service update requires an elevated administrator prompt")
	}
	paths, err := resolveWindowsServicePaths()
	if err != nil {
		return err
	}
	resolved, err := resolveInstalledBinaryPath(current)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(paths.binaryPath)) {
		return errors.New("elevated service update target does not match the protected service binary")
	}
	if err := verifyProtectedInstallDirectory(paths.binaryDir); err != nil {
		return err
	}
	info, err := inspectWindowsPath(resolved)
	if err != nil {
		return fmt.Errorf("inspect protected service binary: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errors.New("protected service binary is not a regular file")
	}
	return nil
}

func copyWindowsManualUpdateCandidate(sourcePath, installDir string) (string, error) {
	if err := verifyUpdateTemporaryDirectory(filepath.Dir(sourcePath)); err != nil {
		return "", err
	}
	sourceInfo, err := inspectWindowsPath(sourcePath)
	if err != nil || sourceInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", errors.New("verified Windows update source must be a regular file")
	}
	input, err := os.Open(sourcePath)
	if err != nil {
		return "", fmt.Errorf("open verified Windows update: %w", err)
	}
	defer func() { _ = input.Close() }()
	target, err := os.CreateTemp(installDir, ".casreg-update-*")
	if err != nil {
		return "", fmt.Errorf("create protected Windows update candidate: %w", err)
	}
	path := target.Name()
	if err := target.Chmod(0o700); err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", err
	}
	written, err := io.Copy(target, io.LimitReader(input, updateBinaryMax+1))
	if err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", err
	}
	if written > updateBinaryMax {
		_ = target.Close()
		_ = os.Remove(path)
		return "", errors.New("verified Windows update candidate exceeds the size limit")
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func installWindowsServiceUpdate(ctx context.Context, cfg *config.Config, current, candidate string, version string) error {
	if cfg == nil || cfg.Version == "" {
		return errors.New("running version is required for Windows update handoff")
	}
	if err := validateWindowsServiceManualInstall(current); err != nil {
		return err
	}
	paths, err := resolveWindowsServicePaths()
	if err != nil {
		return err
	}
	pendingPath := current + ".update-pending.json"
	if _, err := os.Lstat(pendingPath); err == nil {
		return errors.New("a Windows update is already pending")
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, suffix := range []string{".ready", ".attempt", ".attempt.consumed"} {
		marker := filepath.Join(paths.dataDir, "update", version+suffix)
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("clear stale Windows update marker: %w", err)
		}
	}
	if err := writePendingServerUpdate(pendingPath, pendingServerUpdate{PreviousVersion: cfg.Version, AttemptedVersion: version, InstallPath: current, Attempt: version}); err != nil {
		return err
	}
	removePending := true
	defer func() {
		if removePending {
			_ = os.Remove(pendingPath)
		}
	}()
	if err := writeWindowsServiceAttemptMarker(paths.dataDir, version); err != nil {
		return err
	}
	if err := replaceWindowsServiceBinary(current, candidate); err != nil {
		_ = os.Remove(filepath.Join(paths.dataDir, "update", version+".attempt"))
		return err
	}
	if err := restartWindowsUpdateService(ctx); err != nil {
		if rollbackErr := rollbackWindowsManualUpdate(cfg, current, pendingPath, cfg.Version, version, "service_restart", "Windows service could not be restarted after replacement"); rollbackErr != nil {
			removePending = false
			return fmt.Errorf("restart Windows service for update: %w; rollback failed: %v", err, rollbackErr)
		}
		removePending = false
		return fmt.Errorf("restart Windows service for update: %w", err)
	}
	readyPath := filepath.Join(paths.dataDir, "update", version+".ready")
	deadline := time.NewTimer(updateReadinessTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ready, readErr := readWindowsServiceMarker(readyPath, version); readErr == nil && ready {
			if err := removePendingUpdate(current, paths.dataDir, pendingPath, version); err != nil {
				removePending = false
				return fmt.Errorf("finalize Windows server update: %w", err)
			}
			removePending = false
			recordWindowsManualUpdateEvent(cfg, "update.installed", map[string]string{"previous_version": cfg.Version, "new_version": version}, false)
			return nil
		} else if readErr != nil && !os.IsNotExist(readErr) {
			if rollbackErr := rollbackWindowsManualUpdate(cfg, current, pendingPath, cfg.Version, version, "readiness", "Windows update readiness marker could not be verified"); rollbackErr != nil {
				removePending = false
				return fmt.Errorf("read Windows update readiness: %w; rollback failed: %v", readErr, rollbackErr)
			}
			removePending = false
			return fmt.Errorf("read Windows update readiness: %w", readErr)
		}
		select {
		case <-ctx.Done():
			if err := rollbackWindowsManualUpdate(cfg, current, pendingPath, cfg.Version, version, "readiness", "Windows update readiness was interrupted"); err != nil {
				removePending = false
				return fmt.Errorf("update interrupted and rollback failed: %w", err)
			}
			removePending = false
			return ctx.Err()
		case <-deadline.C:
			if err := rollbackWindowsManualUpdate(cfg, current, pendingPath, cfg.Version, version, "readiness", "Windows service did not become ready within 60 seconds"); err != nil {
				removePending = false
				return fmt.Errorf("update readiness failed and rollback failed: %w", err)
			}
			removePending = false
			return errors.New("Windows server update failed its 60-second readiness check and was rolled back")
		case <-ticker.C:
		}
	}
}

func rollbackWindowsManualUpdate(cfg *config.Config, current, pendingPath, previousVersion, attemptedVersion, stage, reason string) error {
	fields := map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": stage, "reason": reason}
	recordWindowsManualUpdateEvent(cfg, "update.rollback_started", fields, false)
	if err := rollbackPendingServerUpdate(current, pendingPath); err != nil {
		failed := map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "automatic rollback failed; manual recovery required"}
		recordWindowsManualUpdateEvent(cfg, "update.failed", failed, true)
		return err
	}
	recordWindowsManualUpdateEvent(cfg, "update.rolled_back", fields, true)
	return nil
}

func recordWindowsManualUpdateEvent(cfg *config.Config, action string, fields map[string]string, notify bool) {
	db, err := model.InitDatabase(cfg)
	if err != nil {
		logrus.WithError(err).Warn("Failed to open database for Windows update lifecycle audit")
		return
	}
	defer closeDatabase(db)
	if err := model.RunMigrations(db); err != nil {
		logrus.WithError(err).Warn("Failed to prepare Windows update lifecycle audit")
		return
	}
	description := "Windows server update lifecycle event"
	if previous := fields["previous_version"]; previous != "" {
		description += " from " + previous
	}
	if attempted := fields["new_version"]; attempted != "" {
		description += " to " + attempted
	}
	if attempted := fields["attempted_version"]; attempted != "" {
		description += " to " + attempted
	}
	if reason := fields["reason"]; reason != "" {
		description += ": " + reason
	}
	if err := model.CreateAuditLog(db, 0, action, model.AuditEntitySystem, 0, "server update", description, "", model.AuditCategorySystem); err != nil {
		logrus.WithError(err).Warn("Failed to record Windows update lifecycle audit")
	}
	if !notify {
		return
	}
	version := fields["attempted_version"]
	metadata, err := json.Marshal(map[string]string{"event": "update_failed", "previous_version": fields["previous_version"], "attempted_version": version, "failure_stage": fields["failure_stage"], "reason": fields["reason"]})
	if err != nil {
		logrus.WithError(err).Warn("Failed to encode Windows update notification")
		return
	}
	message := fmt.Sprintf("Update %s failed at %s: %s", version, fields["failure_stage"], fields["reason"])
	title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events.update_failed")
	link := "/server"
	if cfg.Server.AdminPath != "" {
		link += "/" + strings.Trim(cfg.Server.AdminPath, "/")
	}
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: title, Message: message, Severity: model.NotificationSeverityError, Link: link, Metadata: string(metadata)}); err != nil {
		logrus.WithError(err).Warn("Failed to notify administrators about Windows update recovery")
	}
}

func replaceWindowsServiceBinary(current, candidate string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("protected Windows service replacement requires elevation")
	}
	if err := verifyProtectedInstallDirectory(filepath.Dir(current)); err != nil {
		return err
	}
	return replaceBinary(current, candidate)
}

func readWindowsServiceMarker(path, version string) (bool, error) {
	info, err := inspectWindowsPath(path)
	if err != nil {
		return false, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return false, errors.New("Windows update marker must be a regular file")
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("inspect Windows update marker owner: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return false, err
	}
	serviceSID, err := windowsServiceAccountSID()
	if err != nil {
		return false, err
	}
	if !owner.Equals(serviceSID) {
		return false, errors.New("Windows update marker is not owned by the service account")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read Windows update marker: %w", err)
	}
	if strings.TrimSpace(string(data)) != version {
		return false, errors.New("Windows update marker version does not match")
	}
	return true, nil
}

func consumeWindowsServiceAttemptMarker(attemptPath, consumedPath, version string) error {
	if _, err := os.Lstat(consumedPath); err == nil {
		return errors.New("Windows update attempt marker has already been consumed")
	} else if !os.IsNotExist(err) {
		return err
	}
	if valid, err := readWindowsServiceMarker(attemptPath, version); err != nil {
		return err
	} else if !valid {
		return errors.New("Windows update attempt marker is unavailable")
	}
	if err := os.Rename(attemptPath, consumedPath); err != nil {
		return fmt.Errorf("consume Windows update attempt marker: %w", err)
	}
	if valid, err := readWindowsServiceMarker(consumedPath, version); err != nil {
		return err
	} else if !valid {
		return errors.New("consumed Windows update attempt marker is invalid")
	}
	return nil
}

// restartWindowsUpdateService asks SCM to stop the project service and start
// it again. Call this only from an elevated updater process outside that
// service's own startup path.
func restartWindowsUpdateService(ctx context.Context) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service restart requires an elevated process")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(strings.ToLower(config.InternalName))
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", config.InternalName, err)
	}
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service status: %w", err)
	}
	if status.State != svc.Stopped {
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
		if err := waitForWindowsServiceState(ctx, service, svc.Stopped); err != nil {
			return err
		}
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start Windows service: %w", err)
	}
	return waitForWindowsServiceState(ctx, service, svc.Running)
}

func startWindowsUpdateService(ctx context.Context) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(strings.ToLower(config.InternalName))
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", config.InternalName, err)
	}
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Running {
		return nil
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start Windows service: %w", err)
	}
	return waitForWindowsServiceState(ctx, service, svc.Running)
}

func windowsServiceProcess() (bool, error) {
	return svc.IsWindowsService()
}

func rollbackPendingServerUpdate(current, pendingPath string) error {
	if svcProcess, err := windowsServiceProcess(); err != nil {
		return err
	} else if svcProcess {
		return errors.New("Windows service cannot replace its own running image; run elevated recovery outside SCM")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows pending update rollback requires an elevated administrator prompt")
	}
	record, err := readPendingServerUpdate(pendingPath)
	if err != nil {
		return err
	}
	if record == nil || record.InstallPath != current {
		return errors.New("Windows pending update record does not match the installed binary")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(config.InternalName)
	if err != nil {
		return fmt.Errorf("open Windows service for rollback: %w", err)
	}
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped {
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop Windows service before rollback: %w", err)
		}
		if err := waitForWindowsServiceState(context.Background(), service, svc.Stopped); err != nil {
			return err
		}
	}
	previous, failed := current+".previous", current+".failed"
	if _, err := os.Lstat(failed); err == nil {
		return errors.New("failed candidate already exists; refusing Windows rollback")
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Lstat(previous); err != nil {
		return fmt.Errorf("previous binary is unavailable: %w", err)
	}
	if err := os.Rename(current, failed); err != nil {
		return fmt.Errorf("move failed Windows candidate aside: %w", err)
	}
	if err := os.Rename(previous, current); err != nil {
		if restoreErr := os.Rename(failed, current); restoreErr != nil {
			return errors.Join(fmt.Errorf("restore previous Windows binary: %w", err), fmt.Errorf("restore failed candidate path: %w", restoreErr))
		}
		return fmt.Errorf("restore previous Windows binary: %w", err)
	}
	if err := os.Remove(failed); err != nil {
		return fmt.Errorf("remove failed Windows candidate: %w", err)
	}
	if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove rolled-back Windows update record: %w", err)
	}
	paths, err := resolveWindowsServicePaths()
	if err != nil {
		return err
	}
	for _, suffix := range []string{".ready", ".attempt", ".attempt.consumed"} {
		if err := os.Remove(filepath.Join(paths.dataDir, "update", record.AttemptedVersion+suffix)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove rolled-back Windows update marker: %w", err)
		}
	}
	if err := removeStagedUpdateFiles(paths.dataDir); err != nil {
		return err
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start restored Windows service: %w", err)
	}
	return waitForWindowsServiceState(context.Background(), service, svc.Running)
}

func waitForWindowsServiceState(ctx context.Context, service *mgr.Service, expected svc.State) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service status: %w", err)
		}
		if status.State == expected {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for Windows service state %d", expected)
		case <-ticker.C:
		}
	}
}
