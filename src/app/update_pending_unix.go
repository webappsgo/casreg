//go:build !windows

package app

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/casreg/src/config"
)

func expectedUnixServiceUID() (int, error) {
	account, err := user.Lookup(strings.ToLower(config.InternalName))
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 1 {
		return 0, fmt.Errorf("service account has an invalid UID")
	}
	return uid, nil
}

func validatePendingServerUpdateFileMode(mode os.FileMode) error {
	if mode.Perm() != 0o600 {
		return fmt.Errorf("pending update record must be a mode-0600 file")
	}
	return nil
}

func readWindowsServiceMarker(string, string) (bool, error) { return false, nil }

func consumeWindowsServiceAttemptMarker(string, string, string) error {
	return fmt.Errorf("windows service marker handling is unavailable on this platform")
}

func windowsServiceProcess() (bool, error) { return false, nil }

func isWindowsServiceInstallPath(string) (bool, error) { return false, nil }
func validateWindowsServiceManualInstall(string) error {
	return fmt.Errorf("windows service update is unavailable on this platform")
}
func copyWindowsManualUpdateCandidate(string, string) (string, error) {
	return "", fmt.Errorf("windows service update is unavailable on this platform")
}
func installWindowsServiceUpdate(context.Context, *config.Config, string, string, string) error {
	return fmt.Errorf("windows service update is unavailable on this platform")
}
func startWindowsUpdateService(context.Context) error {
	return fmt.Errorf("windows service control is unavailable on this platform")
}

func rollbackPendingServerUpdate(current, pendingPath string) error {
	previous := current + ".previous"
	if _, err := os.Lstat(previous); err != nil {
		return fmt.Errorf("previous binary is unavailable: %w", err)
	}
	failed, err := os.CreateTemp(filepath.Dir(current), ".failed-update-")
	if err != nil {
		return fmt.Errorf("reserve failed update path: %w", err)
	}
	failedPath := failed.Name()
	if err := failed.Close(); err != nil {
		_ = os.Remove(failedPath)
		return err
	}
	if err := os.Remove(failedPath); err != nil {
		return err
	}
	if err := rollbackUnixBinary(current, previous, failedPath); err != nil {
		return err
	}
	if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove rolled-back update record: %w", err)
	}
	return syncDirectory(filepath.Dir(current))
}

func validatePendingServerUpdateOwner(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("pending update record must be root-owned")
	}
	return nil
}
