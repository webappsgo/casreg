//go:build windows

package app

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

type unixServiceIdentity struct {
	name string
	uid  int
	gid  int
}

func prepareUnixSystemRuntime(servicePaths) (unixServiceIdentity, error) {
	return unixServiceIdentity{}, errors.New("Unix system runtime preparation is unavailable on Windows")
}

func ensurePlatformServiceAccount(servicePaths) (bool, error) {
	return false, errors.New("Unix service account setup is unavailable on Windows")
}

func setupUnixSystemDirectories(servicePaths, unixServiceIdentity) error {
	return errors.New("Unix system directory setup is unavailable on Windows")
}

func dropUnixPrivileges(unixServiceIdentity) error {
	return errors.New("Unix privilege dropping is unavailable on Windows")
}

func backupDirectoryOwner(os.FileInfo) (uint32, uint32, bool) {
	return 0, 0, false
}

func probeBackupDirectory(string) error {
	return errors.New("Unix backup directory probing is unavailable on Windows")
}

func isElevatedUser() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func PrepareCommandPrivileges(args []string) (bool, error) {
	if isHelpOrVersionRequest(args) {
		return false, nil
	}
	return isElevatedUser(), nil
}
