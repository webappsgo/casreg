//go:build windows

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/webappsgo/casreg/src/config"
	"golang.org/x/sys/windows"
)

func openStagedUpdateFile(path string, _ uint32) (*os.File, error) {
	if !validUpdateAssetName(filepath.Base(path)) {
		return nil, errors.New("staged update path has an invalid filename")
	}
	directoryInfo, err := inspectWindowsPath(filepath.Dir(path))
	if err != nil || directoryInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, errors.New("staged update parent must be a real directory")
	}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged update without following reparse points: %w", err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update must be a regular non-reparse file")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("inspect staged update owner: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	expectedOwner, err := windowsServiceAccountSID()
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if !owner.Equals(expectedOwner) {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update is not owned by the service virtual account")
	}
	return os.NewFile(uintptr(handle), path), nil
}

func windowsServiceAccountSID() (*windows.SID, error) {
	account, err := syscall.UTF16PtrFromString(`NT SERVICE\` + strings.ToLower(config.InternalName))
	if err != nil {
		return nil, err
	}
	var sidSize, domainSize uint32
	var accountType uint32
	err = windows.LookupAccountName(nil, account, nil, &sidSize, nil, &domainSize, &accountType)
	if err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, fmt.Errorf("resolve service virtual account: %w", err)
	}
	sidBytes := make([]byte, sidSize)
	if len(sidBytes) == 0 {
		return nil, errors.New("service virtual account SID is empty")
	}
	if domainSize == 0 {
		domainSize = 1
	}
	domain := make([]uint16, domainSize)
	sid := (*windows.SID)(unsafe.Pointer(&sidBytes[0]))
	if err := windows.LookupAccountName(nil, account, sid, &sidSize, &domain[0], &domainSize, &accountType); err != nil {
		return nil, fmt.Errorf("resolve service virtual account SID: %w", err)
	}
	return sid, nil
}

func verifyProtectedInstallDirectory(path string) error {
	info, err := inspectWindowsPath(path)
	if err != nil {
		return fmt.Errorf("inspect protected install directory: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("protected install path is not a directory")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("protected system update installation requires an elevated process")
	}
	return nil
}

func verifyUpdateTemporaryDirectory(path string) error {
	info, err := inspectWindowsPath(path)
	if err != nil {
		return fmt.Errorf("inspect update temporary directory: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("update temporary path is not a directory")
	}
	if err := verifyWindowsOwnedPath(path); err != nil {
		return fmt.Errorf("update temporary directory must be owned by the current user: %w", err)
	}
	return nil
}

func validateManualUpdateInstall(path string, _ int) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve installed binary path: %w", err)
	}
	pathInfo, err := inspectWindowsPath(absPath)
	if err != nil {
		return fmt.Errorf("inspect installed binary path: %w", err)
	}
	if pathInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errors.New("manual update requires a regular non-symlink executable")
	}
	resolved, err := resolveInstalledBinaryPath(path)
	if err != nil {
		return err
	}
	fileInfo, err := inspectWindowsPath(resolved)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	if fileInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errors.New("manual update target is not a regular file")
	}
	directory := filepath.Dir(resolved)
	if err := verifyWindowsOwnedPath(directory); err != nil {
		return fmt.Errorf("manual update requires a directory owned by the current user: %w", err)
	}
	if err := verifyWindowsOwnedPath(resolved); err != nil {
		return fmt.Errorf("manual update requires an executable owned by the current user: %w", err)
	}
	probe, err := os.CreateTemp(directory, ".casreg-update-permission-*")
	if err != nil {
		return errors.New("manual update requires a directory writable by its owner")
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return fmt.Errorf("close install-directory permission probe: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return fmt.Errorf("remove install-directory permission probe: %w", err)
	}
	return nil
}

func replaceBinary(currentPath, newBinaryPath string) error {
	current, err := resolveInstalledBinaryPath(currentPath)
	if err != nil {
		return err
	}
	serviceInstall, err := isWindowsServiceInstallPath(current)
	if err != nil {
		return err
	}
	if serviceInstall {
		if err := validateWindowsServiceManualInstall(current); err != nil {
			return err
		}
	} else if err := validateManualUpdateInstall(current, os.Geteuid()); err != nil {
		return err
	}
	newPath, err := filepath.Abs(newBinaryPath)
	if err != nil {
		return fmt.Errorf("resolve verified update path: %w", err)
	}
	if filepath.Clean(filepath.Dir(current)) != filepath.Clean(filepath.Dir(newPath)) {
		return errors.New("verified update must be in the installed binary directory")
	}
	currentInfo, err := inspectWindowsPath(current)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	newInfo, err := inspectWindowsPath(newPath)
	if err != nil {
		return fmt.Errorf("inspect verified update: %w", err)
	}
	if currentInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || newInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errors.New("installed and verified update paths must be regular files")
	}
	if err := copyWindowsSecurity(current, newPath); err != nil {
		return err
	}
	if err := windows.SetFileAttributes(windows.StringToUTF16Ptr(newPath), currentInfo.FileAttributes&^windows.FILE_ATTRIBUTE_REPARSE_POINT); err != nil {
		return fmt.Errorf("preserve installed binary attributes: %w", err)
	}
	previous := current + ".previous"
	if _, err := os.Lstat(previous); err == nil {
		return errors.New("a previous binary already exists; finalize or recover the pending update first")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect previous binary: %w", err)
	}
	if err := os.Rename(current, previous); err != nil {
		return fmt.Errorf("preserve current binary: %w", err)
	}
	if err := os.Rename(newPath, current); err != nil {
		restoreErr := os.Rename(previous, current)
		if restoreErr != nil {
			return errors.Join(fmt.Errorf("replace installed binary: %w", err), fmt.Errorf("restore previous binary: %w", restoreErr))
		}
		return fmt.Errorf("replace installed binary: %w", err)
	}
	return nil
}

func inspectWindowsPath(path string) (*windows.ByHandleFileInformation, error) {
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errors.New("reparse points are not allowed for update paths")
	}
	return &info, nil
}

func verifyWindowsOwnedPath(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if !owner.Equals(user.User.Sid) {
		return errors.New("path owner does not match the current user")
	}
	return nil
}

func copyWindowsSecurity(sourcePath, targetPath string) error {
	descriptor, err := windows.GetNamedSecurityInfo(sourcePath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read installed binary security descriptor: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("read installed binary owner: %w", err)
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return fmt.Errorf("read installed binary group: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read installed binary access rules: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(targetPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, owner, group, dacl, nil); err != nil {
		return fmt.Errorf("preserve installed binary security descriptor: %w", err)
	}
	return nil
}

func restartUpdatedProcess(executable string, arguments []string) error {
	command := exec.Command(executable, arguments...)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated process: %w", err)
	}
	return nil
}
