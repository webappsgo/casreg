//go:build !windows

package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func openStagedUpdateFile(path string, expectedServiceUID uint32) (*os.File, error) {
	directory := filepath.Dir(path)
	name := filepath.Base(path)
	if !validUpdateAssetName(name) {
		return nil, errors.New("staged update path has an invalid filename")
	}
	dirFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged update directory without following symlinks: %w", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	fileFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged update file without following symlinks: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fileFD, &stat); err != nil {
		_ = unix.Close(fileFD)
		return nil, fmt.Errorf("inspect staged update file: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fileFD)
		return nil, errors.New("staged update source is not a regular file")
	}
	if stat.Uid != expectedServiceUID {
		_ = unix.Close(fileFD)
		return nil, errors.New("staged update file is not owned by the service identity")
	}
	return os.NewFile(uintptr(fileFD), filepath.Join(directory, name)), nil
}

func verifyProtectedInstallDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect protected install directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("protected install path is not a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("protected install directory must be root-owned and not group- or world-writable")
	}
	return nil
}

func verifyUpdateTemporaryDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect update temporary directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("update temporary directory must be private and owned by the current user")
	}
	return nil
}

func validateManualUpdateInstall(path string, effectiveUID int) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve installed binary path: %w", err)
	}
	pathInfo, err := os.Lstat(absPath)
	if err != nil {
		return fmt.Errorf("inspect installed binary path: %w", err)
	}
	if pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() {
		return errors.New("manual update requires a regular non-symlink executable")
	}
	resolved, err := resolveInstalledBinaryPath(path)
	if err != nil {
		return err
	}
	fileInfo, err := os.Lstat(resolved)
	if err != nil {
		return fmt.Errorf("inspect installed binary ownership: %w", err)
	}
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || int(fileStat.Uid) != effectiveUID || fileInfo.Mode().Perm()&0o111 == 0 {
		return errors.New("manual update requires an executable owned by the current user")
	}
	directory := filepath.Dir(resolved)
	directoryInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect install directory: %w", err)
	}
	directoryStat, ok := directoryInfo.Sys().(*syscall.Stat_t)
	if !ok || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || int(directoryStat.Uid) != effectiveUID || directoryInfo.Mode().Perm()&0o200 == 0 || directoryInfo.Mode().Perm()&0o022 != 0 {
		return errors.New("manual update requires an owner-writable directory owned by the current user")
	}
	return nil
}

func replaceBinary(currentPath, newBinaryPath string) error {
	current, err := resolveInstalledBinaryPath(currentPath)
	if err != nil {
		return err
	}
	if err := validateManualUpdateInstall(current, os.Geteuid()); err != nil {
		return err
	}
	newPath, err := filepath.Abs(newBinaryPath)
	if err != nil {
		return fmt.Errorf("resolve verified update path: %w", err)
	}
	if filepath.Clean(filepath.Dir(current)) != filepath.Clean(filepath.Dir(newPath)) {
		return errors.New("verified update must be in the installed binary directory")
	}
	currentInfo, err := os.Stat(current)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	newInfo, err := os.Lstat(newPath)
	if err != nil {
		return fmt.Errorf("inspect verified update: %w", err)
	}
	if !newInfo.Mode().IsRegular() || newInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("verified update must be a regular non-symlink file")
	}
	if err := preserveUnixFileOwner(currentInfo, newPath); err != nil {
		return err
	}
	if err := os.Chmod(newPath, currentInfo.Mode().Perm()); err != nil {
		return fmt.Errorf("apply installed binary permissions to update: %w", err)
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
	if err := syncDirectory(filepath.Dir(current)); err != nil {
		rollbackErr := rollbackUnixBinary(current, previous, newPath)
		if rollbackErr != nil {
			return errors.Join(fmt.Errorf("sync installed binary directory: %w", err), rollbackErr)
		}
		return fmt.Errorf("sync installed binary directory: %w", err)
	}
	return nil
}

func rollbackUnixBinary(current, previous, failed string) error {
	if err := os.Rename(current, failed); err != nil {
		return fmt.Errorf("move failed update aside: %w", err)
	}
	if err := os.Rename(previous, current); err != nil {
		restoreFailed := os.Rename(failed, current)
		if restoreFailed != nil {
			return errors.Join(fmt.Errorf("restore previous binary: %w", err), fmt.Errorf("restore failed candidate path: %w", restoreFailed))
		}
		return fmt.Errorf("restore previous binary: %w", err)
	}
	if err := os.Remove(failed); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove failed update binary: %w", err)
	}
	if err := syncDirectory(filepath.Dir(current)); err != nil {
		return fmt.Errorf("sync restored binary directory: %w", err)
	}
	return nil
}

func preserveUnixFileOwner(currentInfo os.FileInfo, newPath string) error {
	currentStat, ok := currentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("installed binary ownership is unavailable")
	}
	if err := os.Chown(newPath, int(currentStat.Uid), int(currentStat.Gid)); err != nil {
		return fmt.Errorf("preserve installed binary ownership: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func restartUpdatedProcess(executable string, arguments []string) error {
	return syscall.Exec(executable, append([]string{executable}, arguments...), os.Environ())
}
