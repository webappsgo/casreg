//go:build !windows

package app

import (
	"errors"
	"os"
	"syscall"
)

func validateUpdateLifecycleDirectory(info os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("root update lifecycle directory is group- or world-writable")
	}
	return validateUpdateLifecycleOwner(info)
}

func validateUpdateLifecycleOwner(info os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("root update lifecycle data must be root-owned")
	}
	return nil
}
