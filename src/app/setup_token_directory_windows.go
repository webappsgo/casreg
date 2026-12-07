//go:build windows

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/webappsgo/casreg/src/config"
)

func ensureSetupTokenDirectoryPrivate(directory string) error {
	if directory == "" {
		return errors.New("configuration directory is empty")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return fmt.Errorf("resolve configuration directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return fmt.Errorf("inspect configuration directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("configuration directory is not a real directory")
	}
	command := exec.Command("icacls", absolute, "/inheritance:r", "/grant:r",
		`NT SERVICE\`+config.InternalName+`:(OI)(CI)F`,
		`NT AUTHORITY\SYSTEM:(OI)(CI)F`,
		`BUILTIN\Administrators:(OI)(CI)F`,
	)
	if err := command.Run(); err != nil {
		return fmt.Errorf("apply private configuration ACL: %w", err)
	}
	return nil
}
