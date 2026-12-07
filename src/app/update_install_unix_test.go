//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManualUpdateRejectsExecutableSymlink(t *testing.T) {
	directory := t.TempDir()
	binary := filepath.Join(directory, "casreg")
	if err := os.WriteFile(binary, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "casreg-link")
	if err := os.Symlink(binary, link); err != nil {
		t.Skipf("cannot create symlink in this environment: %v", err)
	}
	if err := validateManualUpdateInstall(link, os.Geteuid()); err == nil {
		t.Fatal("manual update accepted a symlink as the installed executable")
	}
}

func TestStagedUpdateMustMatchExpectedServiceOwner(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, stagedUpdateName)
	if err := os.WriteFile(path, []byte("candidate"), 0o600); err != nil {
		t.Fatal(err)
	}

	wrongUID := uint32(0)
	if os.Geteuid() == 0 {
		wrongUID = 1
	}
	if file, err := openStagedUpdateFile(path, wrongUID); err == nil {
		_ = file.Close()
		t.Fatal("staged update with a different owner was accepted")
	}
}
