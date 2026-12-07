//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixServicePathAndOwnershipHelpers(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "data", "db")
	if !unixPathWithin(inside, root) || unixPathWithin(filepath.Join(root, "..", "outside"), root) || !unixPathWithin(root, root) {
		t.Fatal("unixPathWithin did not distinguish inside and outside paths")
	}
	backup := filepath.Join(root, "backup")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := probeBackupDirectory(backup); err != nil {
		t.Fatalf("probe writable backup directory: %v", err)
	}
	if err := probeBackupDirectory(filepath.Join(root, "missing")); err == nil {
		t.Fatal("probe accepted a missing backup directory")
	}
	info, err := os.Stat(backup)
	if err != nil {
		t.Fatal(err)
	}
	if uid, gid, ok := backupDirectoryOwner(info); !ok || uid != uint32(os.Getuid()) || gid != uint32(os.Getgid()) {
		t.Fatalf("backup directory owner = %d:%d present=%v", uid, gid, ok)
	}
	if _, _, ok := backupDirectoryOwner(fakeFileInfo{}); ok {
		t.Fatal("backup owner accepted file info without Unix stat data")
	}
	if shell := findNoLoginShell(); shell == "" {
		t.Fatal("no login shell fallback is empty")
	}
	if _, err := lookupUnixAccountShell("codex-casreg-missing-user"); err == nil {
		t.Fatal("lookup unexpectedly found an absent account")
	}

	data := filepath.Join(root, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(data, "file")
	if err := os.WriteFile(regular, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(data, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if err := chownServiceTreeExcept(data, os.Getuid(), os.Getgid(), regular); err != nil {
		t.Fatalf("walk service data tree excluding a file: %v", err)
	}
	if err := chmodPrivateTree(data); err != nil {
		t.Fatalf("chmod private data tree: %v", err)
	}
	if info, err := os.Stat(data); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("private data directory mode=%v error=%v", info.Mode().Perm(), err)
	}
}

func TestSetupUnixSystemDirectories(t *testing.T) {
	root := t.TempDir()
	paths := servicePaths{
		config: filepath.Join(root, "config"), data: filepath.Join(root, "data"),
		cache: filepath.Join(root, "cache"), logs: filepath.Join(root, "logs"),
		backup: filepath.Join(root, "backup"), pidFile: filepath.Join(root, "run", "casreg.pid"),
		database: filepath.Join(root, "data", "db"),
	}
	if err := os.MkdirAll(paths.config, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		if err := os.WriteFile(filepath.Join(paths.config, name), []byte("server: {}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	identity := unixServiceIdentity{uid: os.Getuid(), gid: os.Getgid()}
	if err := setupUnixSystemDirectories(paths, identity); err != nil {
		t.Fatalf("prepare service-owned directories: %v", err)
	}
	for _, directory := range []string{paths.config, paths.data, paths.cache, paths.logs, paths.backup, filepath.Dir(paths.pidFile), paths.database} {
		if info, err := os.Stat(directory); err != nil || !info.IsDir() {
			t.Errorf("service directory %q info=%v error=%v", directory, info, err)
		}
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		if info, err := os.Stat(filepath.Join(paths.config, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("private config %q mode=%v error=%v", name, info.Mode().Perm(), err)
		}
	}
	if info, err := os.Stat(filepath.Join(paths.config, "ssl")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("private SSL directory mode=%v error=%v", info.Mode().Perm(), err)
	}
}

type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "fake" }
func (fakeFileInfo) Size() int64        { return 0 }
func (fakeFileInfo) Mode() os.FileMode  { return 0 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }
