package app

import (
	"os"
	"path/filepath"
)

const minimumHealthDiskFreeBytes = 64 * 1024 * 1024

func checkHealthDisk(dataDir string) string {
	if dataDir == "" {
		return "error"
	}
	file, err := os.CreateTemp(dataDir, ".healthz-probe-")
	if err != nil {
		return "error"
	}
	path := filepath.Clean(file.Name())
	if _, err := file.Write([]byte("casreg health probe")); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "error"
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "error"
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "error"
	}
	if err := os.Remove(path); err != nil {
		return "error"
	}
	free, err := healthDiskFreeBytes(dataDir)
	if err != nil || free < minimumHealthDiskFreeBytes {
		return "error"
	}
	return "ok"
}
