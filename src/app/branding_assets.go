package app

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sirupsen/logrus"
)

func migrateBrandingAssets(configDir, dataDir string) error {
	if configDir == "" || dataDir == "" {
		return errors.New("configuration and data directories are required")
	}
	legacyDir := filepath.Join(configDir, "assets")
	entries, err := os.ReadDir(legacyDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(assetsDir, 0o700); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "" || filepath.Base(entry.Name()) != entry.Name() || entry.Name() == "." || entry.Name() == ".." {
			return errors.New("legacy branding asset name is invalid")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			logrus.WithField("name", entry.Name()).Warn("Skipping non-regular legacy branding asset")
			continue
		}
		oldPath := filepath.Join(legacyDir, entry.Name())
		newPath := filepath.Join(assetsDir, entry.Name())
		if _, err := os.Lstat(newPath); err == nil {
			logrus.WithField("name", entry.Name()).Warn("Keeping existing branding asset; legacy copy remains in the configuration directory")
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		contents, err := os.ReadFile(oldPath)
		if err != nil {
			return err
		}
		if len(contents) > 256*1024 {
			logrus.WithField("name", entry.Name()).Warn("Skipping oversized legacy branding asset")
			continue
		}
		temporary, err := os.CreateTemp(assetsDir, ".branding-asset-*")
		if err != nil {
			return err
		}
		temporaryPath := temporary.Name()
		if _, err := temporary.Write(contents); err != nil {
			_ = temporary.Close()
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := temporary.Sync(); err != nil {
			_ = temporary.Close()
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := temporary.Close(); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := os.Chmod(temporaryPath, 0o600); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		copied, err := os.ReadFile(temporaryPath)
		if err != nil || !bytes.Equal(contents, copied) {
			_ = os.Remove(temporaryPath)
			if err != nil {
				return err
			}
			return fmt.Errorf("verify migrated branding asset %q", entry.Name())
		}
		if err := os.Rename(temporaryPath, newPath); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := os.Remove(oldPath); err != nil {
			return err
		}
	}
	remaining, err := os.ReadDir(legacyDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(remaining) == 0 {
		if err := os.Remove(legacyDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
