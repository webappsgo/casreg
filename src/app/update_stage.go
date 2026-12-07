package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

var stagedUpdateName = config.InternalName + ".new"

// stageServerUpdate downloads and verifies a release before publishing it in
// the service-owned update directory. The digest file is informational; root
// startup independently retrieves the authoritative release manifest.
func stageServerUpdate(ctx context.Context, cfg *config.Config, release *updateRelease, client *http.Client, serviceUID int) error {
	if cfg == nil || release == nil || release.Version == "" {
		return errors.New("update configuration and release are required")
	}
	assetName := config.InternalName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	binaryURL, checksumURL := "", ""
	for _, asset := range release.Assets {
		switch asset.Name {
		case assetName:
			binaryURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return fmt.Errorf("release %s does not contain the current platform binary and checksum manifest", release.TagName)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("update data directory is empty")
	}
	updateDir := filepath.Join(cfg.DataDir, "update")
	if err := ensureServiceUpdateDirectory(updateDir, serviceUID); err != nil {
		return err
	}
	if err := ensureNoPendingUpdate(filepath.Join(updateDir, stagedUpdateName)); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(updateDir, ".stage-")
	if err != nil {
		return fmt.Errorf("create private update staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := os.Chmod(temporary, 0o700); err != nil {
		return fmt.Errorf("protect private update staging directory: %w", err)
	}
	verified, err := downloadVerifiedBinary(ctx, client, binaryURL, checksumURL, assetName, temporary)
	if err != nil {
		return err
	}
	manifest, err := fetchUpdateBody(ctx, client, checksumURL, updateChecksumMax)
	if err != nil {
		return err
	}
	if _, err := parseChecksumManifest(manifest, assetName); err != nil {
		return err
	}
	stagedPath := filepath.Join(updateDir, stagedUpdateName)
	if err := os.Rename(verified, stagedPath); err != nil {
		return fmt.Errorf("publish staged update binary: %w", err)
	}
	if err := syncStagedUpdateDirectory(updateDir); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("sync staged update directory: %w", err)
	}
	checksumPath := filepath.Join(updateDir, config.InternalName+".sha256")
	if err := writeStagedChecksum(checksumPath, manifest, serviceUID); err != nil {
		_ = os.Remove(stagedPath)
		return err
	}
	return nil
}

func ensureServiceUpdateDirectory(path string, serviceUID int) error {
	if err := os.Mkdir(path, 0o700); err != nil && !os.IsExist(err) {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect update staging directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return errors.New("update staging path must be a private real directory")
	}
	if err := verifyUpdateTemporaryDirectory(path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && serviceUID < 0 {
		return errors.New("service identity is invalid")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != serviceUID {
		return errors.New("update staging must run as the service identity")
	}
	return nil
}

func ensureNoPendingUpdate(stagedPath string) error {
	if _, err := os.Lstat(stagedPath); err == nil {
		return errors.New("a staged update already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect staged update destination: %w", err)
	}
	return nil
}

func writeStagedChecksum(path string, manifest []byte, serviceUID int) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create informational staged checksum: %w", err)
	}
	if _, err := file.Write(manifest); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write informational staged checksum: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync informational staged checksum: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close informational staged checksum: %w", err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		if err := os.Chown(path, serviceUID, -1); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("set staged checksum owner: %w", err)
		}
	}
	return nil
}
