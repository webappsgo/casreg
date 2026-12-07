package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

const updateRepository = "webappsgo/casreg"

func runUpdateCommand(ctx context.Context, cfg *config.Config, action string, client *http.Client, apiBase string, executable string, arguments []string, out io.Writer) error {
	if action == "branch" {
		if len(cfg.Arguments) != 1 {
			return errors.New("--update branch requires stable, beta, or devel")
		}
		branch := cfg.Arguments[0]
		if branch == "daily" || branch == "rolling" || branch == "dev" || branch == "development" {
			branch = "devel"
		}
		if err := config.WriteUpdateBranch(cfg.ConfigDir, branch); err != nil {
			return fmt.Errorf("save update branch: %w", err)
		}
		cfg.Server.Update.Branch = branch
		_, err := fmt.Fprintf(out, "Update branch set to %s\n", branch)
		return err
	}
	if action != "check" && action != "yes" {
		return fmt.Errorf("unsupported update action %q", action)
	}
	channel := cfg.Server.Update.Branch
	if channel == "" {
		channel = "stable"
	}
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return fmt.Errorf("invalid server.update.branch %q", channel)
	}
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		return errors.New("server.update.defer_days must be between 0 and 365")
	}
	buildEpoch, _ := strconv.ParseInt(cfg.BuildEpoch, 10, 64)
	now := time.Now().UTC()
	candidate, err := checkForUpdate(ctx, client, apiBase, updateRepository, cfg.Version, channel, buildEpoch, cfg.Server.Update.DeferDays, false, now)
	if err != nil {
		return fmt.Errorf("check for updates: %w", err)
	}
	if candidate == nil {
		if action == "check" {
			if err := persistManualUpdateCheck(cfg, channel, cfg.Version, false, now); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintln(out, "No update available")
		return err
	}
	if action == "check" {
		if err := persistManualUpdateCheck(cfg, channel, candidate.Version, true, now); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "Update available: %s\n", candidate.Version)
		return err
	}
	return installUpdate(ctx, cfg, client, candidate, executable, arguments, out)
}

func persistManualUpdateCheck(cfg *config.Config, channel, latest string, available bool, checkedAt time.Time) error {
	db, err := model.InitDatabase(cfg)
	if err != nil {
		return fmt.Errorf("open update status database: %w", err)
	}
	defer closeDatabase(db)
	if err := model.RunMigrations(db); err != nil {
		return fmt.Errorf("prepare update status database: %w", err)
	}
	state := model.UpdateCheckState{
		ID: model.UpdateCheckStateID, Channel: channel, CurrentVersion: cfg.Version,
		LatestVersion: latest, Available: available, CheckedAt: checkedAt.UTC().Unix(),
	}
	if err := model.SaveUpdateCheckState(db, state); err != nil {
		return fmt.Errorf("save update check result: %w", err)
	}
	return nil
}

func installUpdate(ctx context.Context, cfg *config.Config, client *http.Client, candidate *updateRelease, executable string, arguments []string, out io.Writer) error {
	assetName := config.InternalName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	binaryURL, checksumURL := "", ""
	for _, asset := range candidate.Assets {
		switch asset.Name {
		case assetName:
			binaryURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return fmt.Errorf("release %s does not contain the current platform binary and checksum manifest", candidate.TagName)
	}
	current, err := resolveInstalledBinaryPath(executable)
	if err != nil {
		return err
	}
	windowsServiceInstall := false
	if runtime.GOOS == "windows" && isElevatedUser() {
		windowsServiceInstall, err = isWindowsServiceInstallPath(current)
		if err != nil {
			return err
		}
	}
	if windowsServiceInstall {
		if err := validateWindowsServiceManualInstall(current); err != nil {
			return err
		}
	} else if err := validateManualUpdateInstall(current, os.Geteuid()); err != nil {
		return fmt.Errorf("cannot update installed binary: %w", err)
	}
	tmpDir, err := createUpdateTemporaryDirectory()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	verified, err := downloadVerifiedBinary(ctx, client, binaryURL, checksumURL, assetName, tmpDir)
	if err != nil {
		return err
	}
	installDir := filepath.Dir(current)
	var installCandidate string
	if windowsServiceInstall {
		installCandidate, err = copyWindowsManualUpdateCandidate(verified, installDir)
	} else if os.Geteuid() == 0 {
		installCandidate, err = copyStagedBinary(verified, installDir, uint32(os.Geteuid()))
	} else {
		installCandidate, err = copyUpdateForCurrentUser(verified, installDir)
	}
	if err != nil {
		return err
	}
	if windowsServiceInstall {
		if err := installWindowsServiceUpdate(ctx, cfg, current, installCandidate, candidate.Version); err != nil {
			_ = os.Remove(installCandidate)
			return err
		}
		_, err := fmt.Fprintf(out, "Installed update %s; Windows service reached readiness\n", candidate.Version)
		return err
	}
	if err := replaceBinary(current, installCandidate); err != nil {
		_ = os.Remove(installCandidate)
		return err
	}
	if _, err := fmt.Fprintf(out, "Installed update %s; restarting\n", candidate.Version); err != nil {
		return err
	}
	return restartUpdatedProcess(current, stripUpdateArguments(arguments))
}

func createUpdateTemporaryDirectory() (string, error) {
	root := os.Getenv("TMPDIR")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for update staging: %w", err)
		}
		root = filepath.Join(home, ".local", "tmp")
	}
	parent := filepath.Join(root, "webappsgo", config.InternalName, "runs")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("create update staging directory: %w", err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return "", fmt.Errorf("protect update staging directory: %w", err)
	}
	dir, err := os.MkdirTemp(parent, "update-")
	if err != nil {
		return "", fmt.Errorf("create private update staging directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.Remove(dir)
		return "", fmt.Errorf("protect private update staging directory: %w", err)
	}
	return dir, nil
}

func copyUpdateForCurrentUser(sourcePath, installDir string) (string, error) {
	if err := verifyUpdateTemporaryDirectory(filepath.Dir(sourcePath)); err != nil {
		return "", err
	}
	source, err := openStagedUpdateFile(sourcePath, uint32(os.Geteuid()))
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	target, err := os.CreateTemp(installDir, ".casreg-update-*")
	if err != nil {
		return "", fmt.Errorf("create update candidate beside installed binary: %w", err)
	}
	targetPath := target.Name()
	if err := target.Chmod(0o700); err != nil {
		_ = target.Close()
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("protect update candidate: %w", err)
	}
	written, err := io.Copy(target, io.LimitReader(source, updateBinaryMax+1))
	if err != nil {
		_ = target.Close()
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("copy verified update candidate: %w", err)
	}
	if written > updateBinaryMax {
		_ = target.Close()
		_ = os.Remove(targetPath)
		return "", errors.New("verified update candidate exceeds the size limit")
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("sync verified update candidate: %w", err)
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("close verified update candidate: %w", err)
	}
	return targetPath, nil
}

func stripUpdateArguments(arguments []string) []string {
	result := make([]string, 0, len(arguments))
	for index := 0; index < len(arguments); index++ {
		arg := arguments[index]
		if arg == "--update" {
			if index+1 < len(arguments) && (arguments[index+1] == "yes" || arguments[index+1] == "check") {
				index++
			}
			continue
		}
		if strings.HasPrefix(arg, "--update=") || arg == "--maintenance=update" {
			continue
		}
		if arg == "--maintenance" && index+1 < len(arguments) && arguments[index+1] == "update" {
			index++
			if index+1 < len(arguments) && (arguments[index+1] == "yes" || arguments[index+1] == "check") {
				index++
			}
			continue
		}
		result = append(result, arg)
	}
	return result
}
