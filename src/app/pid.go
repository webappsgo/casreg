package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

func CheckPIDFile(pidPath string) (bool, int, error) {
	if strings.TrimSpace(pidPath) == "" {
		return false, 0, errors.New("PID file path is empty")
	}
	info, err := os.Lstat(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("inspect PID file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, 0, removeStalePIDFile(pidPath, info)
	}
	if !info.Mode().IsRegular() {
		return false, 0, fmt.Errorf("PID path %s is not a regular file", pidPath)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return false, 0, fmt.Errorf("read PID file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false, 0, removeStalePIDFile(pidPath, info)
	}
	if !isProcessRunning(pid) || !isOurProcess(pid) {
		return false, 0, removeStalePIDFile(pidPath, info)
	}
	return true, pid, nil
}

func WritePIDFile(pidPath string, systemMode bool) error {
	if strings.TrimSpace(pidPath) == "" {
		return errors.New("PID file path is empty")
	}
	running, pid, err := CheckPIDFile(pidPath)
	if err != nil {
		return err
	}
	if running {
		return fmt.Errorf("already running (pid %d)", pid)
	}
	if err := EnsurePIDFile(pidPath, systemMode); err != nil {
		return err
	}
	directory := filepath.Dir(pidPath)
	temporary, err := os.CreateTemp(directory, ".casreg-pid-*")
	if err != nil {
		return fmt.Errorf("create temporary PID file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	mode := os.FileMode(0o600)
	if systemMode {
		mode = 0o644
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set PID file permissions: %w", err)
	}
	if _, err := fmt.Fprintln(temporary, os.Getpid()); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write PID file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync PID file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close PID file: %w", err)
	}
	if err := os.Link(temporaryPath, pidPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("PID file was created concurrently; refusing to start a second server")
		}
		return fmt.Errorf("install PID file: %w", err)
	}
	return nil
}

func EnsurePIDFile(pidPath string, systemMode bool) error {
	if strings.TrimSpace(pidPath) == "" {
		return errors.New("PID file path is empty")
	}
	mode := os.FileMode(0o700)
	if systemMode {
		mode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(pidPath), mode); err != nil {
		return fmt.Errorf("create PID file directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(pidPath), mode); err != nil {
		return fmt.Errorf("set PID file directory permissions: %w", err)
	}
	return nil
}

func RemovePIDFile(pidPath string) error {
	if strings.TrimSpace(pidPath) == "" {
		return nil
	}
	info, err := os.Lstat(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect PID file before removal: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove replaced PID path %s", pidPath)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return fmt.Errorf("read PID file before removal: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid != os.Getpid() {
		return fmt.Errorf("refusing to remove PID file not owned by process %d", os.Getpid())
	}
	return removeStalePIDFile(pidPath, info)
}

func removeStalePIDFile(pidPath string, observed os.FileInfo) error {
	current, err := os.Lstat(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect stale PID file before removal: %w", err)
	}
	if !os.SameFile(observed, current) {
		return nil
	}
	if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale PID file: %w", err)
	}
	return nil
}

func usesPIDFile(cfg *config.Config) bool {
	return usesPIDFileFor(cfg, config.IsApplicationContainer(), runtime.GOOS == "windows")
}

func usesPIDFileFor(cfg *config.Config, applicationContainer, windows bool) bool {
	return cfg != nil && cfg.Server.PIDFileEnabled && cfg.PIDFile != "" && !windows && !applicationContainer
}

func executableNameMatches(name string) bool {
	name = normalizeExecutableName(name)
	if name == "" {
		return false
	}
	candidates := []string{os.Args[0]}
	if executable, err := os.Executable(); err == nil {
		candidates = append(candidates, executable)
	}
	for _, candidate := range candidates {
		if normalizeExecutableName(filepath.Base(candidate)) == name {
			return true
		}
	}
	return false
}

func normalizeExecutableName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, " (deleted)")
	return strings.TrimSuffix(strings.ToLower(name), ".exe")
}
