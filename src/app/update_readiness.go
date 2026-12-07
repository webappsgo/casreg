package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func checkLocalServerReadiness(listeners []net.Listener, cfg *config.Config) error {
	if len(listeners) == 0 || cfg == nil {
		return errors.New("server listeners and configuration are required")
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var failures []string
	for _, listener := range listeners {
		if listener == nil {
			continue
		}
		endpoint := "http://" + listener.Addr().String() + "/api/" + strings.Trim(cfg.Server.APIVersion, "/") + "/server/healthz"
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		var payload struct {
			Status string `json:"status"`
		}
		decodeErr := json.NewDecoder(response.Body).Decode(&payload)
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK && decodeErr == nil && payload.Status == "healthy" {
			return nil
		}
		failures = append(failures, fmt.Sprintf("%s returned status %d and health %q", listener.Addr(), response.StatusCode, payload.Status))
	}
	return fmt.Errorf("no local listener reported healthy: %s", strings.Join(failures, "; "))
}

const updateReadinessTimeout = 60 * time.Second

var updateVersionMarkerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$`)

type updateReadinessWatchdog struct {
	mu        sync.Mutex
	deadline  time.Time
	version   string
	ready     bool
	finished  chan struct{}
	onTimeout func()
}

// startUpdateReadinessWatchdog starts the mandatory 60-second startup window
// for a newly installed candidate. onTimeout must terminate the process with
// a nonzero exit status so the supervisor or next elevated start can recover.
func startUpdateReadinessWatchdog(dataDir, version string, onTimeout func()) (*updateReadinessWatchdog, error) {
	if onTimeout == nil {
		return nil, errors.New("update readiness timeout handler is required")
	}
	if dataDir == "" {
		return nil, errors.New("update readiness data directory is required")
	}
	if !updateVersionMarkerPattern.MatchString(version) {
		return nil, errors.New("invalid update readiness version")
	}
	if err := validateReadinessMarkerDirectory(filepath.Join(dataDir, "update")); err != nil {
		return nil, err
	}
	watchdog := &updateReadinessWatchdog{
		deadline:  time.Now().Add(updateReadinessTimeout),
		version:   version,
		finished:  make(chan struct{}),
		onTimeout: onTimeout,
	}
	timer := time.NewTimer(updateReadinessTimeout)
	go func() {
		select {
		case <-watchdog.finished:
			timer.Stop()
		case <-timer.C:
			watchdog.mu.Lock()
			ready := watchdog.ready
			watchdog.mu.Unlock()
			if !ready {
				watchdog.onTimeout()
			}
		}
	}()
	return watchdog, nil
}

// markUpdateServerReady writes the versioned readiness marker only after the
// caller has bound listeners and passed the local readiness check.
func (watchdog *updateReadinessWatchdog) markUpdateServerReady(dataDir, version string) error {
	if watchdog == nil || !updateVersionMarkerPattern.MatchString(version) || watchdog.version != version {
		return errors.New("invalid update readiness state")
	}
	if dataDir == "" {
		return errors.New("update readiness data directory is required")
	}
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	if watchdog.ready {
		return nil
	}
	if time.Now().After(watchdog.deadline) {
		return errors.New("update readiness deadline expired")
	}
	directory := filepath.Join(dataDir, "update")
	if err := validateReadinessMarkerDirectory(directory); err != nil {
		return err
	}
	marker := filepath.Join(directory, version+".ready")
	temporary, err := os.CreateTemp(directory, ".ready-")
	if err != nil {
		return fmt.Errorf("create update readiness marker: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect update readiness marker: %w", err)
	}
	if _, err := fmt.Fprintf(temporary, "%s\n", version); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write update readiness marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync update readiness marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close update readiness marker: %w", err)
	}
	if time.Now().After(watchdog.deadline) {
		return errors.New("update readiness deadline expired")
	}
	if err := os.Rename(temporaryPath, marker); err != nil {
		return fmt.Errorf("publish update readiness marker: %w", err)
	}
	removeTemporary = false
	if err := syncStagedUpdateDirectory(directory); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("sync update readiness directory: %w", err)
	}
	watchdog.ready = true
	close(watchdog.finished)
	return nil
}

func validateReadinessMarkerDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect update readiness directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update readiness path must be a real directory")
	}
	return verifyUpdateTemporaryDirectory(directory)
}
