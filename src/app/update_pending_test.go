package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestPendingServerUpdateRecordRoundTrip(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "casreg.update-pending.json")
	want := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: filepath.Join(directory, "casreg.exe"), Attempt: "1.2.4"}
	if err := writePendingServerUpdate(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := readPendingServerUpdate(path)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != want {
		t.Fatalf("pending record = %#v, want %#v", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pending record mode = %o, want 600", info.Mode().Perm())
	}
}

func TestProcessPendingServerUpdateRejectsInvalidInputsAndPendingRecords(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "casreg")
	if err := os.WriteFile(executable, []byte("current"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := processPendingServerUpdate(context.Background(), nil, executable, "", "1.2.3", http.DefaultClient, 0, "", updateLifecycleHooks{}); err == nil {
		t.Fatal("nil configuration was accepted")
	}
	if os.Geteuid() != 0 {
		_, err := processPendingServerUpdate(context.Background(), &config.Config{DataDir: filepath.Join(directory, "data")}, executable, "", "1.2.3", http.DefaultClient, 0, "", updateLifecycleHooks{})
		if err == nil || !strings.Contains(err.Error(), "requires root") {
			t.Fatalf("non-root processing error = %v, want root requirement", err)
		}
		return
	}
	pendingPath := executable + ".update-pending.json"
	if err := os.WriteFile(pendingPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := processPendingServerUpdate(context.Background(), &config.Config{DataDir: filepath.Join(directory, "data")}, executable, "", "1.2.3", http.DefaultClient, 0, "", updateLifecycleHooks{})
	if err == nil || !strings.Contains(err.Error(), "decode pending update record") {
		t.Fatalf("invalid pending record error = %v, want decode failure", err)
	}
}

func TestProcessPendingServerUpdateAttemptMarkerBranches(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pending update processing requires root")
	}
	for _, test := range []struct {
		name      string
		marker    string
		wantSkip  bool
		wantError string
	}{
		{name: "matching marker skips recovery", marker: "1.2.4", wantSkip: true},
		{name: "mismatched marker rejected", marker: "1.2.5", wantError: "does not match"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			executable := filepath.Join(directory, "casreg")
			if err := os.WriteFile(executable, []byte("temporary current binary"), 0o700); err != nil {
				t.Fatal(err)
			}
			pending := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: executable}
			if err := writePendingServerUpdate(executable+".update-pending.json", pending); err != nil {
				t.Fatal(err)
			}
			result, err := processPendingServerUpdate(context.Background(), &config.Config{DataDir: filepath.Join(directory, "data")}, executable, "", "1.2.4", http.DefaultClient, 0, test.marker, updateLifecycleHooks{})
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("processing error = %v, want substring %q", err, test.wantError)
				}
				return
			}
			if err != nil || !result.SkipRecovery || result.WatchdogVersion != "1.2.4" {
				t.Fatalf("result = %#v, error = %v; want recovery skipped with watchdog", result, err)
			}
		})
	}
}

func TestProcessPendingServerUpdateReadinessRollbackAndLifecycleFailures(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pending update processing requires root")
	}
	for _, test := range []struct {
		name        string
		recordErr   error
		notifyErr   error
		wantErr     string
		wantRestore bool
	}{
		{name: "rollback restores previous temp binary", wantErr: "restart required", wantRestore: true},
		{name: "rollback lifecycle record failure", recordErr: errors.New("audit unavailable"), wantErr: "audit unavailable"},
		{name: "rollback notification failure", notifyErr: errors.New("notification unavailable"), wantErr: "notification unavailable", wantRestore: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			executable := filepath.Join(directory, "casreg")
			previous := executable + ".previous"
			if err := os.WriteFile(executable, []byte("failed candidate"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(previous, []byte("previous version"), 0o700); err != nil {
				t.Fatal(err)
			}
			pendingPath := executable + ".update-pending.json"
			if err := writePendingServerUpdate(pendingPath, pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: executable}); err != nil {
				t.Fatal(err)
			}
			var actions []string
			hooks := updateLifecycleHooks{
				Record: func(action string, _ map[string]string) error {
					actions = append(actions, action)
					if action == "update.rollback_started" {
						return test.recordErr
					}
					return nil
				},
				Notify: func(event string, _ map[string]string) error {
					if event != "update_failed" {
						t.Errorf("notification event = %q, want update_failed", event)
					}
					return test.notifyErr
				},
			}
			_, err := processPendingServerUpdate(context.Background(), &config.Config{DataDir: filepath.Join(directory, "data")}, executable, "", "1.2.4", http.DefaultClient, 0, "", hooks)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("processing error = %v, want substring %q", err, test.wantErr)
			}
			if test.wantRestore {
				got, readErr := os.ReadFile(executable)
				if readErr != nil || string(got) != "previous version" {
					t.Fatalf("restored executable = %q, error = %v", got, readErr)
				}
				if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
					t.Fatalf("pending record remains after rollback: %v", statErr)
				}
			} else if _, statErr := os.Stat(pendingPath); statErr != nil {
				t.Fatalf("pending record missing after audit failure: %v", statErr)
			}
			if len(actions) == 0 || actions[0] != "update.rollback_started" {
				t.Fatalf("lifecycle actions = %v, want rollback_started first", actions)
			}
		})
	}
}

func TestReadPendingServerUpdateRejectsSymlinkAndLoosePermissions(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte(`{"previous_version":"1.2.3","attempted_version":"1.2.4","install_path":"/usr/bin/casreg"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingServerUpdate(link); err == nil {
		t.Fatal("accepted a symlink pending record")
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingServerUpdate(target); err == nil {
		t.Fatal("accepted a pending record with loose permissions")
	}
}

func TestReleaseVersionNewer(t *testing.T) {
	for _, test := range []struct {
		candidate, current string
		want               bool
	}{
		{"1.2.4", "1.2.3", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.2", "1.2.3", false},
		{"20260101000000-beta", "20251231000000-beta", true},
	} {
		if got := releaseVersionNewer(test.candidate, test.current); got != test.want {
			t.Errorf("releaseVersionNewer(%q, %q) = %t, want %t", test.candidate, test.current, got, test.want)
		}
	}
}
