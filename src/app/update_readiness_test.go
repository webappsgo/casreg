package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateReadinessMarkerClosesWatchdog(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	timedOut := make(chan struct{}, 1)
	watchdog, err := startUpdateReadinessWatchdog(dataDir, "1.2.3", func() { timedOut <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	if err := watchdog.markUpdateServerReady(dataDir, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(filepath.Join(updateDir, "1.2.3.ready"))
	if err != nil {
		t.Fatal(err)
	}
	if string(marker) != "1.2.3\n" {
		t.Fatalf("readiness marker = %q, want version line", marker)
	}
	select {
	case <-timedOut:
		t.Fatal("watchdog fired after readiness was recorded")
	default:
	}
}

func TestStartUpdateReadinessWatchdogRejectsUnsafeVersion(t *testing.T) {
	if _, err := startUpdateReadinessWatchdog(t.TempDir(), "../1.2.3", func() {}); err == nil {
		t.Fatal("accepted a path-like readiness version")
	}
}
