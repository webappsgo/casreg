package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateLifecycleOutboxRoundTripsProtectedEvents(t *testing.T) {
	outbox := newUpdateLifecycleOutbox(filepath.Join(t.TempDir(), "data", "lifecycle.jsonl"))
	created := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	if err := outbox.append(updateLifecycleEvent{Action: "update.applied", Fields: map[string]string{"version": "1.2.3"}, CreatedAt: created}); err != nil {
		t.Fatalf("append lifecycle event: %v", err)
	}
	events, err := outbox.read()
	if err != nil {
		t.Fatalf("read lifecycle events: %v", err)
	}
	if len(events) != 1 || events[0].Action != "update.applied" || events[0].Fields["version"] != "1.2.3" || events[0].CreatedAt != created {
		t.Fatalf("lifecycle events = %#v", events)
	}
	info, err := os.Stat(outbox.path)
	if err != nil {
		t.Fatalf("stat lifecycle outbox: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("lifecycle outbox mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestUpdateLifecycleOutboxRejectsSymlinksAndInvalidEvents(t *testing.T) {
	root := t.TempDir()
	outbox := newUpdateLifecycleOutbox(filepath.Join(root, "data", "lifecycle.jsonl"))
	if err := outbox.append(updateLifecycleEvent{Action: "not-an-update", Fields: map[string]string{"reason": "bad"}}); err == nil {
		t.Fatal("invalid update action was accepted")
	}
	if err := outbox.append(updateLifecycleEvent{Action: "update.applied", Fields: map[string]string{"unapproved": "value"}}); err == nil {
		t.Fatal("unapproved update lifecycle field was accepted")
	}
	if err := os.MkdirAll(filepath.Dir(outbox.path), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, outbox.path); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := outbox.append(updateLifecycleEvent{Action: "update.applied", Fields: map[string]string{"version": "1.2.3"}}); err == nil {
		t.Fatal("symlinked lifecycle outbox was accepted")
	}
	if err := os.Remove(outbox.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Dir(outbox.path)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Dir(outbox.path)); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	if err := outbox.append(updateLifecycleEvent{Action: "update.applied", Fields: map[string]string{"version": "1.2.3"}}); err == nil {
		t.Fatal("symlinked lifecycle directory was accepted")
	}
}
