package model

import (
	"errors"
	"testing"
	"time"
)

func TestBackupArchiveRoundTripAndEncryption(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	input := []BackupArchiveFile{{Path: "server.d/privacy.yml", Data: []byte("server:\n  privacy: {}\n"), Mode: 0o600}}
	data, manifest, err := BuildBackupArchive(input, BackupArchiveManifest{AppVersion: "1.2.3", CreatedBy: "operator"}, "archive-key", now)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Encrypted || manifest.Type != "full" || len(manifest.Files) != 1 {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
	verified, err := VerifyBackupArchive(data, "archive-key", BackupArchiveLimits{MaxCompressed: 1 << 20, MaxExpanded: 1 << 20, MaxFiles: 10, MaxPathLength: 256})
	if err != nil {
		t.Fatal(err)
	}
	if string(verified.Files["server.d/privacy.yml"]) != string(input[0].Data) || !verified.Manifest.Encrypted {
		t.Fatalf("archive content did not round trip: %#v", verified)
	}
	if _, err := VerifyBackupArchive(data, "wrong-key", BackupArchiveLimits{}); !errors.Is(err, ErrBackupArchive) {
		t.Fatalf("wrong password error = %v", err)
	}
}

func TestBackupArchiveRejectsUnsafePathsAndLimits(t *testing.T) {
	for _, name := range []string{"../outside", "/absolute", "a/../../outside", "a\\b"} {
		if _, _, err := BuildBackupArchive([]BackupArchiveFile{{Path: name, Data: []byte("x")}}, BackupArchiveManifest{}, "", time.Now()); !errors.Is(err, ErrBackupArchive) {
			t.Errorf("path %q accepted: %v", name, err)
		}
	}
	data, _, err := BuildBackupArchive([]BackupArchiveFile{{Path: "one", Data: []byte("1234")}}, BackupArchiveManifest{}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackupArchive(data, "", BackupArchiveLimits{MaxExpanded: 3}); !errors.Is(err, ErrBackupArchive) {
		t.Fatalf("expanded-size limit error = %v", err)
	}
}
