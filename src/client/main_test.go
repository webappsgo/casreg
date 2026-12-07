package main

import (
	"os"
	"testing"
)

func TestMainParsesBuildEpochAndRunsVersionCommand(t *testing.T) {
	originalArgs := os.Args
	originalEpoch := BuildEpoch
	originalVersion := Version
	originalCommit := CommitID
	originalSite := OfficialSite
	originalDate := BuildDate
	t.Cleanup(func() {
		os.Args = originalArgs
		BuildEpoch = originalEpoch
		Version = originalVersion
		CommitID = originalCommit
		OfficialSite = originalSite
		BuildDate = originalDate
	})
	os.Args = []string{"casreg-cli", "--version"}
	BuildEpoch = "1764547200"
	Version = "test"
	CommitID = "abc1234"
	main()
	if BuildDate != "2025-12-01T00:00:00Z" {
		t.Fatalf("parsed build date = %q", BuildDate)
	}
}
