package model

import (
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestUpdateCheckStatePersistsOnlySuccessfulResult(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&UpdateCheckState{}); err != nil {
		t.Fatal(err)
	}
	state := UpdateCheckState{
		ID: UpdateCheckStateID, Channel: "stable", CurrentVersion: "1.2.3",
		LatestVersion: "1.2.4", Available: true, CheckedAt: 1_800_000_000,
	}
	if err := SaveUpdateCheckState(db, state); err != nil {
		t.Fatal(err)
	}
	state.LatestVersion = state.CurrentVersion
	state.Available = false
	state.CheckedAt++
	if err := SaveUpdateCheckState(db, state); err != nil {
		t.Fatal(err)
	}
	got, err := LoadUpdateCheckState(db)
	if err != nil {
		t.Fatal(err)
	}
	if *got != state {
		t.Fatalf("persisted state = %+v, want %+v", *got, state)
	}
	if err := SaveUpdateCheckState(db, UpdateCheckState{ID: "other"}); err == nil {
		t.Fatal("invalid update result was persisted")
	}
}
