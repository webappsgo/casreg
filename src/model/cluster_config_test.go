package model

import (
	"errors"
	"testing"
	"time"
)

func TestWriteClusterConfigUsesRowRevisionAndGlobalVersion(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	firstRevision, err := WriteClusterConfig(db, "server.branding.title", []byte(`"Registry"`), nil, "node:node1", now)
	if err != nil || firstRevision != 1 {
		t.Fatalf("initial config write revision=%d error=%v", firstRevision, err)
	}
	rows, version, err := ReadClusterConfig(db)
	if err != nil || version != 1 || len(rows) != 1 || rows[0].Value != `"Registry"` {
		t.Fatalf("unexpected first config snapshot: rows=%+v version=%d error=%v", rows, version, err)
	}
	updatedRevision, err := WriteClusterConfig(db, "server.branding.title", []byte(`"Casreg"`), &firstRevision, "admin", now.Add(time.Second))
	if err != nil || updatedRevision != 2 {
		t.Fatalf("updated config revision=%d error=%v", updatedRevision, err)
	}
	if _, err := WriteClusterConfig(db, "server.branding.title", []byte(`"stale"`), &firstRevision, "node:node2", now.Add(2*time.Second)); !errors.Is(err, ErrClusterConfigConflict) {
		t.Fatalf("stale write error=%v", err)
	}
	rows, version, err = ReadClusterConfig(db)
	if err != nil || version != 2 || len(rows) != 1 || rows[0].Revision != 2 || rows[0].Value != `"Casreg"` {
		t.Fatalf("stale write changed config: rows=%+v version=%d error=%v", rows, version, err)
	}
}

func TestWriteClusterConfigRejectsInvalidJSON(t *testing.T) {
	db := clusterModelDB(t)
	if _, err := WriteClusterConfig(db, "server.branding.title", []byte(`not-json`), nil, "admin", time.Now()); err == nil {
		t.Fatal("accepted a non-JSON config value")
	}
}
