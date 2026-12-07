package model

import (
	"errors"
	"testing"
	"time"
)

func TestRotateClusterAppSecretUsesQuorumAndRetainsGraceVersion(t *testing.T) {
	db := clusterModelDB(t)
	if err := db.AutoMigrate(&AppSecret{}, &AuditLog{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	node := ClusterNode{ID: "node-primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Status: "healthy", JoinedAt: now, LastHeartbeat: &now, SystemInfo: `{}`}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&AppSecret{Name: "installation_secret", Value: "old", Version: 4, UpdatedAt: now.Add(-time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	rotated, err := RotateClusterAppSecret(db, "installation_secret", "new", node.ID, 7*24*time.Hour, now)
	if err != nil || rotated.Version != 5 || rotated.Value != "new" {
		t.Fatalf("rotation=%+v error=%v", rotated, err)
	}
	var previous, until AppSecret
	if err := db.First(&previous, "name = ?", "installation_secret_previous").Error; err != nil || previous.Value != "old" {
		t.Fatalf("previous secret=%+v error=%v", previous, err)
	}
	if err := db.First(&until, "name = ?", "installation_secret_previous_until").Error; err != nil || until.Value != now.Add(7*24*time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("previous expiry=%+v error=%v", until, err)
	}
	if err := db.Create(&ClusterNode{ID: "node-secondary", DisplayName: "Secondary", Hostname: "secondary.example.com", PublicURL: "https://secondary.example.com", Status: "offline", JoinedAt: now.Add(-time.Hour), SystemInfo: `{}`}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := RotateClusterAppSecret(db, "installation_secret", "newer", node.ID, 7*24*time.Hour, now.Add(time.Minute)); !errors.Is(err, ErrClusterRotationNoQuorum) {
		t.Fatalf("rotation without quorum error=%v", err)
	}
	version, err := ReadAppSecretVersion(db, "installation_secret")
	if err != nil || version != 5 {
		t.Fatalf("secret version after aborted rotation=%d error=%v", version, err)
	}
}

func TestRecordClusterHeartbeatMarksOldSecretDriftStaleAndRefreshRecovers(t *testing.T) {
	db := clusterModelDB(t)
	if err := db.AutoMigrate(&AppSecret{}, &AuditLog{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	node := ClusterNode{ID: "node-primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Status: "healthy", JoinedAt: now, LastHeartbeat: &now, SystemInfo: `{}`}
	if _, err := InitializeClusterPrimary(db, "Casreg", node, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if err := db.Create(&AppSecret{Name: name, Value: "current", Version: 2, UpdatedAt: now.Add(-8 * 24 * time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
	}
	lagging := ClusterHeartbeat{InstallationSecretVersion: 1, CookieSigningKeyVersion: 1, CSRFTokenSecretVersion: 1, SystemInfo: `{}`}
	if _, err := RecordClusterHeartbeat(db, node.ID, lagging, now); err != nil {
		t.Fatal(err)
	}
	var stored ClusterNode
	if err := db.First(&stored, "id = ?", node.ID).Error; err != nil || stored.Status != "stale" {
		t.Fatalf("lagging node status=%q error=%v", stored.Status, err)
	}
	lagging.InstallationSecretVersion = 2
	lagging.CookieSigningKeyVersion = 2
	lagging.CSRFTokenSecretVersion = 2
	if _, err := RecordClusterHeartbeat(db, node.ID, lagging, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&stored, "id = ?", node.ID).Error; err != nil || stored.Status != "healthy" {
		t.Fatalf("refreshed node status=%q error=%v", stored.Status, err)
	}
}
