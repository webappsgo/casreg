package model

import (
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func clusterModelDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateClusterNodes(db); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&AppSecret{}, &AuditLog{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestCreateAndConsumeClusterJoinToken(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	row, plaintext, err := CreateClusterJoinToken(db, "Node2.Example.com", "Second node", 17, "node1", now)
	if err != nil {
		t.Fatal(err)
	}
	if row.Hostname != "node2.example.com" || row.Label != "Second node" || row.ExpiresAt.Sub(now) != 15*time.Minute || row.TokenHash == plaintext || len(row.TokenHash) != 64 {
		t.Fatalf("unexpected join token record: %+v", row)
	}
	inspected, err := InspectClusterJoinToken(db, plaintext, "NODE2.example.com", now.Add(time.Minute))
	if err != nil || inspected.ID != row.ID {
		t.Fatalf("token inspection row=%+v error=%v", inspected, err)
	}
	consumed, err := ConsumeClusterJoinToken(db, plaintext, "node2.example.com", now.Add(time.Minute))
	if err != nil || consumed.UsedAt == nil || consumed.LockoutUntil == nil || consumed.LockoutUntil.Sub(*consumed.UsedAt) != 90*24*time.Hour {
		t.Fatalf("token consumption row=%+v error=%v", consumed, err)
	}
	if _, err := ConsumeClusterJoinToken(db, plaintext, "node2.example.com", now.Add(2*time.Minute)); !errors.Is(err, ErrInvalidClusterJoinToken) {
		t.Fatalf("consumed token replay error=%v", err)
	}
	joined := ClusterNode{ID: "node2", DisplayName: "Node Two", Hostname: "node2.example.com", PublicURL: "https://node2.example.com", Version: "1.0.0", Status: "healthy", JoinedAt: now, SystemInfo: `{}`}
	if err := CompleteClusterNodeJoin(db, row.ID, joined); err != nil {
		t.Fatal(err)
	}
	var saved ClusterJoinToken
	if err := db.First(&saved, "id = ?", row.ID).Error; err != nil || saved.UsedBy == nil || *saved.UsedBy != joined.ID {
		t.Fatalf("joined token record=%+v error=%v", saved, err)
	}
}

func TestClusterJoinTokenHostnameExpiryAndDuplicateRules(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Now().UTC()
	row, token, err := CreateClusterJoinToken(db, "joining.example.com", "", 2, "origin", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateClusterJoinToken(db, "joining.example.com", "Again", 2, "origin", now); !errors.Is(err, ErrClusterJoinTokenExists) {
		t.Fatalf("duplicate active target error=%v", err)
	}
	if _, err := InspectClusterJoinToken(db, token, "other.example.com", now); !errors.Is(err, ErrInvalidClusterJoinToken) {
		t.Fatalf("hostname mismatch error=%v", err)
	}
	if _, err := InspectClusterJoinToken(db, token, row.Hostname, row.ExpiresAt); !errors.Is(err, ErrInvalidClusterJoinToken) {
		t.Fatalf("expired token error=%v", err)
	}
	for _, hostname := range []string{"bad..example.com", "-bad.example.com", "node.example.com:443", ""} {
		if _, _, err := CreateClusterJoinToken(db, hostname, "", 2, "origin", now); err == nil {
			t.Errorf("accepted invalid hostname %q", hostname)
		}
	}
}

func TestCompleteClusterNodeJoinRejectsDuplicateAndUnconsumedToken(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Now().UTC()
	row, token, err := CreateClusterJoinToken(db, "joining.example.com", "", 2, "origin", now)
	if err != nil {
		t.Fatal(err)
	}
	node := ClusterNode{ID: "node2", DisplayName: "Joining", Hostname: "joining.example.com", PublicURL: "https://joining.example.com", Version: "1", Status: "healthy", JoinedAt: now}
	if err := CompleteClusterNodeJoin(db, row.ID, node); !errors.Is(err, ErrClusterTokenConsumed) {
		t.Fatalf("unconsumed token registration error=%v", err)
	}
	if _, err := ConsumeClusterJoinToken(db, token, node.Hostname, now); err != nil {
		t.Fatal(err)
	}
	if err := CompleteClusterNodeJoin(db, row.ID, node); err != nil {
		t.Fatal(err)
	}
	if err := CompleteClusterNodeJoin(db, row.ID, node); !errors.Is(err, ErrClusterTokenConsumed) {
		t.Fatalf("replayed registration error=%v", err)
	}
}

func TestRegisterAutomatedClusterNodeRejectsDuplicateIdentityAndHostname(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Now().UTC()
	primary := ClusterNode{ID: "primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Status: "healthy", JoinedAt: now, SystemInfo: "{}"}
	if err := RegisterAutomatedClusterNode(db, primary); err != nil {
		t.Fatal(err)
	}
	for _, duplicate := range []ClusterNode{
		{ID: "primary", DisplayName: "Other", Hostname: "other.example.com", PublicURL: "https://other.example.com"},
		{ID: "other", DisplayName: "Other", Hostname: "PRIMARY.example.com", PublicURL: "https://other.example.com"},
	} {
		if err := RegisterAutomatedClusterNode(db, duplicate); !errors.Is(err, ErrClusterNodeExists) {
			t.Errorf("duplicate node error=%v", err)
		}
	}
}

func TestClusterHeartbeatUpdatesFailureStatesAndPromotesWithoutPreemption(t *testing.T) {
	db := clusterModelDB(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	primary := ClusterNode{ID: "node-primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Status: "healthy", SystemInfo: `{}`}
	if _, err := InitializeClusterPrimary(db, "Casreg", primary, ""); err != nil {
		t.Fatal(err)
	}
	degradedAt := now.Add(-2 * time.Minute)
	offlineAt := now.Add(-6 * time.Minute)
	for _, node := range []ClusterNode{
		{ID: "node-secondary", DisplayName: "Secondary", Hostname: "secondary.example.com", PublicURL: "https://secondary.example.com", Status: "healthy", LastHeartbeat: &degradedAt, SystemInfo: `{}`},
		{ID: "node-offline", DisplayName: "Offline", Hostname: "offline.example.com", PublicURL: "https://offline.example.com", Status: "healthy", LastHeartbeat: &offlineAt, SystemInfo: `{}`},
	} {
		if err := db.Create(&node).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Model(&ClusterNode{}).Where("id = ?", primary.ID).Update("last_heartbeat", offlineAt).Error; err != nil {
		t.Fatal(err)
	}
	secondaryHeartbeat := now
	if _, err := RecordClusterHeartbeat(db, "node-secondary", ClusterHeartbeat{Version: "1.2.3", SystemInfo: `{"memory_used_bytes":1}`}, now); err != nil {
		t.Fatal(err)
	}
	primaryID, err := ClusterPrimaryNodeID(db)
	if err != nil || primaryID != "node-secondary" {
		t.Fatalf("primary after failure=%q error=%v", primaryID, err)
	}
	var degraded, offline ClusterNode
	if err := db.First(&degraded, "id = ?", "node-secondary").Error; err != nil || degraded.Status != "healthy" || degraded.LastHeartbeat == nil || !degraded.LastHeartbeat.Equal(secondaryHeartbeat) {
		t.Fatalf("secondary heartbeat=%+v error=%v", degraded, err)
	}
	if err := db.First(&offline, "id = ?", "node-offline").Error; err != nil || offline.Status != "offline" {
		t.Fatalf("offline status=%q error=%v", offline.Status, err)
	}
	if _, err := RecordClusterHeartbeat(db, primary.ID, ClusterHeartbeat{Version: "1.2.3", SystemInfo: `{}`}, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	primaryID, err = ClusterPrimaryNodeID(db)
	if err != nil || primaryID != "node-secondary" {
		t.Fatalf("returning primary preempted current primary: id=%q error=%v", primaryID, err)
	}
}

func TestPruneClusterNodesRecordsRevocationsAndPreservesPrimary(t *testing.T) {
	db := clusterModelDB(t)
	if err := db.AutoMigrate(&AuditLog{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	for _, node := range []ClusterNode{
		{ID: "node-primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Status: "healthy", LastHeartbeat: &old, JoinedAt: old, InstallationSecretVersion: 3, CookieSigningKeyVersion: 1, CSRFTokenSecretVersion: 1, SystemInfo: `{}`},
		{ID: "node-offline", DisplayName: "Offline", Hostname: "offline.example.com", PublicURL: "https://offline.example.com", Status: "offline", LastHeartbeat: &old, JoinedAt: old, InstallationSecretVersion: 3, CookieSigningKeyVersion: 1, CSRFTokenSecretVersion: 1, SystemInfo: `{}`},
		{ID: "node-active", DisplayName: "Active", Hostname: "active.example.com", PublicURL: "https://active.example.com", Status: "healthy", JoinedAt: now, SystemInfo: `{}`},
	} {
		if err := db.Create(&node).Error; err != nil {
			t.Fatal(err)
		}
	}
	removed, err := PruneClusterNodes(db, "node-primary", time.Hour, now)
	if err != nil || len(removed) != 1 || removed[0].NodeID != "node-offline" {
		t.Fatalf("pruned nodes=%+v error=%v", removed, err)
	}
	var count int64
	if err := db.Model(&ClusterNode{}).Where("id = ?", "node-primary").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("primary record count=%d error=%v", count, err)
	}
	if err := db.Model(&AppSecretRevocation{}).Where("node_id = ?", "node-offline").Count(&count).Error; err != nil || count != 3 {
		t.Fatalf("revocation count=%d error=%v", count, err)
	}
	var audit AuditLog
	if err := db.First(&audit, "description = ?", "cluster.node_pruned").Error; err != nil || audit.EntityName != "node-offline" {
		t.Fatalf("prune audit=%+v error=%v", audit, err)
	}
}
