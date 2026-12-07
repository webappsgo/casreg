package model

import "testing"

func TestGetOrCreateClusterIdentityIsStable(t *testing.T) {
	db := clusterModelDB(t)
	first, err := GetOrCreateClusterIdentity(db, "Registry Production")
	if err != nil {
		t.Fatal(err)
	}
	if !validClusterID(first.ID) || first.Name != "Registry Production" {
		t.Fatalf("unexpected initial cluster identity: %+v", first)
	}
	second, err := GetOrCreateClusterIdentity(db, "Different Node Name")
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("cluster identity changed across reads: first=%+v second=%+v", first, second)
	}
	if err := MigrateClusterState(db); err != nil {
		t.Fatalf("idempotent cluster state migration failed: %v", err)
	}
}

func TestGetOrCreateClusterIdentityRejectsInvalidStoredState(t *testing.T) {
	db := clusterModelDB(t)
	if err := db.Create(&ClusterState{Key: "cluster.id", NodeID: "", Value: `"invalid"`}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := GetOrCreateClusterIdentity(db, "Production"); err == nil {
		t.Fatal("accepted an invalid stored cluster ID")
	}
}

func TestClusterAPIKeyHashStoresOnlyDigestAndCanBeRemoved(t *testing.T) {
	db := clusterModelDB(t)
	if exists, err := HasClusterAPIKeyState(db); err != nil || exists {
		t.Fatalf("cluster API key unexpectedly initialized: exists=%t error=%v", exists, err)
	}
	digest := HashToken("a test cluster secret that must never be stored")
	if err := SetClusterAPIKeyHash(db, digest); err != nil {
		t.Fatal(err)
	}
	stored, err := GetClusterAPIKeyHash(db)
	if err != nil || stored != digest {
		t.Fatalf("stored cluster API key digest=%q error=%v", stored, err)
	}
	var row ClusterState
	if err := db.Where("key = ?", clusterAPIKeyHashName).First(&row).Error; err != nil || row.Value == "a test cluster secret that must never be stored" {
		t.Fatalf("plaintext cluster API key persisted: value=%q error=%v", row.Value, err)
	}
	if err := RemoveClusterAPIKeyHash(db); err != nil {
		t.Fatal(err)
	}
	stored, err = GetClusterAPIKeyHash(db)
	if err != nil || stored != "" {
		t.Fatalf("removed cluster API key digest=%q error=%v", stored, err)
	}
	if exists, err := HasClusterAPIKeyState(db); err != nil || !exists {
		t.Fatalf("key removal did not persist its initialization marker: exists=%t error=%v", exists, err)
	}
}

func TestInitializeClusterPrimaryStoresIdentityKeyAndNode(t *testing.T) {
	db := clusterModelDB(t)
	node := ClusterNode{ID: "primary", DisplayName: "Primary", Hostname: "primary.example.com", PublicURL: "https://primary.example.com", Version: "1.2.3", Status: "healthy", SystemInfo: "{}"}
	digest := HashToken("a cluster automation secret")
	identity, err := InitializeClusterPrimary(db, "Casreg", node, digest)
	if err != nil {
		t.Fatal(err)
	}
	clusterID, exists, err := ReadClusterStateString(db, "cluster.id")
	if err != nil || !exists || clusterID != identity.ID {
		t.Fatalf("cluster id=%q exists=%t error=%v", clusterID, exists, err)
	}
	primaryID, exists, err := ReadClusterStateString(db, "cluster.primary_node_id")
	if err != nil || !exists || primaryID != node.ID {
		t.Fatalf("primary id=%q exists=%t error=%v", primaryID, exists, err)
	}
	storedDigest, err := GetClusterAPIKeyHash(db)
	if err != nil || storedDigest != digest {
		t.Fatalf("cluster key digest=%q error=%v", storedDigest, err)
	}
	var saved ClusterNode
	if err := db.First(&saved, "id = ?", node.ID).Error; err != nil || saved.PublicURL != node.PublicURL {
		t.Fatalf("primary node=%+v error=%v", saved, err)
	}
	if _, err := InitializeClusterPrimary(db, "Casreg", node, digest); err == nil {
		t.Fatalf("second primary initialization error=%v", err)
	}
}
