package model

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestClusterConfigFilesIncludesOnlyAreaYAMLFiles(t *testing.T) {
	configDir := t.TempDir()
	serverDropins := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(serverDropins, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.yml", "secrets.yml", "server.d/10-branding.yml", "server.d/20-pages.yaml", "server.d/notes.conf", "server.d/.hidden.yml", "server.d/folder.yml"} {
		path := filepath.Join(configDir, name)
		if name == "server.d/folder.yml" {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := clusterConfigFiles(configDir)
	want := []string{
		filepath.Join(configDir, "server.yml"),
		filepath.Join(configDir, "server.d", "10-branding.yml"),
		filepath.Join(configDir, "server.d", "20-pages.yaml"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cluster config files = %#v, want %#v", got, want)
	}
}

func TestCollectClusterConfigKeepsSharedKeysAndSkipsNodeLocalKeys(t *testing.T) {
	input := map[string]any{
		"server": map[string]any{
			"branding": map[string]any{"title": "Shared Registry"},
			"privacy":  map[string]any{"enabled": true},
			"port":     8080,
			"database": map[string]any{"type": "postgres", "password": "database-secret"},
			"cluster":  map[string]any{"node_id": "node-local"},
		},
		"other": map[string]any{"key": "not-a-server-key"},
	}
	output := make(map[string]json.RawMessage)
	collectClusterConfig(input, nil, output)
	if len(output) != 3 {
		t.Fatalf("collected %d keys: %#v", len(output), output)
	}
	for key, want := range map[string]any{
		"server.branding.title":  "Shared Registry",
		"server.privacy.enabled": true,
		"other.key":              "not-a-server-key",
	} {
		var got any
		if err := json.Unmarshal(output[key], &got); err != nil {
			t.Fatalf("decode %s: %v", key, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("collected %s = %#v, want %#v", key, got, want)
		}
	}
	for _, key := range []string{"server.port", "server.database.type", "server.database.password", "server.cluster.node_id"} {
		if _, ok := output[key]; ok {
			t.Errorf("node-local key %q was collected", key)
		}
	}
}

func TestSeedClusterConfigImportsShareableSettingsAndAssetsOnce(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	serverDropins := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(serverDropins, 0o700); err != nil {
		t.Fatal(err)
	}
	serverYAML := "server:\n  branding:\n    title: Initial Registry\n  port: 8080\n  database:\n    password: database-secret\n  cluster:\n    node_id: local-node\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(serverDropins, "10-pages.yaml"), []byte("server:\n  pages:\n    docs_enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: secret-key-material\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assetDir := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "logo.svg"), []byte("<svg>logo</svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "skip..svg"), []byte("unsafe name"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(assetDir, "directory.svg"), 0o700); err != nil {
		t.Fatal(err)
	}

	db := openClusterSeedTestDatabase(t)
	if err := SeedClusterConfig(db, configDir, dataDir, "node-one"); err != nil {
		t.Fatalf("seed shared cluster config: %v", err)
	}
	rows, version, err := ReadClusterConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string, len(rows))
	for _, row := range rows {
		values[row.Key] = row.Value
		if row.Revision != 1 || row.UpdatedBy != "node:node-one" {
			t.Errorf("seed row %q metadata = revision %d, updater %q", row.Key, row.Revision, row.UpdatedBy)
		}
	}
	if version != 1 {
		t.Fatalf("cluster config version = %d, want 1", version)
	}
	for _, key := range []string{"server.branding.title", "server.pages.docs_enabled", "assets.logo.svg"} {
		if _, ok := values[key]; !ok {
			t.Errorf("shared seed is missing %q", key)
		}
	}
	for _, key := range []string{"server.port", "server.database.password", "server.cluster.node_id", "server.security.encryption_key", "assets.skip..svg", "assets.directory.svg"} {
		if _, ok := values[key]; ok {
			t.Errorf("local, secret, or unsafe asset key %q was seeded", key)
		}
	}
	var encodedAsset string
	if err := json.Unmarshal([]byte(values["assets.logo.svg"]), &encodedAsset); err != nil {
		t.Fatalf("decode logo asset value: %v", err)
	}
	decodedAsset, err := base64.StdEncoding.DecodeString(encodedAsset)
	if err != nil || string(decodedAsset) != "<svg>logo</svg>" {
		t.Fatalf("seeded logo asset = %q, error = %v", decodedAsset, err)
	}

	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(strings.Replace(serverYAML, "Initial Registry", "Changed Registry", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "logo.svg"), []byte("changed logo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SeedClusterConfig(db, configDir, dataDir, "node-two"); err != nil {
		t.Fatalf("repeat shared cluster seed: %v", err)
	}
	secondRows, secondVersion, err := ReadClusterConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	if secondVersion != 1 || !reflect.DeepEqual(rows, secondRows) {
		t.Fatalf("repeat seed changed the snapshot: version=%d rows=%#v", secondVersion, secondRows)
	}
}

func TestSeedClusterConfigRejectsInvalidInputsAndMalformedYAML(t *testing.T) {
	db := openClusterSeedTestDatabase(t)
	if err := SeedClusterConfig(nil, t.TempDir(), t.TempDir(), "node-one"); err == nil {
		t.Fatal("nil database was accepted")
	}
	if err := SeedClusterConfig(db, "", t.TempDir(), "node-one"); err == nil {
		t.Fatal("empty config directory was accepted")
	}
	if err := SeedClusterConfig(db, t.TempDir(), t.TempDir(), "node-one"); err == nil {
		t.Fatal("missing server.yml was accepted")
	}
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SeedClusterConfig(db, configDir, t.TempDir(), "node-one"); err == nil || !strings.Contains(err.Error(), "shared configuration file is invalid") {
		t.Fatalf("malformed YAML error = %v", err)
	}
}

func openClusterSeedTestDatabase(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "cluster-seed.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}
