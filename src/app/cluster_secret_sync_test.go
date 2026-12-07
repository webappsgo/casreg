package app

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestClusterSecretSyncHelpersAreDeterministic(t *testing.T) {
	previous := map[string]string{"unchanged": "value", "changed": "old", "removed": "value"}
	current := map[string]string{"unchanged": "value", "changed": "new", "added": "value"}
	if got, want := changedClusterSecretKeys(previous, current), []string{"added", "changed", "removed"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("changed keys = %#v, want %#v", got, want)
	}
	if clusterSecretFingerprint(map[string]string{"a": "1", "b": "2"}) != clusterSecretFingerprint(map[string]string{"b": "2", "a": "1"}) {
		t.Fatal("secret fingerprint depends on map iteration order")
	}
	if equalClusterSecretValues(current, previous) || !equalClusterSecretValues(current, map[string]string{"added": "value", "changed": "new", "unchanged": "value"}) {
		t.Fatal("secret value equality returned an incorrect result")
	}
	if watcherEvents(nil) != nil || watcherErrors(nil) != nil {
		t.Fatal("nil filesystem watcher channels must remain disabled")
	}
}

func TestStartClusterSecretSyncValidatesEnabledIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := startClusterSecretSync(ctx, nil, nil); err != nil {
		t.Fatalf("nil config should skip cluster secret sync: %v", err)
	}
	if err := startClusterSecretSync(ctx, &config.Config{Scheduler: config.SchedulerConfig{ClusterMode: false}}, nil); err != nil {
		t.Fatalf("disabled cluster mode should skip cluster secret sync: %v", err)
	}
	cfg := &config.Config{Scheduler: config.SchedulerConfig{ClusterMode: true}}
	cfg.Scheduler.NodeID = "node-one"
	if err := startClusterSecretSync(ctx, cfg, testClusterSecretDatabase(t)); err == nil {
		t.Fatal("missing configuration directory should fail")
	}
	cfg.ConfigDir = t.TempDir()
	if err := startClusterSecretSync(ctx, cfg, testClusterSecretDatabase(t)); err != nil {
		t.Fatalf("missing local secrets file should initialize an empty secret set: %v", err)
	}
}

func testClusterSecretDatabase(t *testing.T) *gorm.DB {
	t.Helper()
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	underlying, err := database.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = underlying.Close() })
	database = database.Set("casreg:encryption_key", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := database.AutoMigrate(&model.AuditLog{}, &model.ClusterSecret{}, &model.ClusterSecretsMeta{}); err != nil {
		t.Fatal(err)
	}
	return database
}

func TestClusterSecretSyncPropagatesLocalAndDatabaseChanges(t *testing.T) {
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	database = database.Set("casreg:encryption_key", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := database.AutoMigrate(&model.AuditLog{}, &model.ClusterSecret{}, &model.ClusterSecretsMeta{}); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("# local\nserver:\n  mail:\n    password: initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local, err := config.ReadClusterSecretValues(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := model.SeedClusterSecrets(database, local, "node-one", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	syncer := &clusterSecretSync{configDir: directory, database: database, nodeID: "node-one"}
	if err := syncer.applyDatabaseSnapshot(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("# local\nserver:\n  mail:\n    password: hand-edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	syncer.sync()
	values, _, err := model.ReadClusterSecrets(database)
	if err != nil || values["server.mail.password"] != "hand-edited" {
		t.Fatalf("database after local edit = %#v, error = %v", values, err)
	}
	if _, err := model.WriteClusterSecret(database, "server.mail.password", "remote-change", "node-two", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	syncer.sync()
	values, err = config.ReadClusterSecretValues(directory)
	if err != nil || values["server.mail.password"] != "remote-change" {
		t.Fatalf("local file after database change = %#v, error = %v", values, err)
	}
}
