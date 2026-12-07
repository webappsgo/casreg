package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestInitializeDatabaseForStartupRejectsInvalidURL(t *testing.T) {
	cfg := &config.Config{Database: config.DatabaseConfig{URLInvalid: true}}
	_, err := initializeDatabaseForStartup(cfg)
	var databaseError startupDatabaseError
	if !errors.As(err, &databaseError) || databaseError.phase != "connection" {
		t.Fatalf("database initialization error = %v, want invalid connection error", err)
	}
}

func TestStartupDatabaseRetryConfigReloadsCorrectedURL(t *testing.T) {
	configDir := t.TempDir()
	serverConfig := filepath.Join(configDir, "server.yml")
	legacyJDBCURL := "jdbc" + ":" + "postgresql" + "://invalid/db"
	if err := os.WriteFile(serverConfig, []byte("server:\n  database:\n    url: postgres://localhost:5432/recovered\n"), 0o600); err != nil {
		t.Fatalf("write corrected database configuration: %v", err)
	}
	current := &config.Config{
		ConfigDir:   configDir,
		DatabaseDir: filepath.Join(configDir, "db"),
		Database: config.DatabaseConfig{
			URL:        legacyJDBCURL,
			URLInvalid: true,
		},
	}

	reloaded, err := startupDatabaseRetryConfig(current)
	if err != nil {
		t.Fatalf("startupDatabaseRetryConfig() error = %v", err)
	}
	if reloaded.Database.URLInvalid {
		t.Fatal("reloaded database URL is still marked invalid")
	}
	if reloaded.Database.Type != "postgres" {
		t.Fatalf("reloaded database type = %q, want postgres", reloaded.Database.Type)
	}
	if reloaded.Database.URL != "postgres://localhost:5432/recovered" {
		t.Fatalf("reloaded database URL = %q, want corrected saved URL", reloaded.Database.URL)
	}
	if current.Database.URL != legacyJDBCURL {
		t.Fatal("retry configuration mutated the active configuration before recovery")
	}
}

func TestStartupDatabaseRetryConfigDoesNotFallBackToSQLite(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatalf("write server configuration: %v", err)
	}
	current := &config.Config{
		ConfigDir: configDir,
		Database: config.DatabaseConfig{
			Type: "postgres",
			URL:  "postgres://localhost:5432/original",
		},
	}
	if _, err := startupDatabaseRetryConfig(current); err == nil {
		t.Fatal("startupDatabaseRetryConfig() accepted missing saved remote URL as SQLite fallback")
	}
}

func TestStartupDatabaseRetryConfigRejectsUnavailableConfiguration(t *testing.T) {
	if _, err := startupDatabaseRetryConfig(nil); err == nil {
		t.Fatal("nil startup configuration was accepted")
	}
	if _, err := startupDatabaseRetryConfig(&config.Config{}); err == nil {
		t.Fatal("startup configuration without a directory was accepted")
	}
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := startupDatabaseRetryConfig(&config.Config{ConfigDir: configDir}); err == nil {
		t.Fatal("malformed secret configuration was accepted for database recovery")
	}
}

func TestStartupMaintenanceListenerServesMaintenanceAndShutsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	state := &MaintenanceState{}
	state.Enter("database_connection", "Database connection is unavailable.", time.Now().UTC(), time.Second)
	cfg := &config.Config{Server: config.ServerConfig{Mode: "production", APIVersion: "v1"}}
	set, mutable, err := startStartupMaintenance(cfg, listener, state, MaintenanceMetadata{ApplicationName: "casreg"})
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.Get("http://" + listener.Addr().String() + "/api/v1/server/healthz")
	if err != nil {
		shutdownStartupSet(set)
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" {
		t.Fatalf("maintenance response status=%d headers=%v", response.StatusCode, response.Header)
	}
	mutable.Set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	updated := httptest.NewRecorder()
	mutable.ServeHTTP(updated, httptest.NewRequest(http.MethodGet, "/", nil))
	if updated.Code != http.StatusNoContent {
		t.Fatalf("switched handler status=%d", updated.Code)
	}
	mutable.Set(nil)
	missing := httptest.NewRecorder()
	mutable.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("nil replacement handler status=%d", missing.Code)
	}
	shutdownStartupSet(set)
	if err := waitForMaintenanceRestart(context.Background(), set); err != nil {
		t.Fatalf("wait for maintenance listener shutdown: %v", err)
	}
}

func TestMaintenanceMetadataUsesConfiguredBuildAndServerValues(t *testing.T) {
	cfg := &config.Config{
		Version: "1.2.3", CommitID: "abcdef012345", BuildEpoch: "1790000000",
		Application: config.ApplicationConfig{Name: "Casreg", Tagline: "Image registry", Description: "Public images"},
		Server:      config.ServerConfig{AdminPath: "control", BaseURL: "/registry", Timezone: "UTC"},
	}
	startedAt := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	metadata := maintenanceMetadata(cfg, startedAt)
	if metadata.ApplicationName != "Casreg" || metadata.Version != "1.2.3" || metadata.Commit != "abcdef012345" || metadata.AdminPath != "control" || metadata.BaseURLPrefix != "/registry" || !metadata.StartedAt.Equal(startedAt) {
		t.Fatalf("maintenance metadata=%+v", metadata)
	}
}

func TestWaitForStartupRecoveryClearsCurrentMaintenanceGeneration(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_connection", "Database connection is unavailable.", time.Now().UTC(), time.Millisecond)
	generation := state.Generation()
	set := &startupServerSet{serveErr: make(chan startupServeResult, 1)}
	cfg := &config.Config{Server: config.ServerConfig{Maintenance: config.MaintenanceConfig{SelfHealing: config.MaintenanceSelfHealingConfig{RetryInterval: time.Millisecond, MaxAttempts: 3}}}}
	attempts := 0
	retry := func(context.Context) error {
		attempts++
		if attempts < 3 {
			return errors.New("unavailable")
		}
		return nil
	}
	if err := waitForStartupRecovery(context.Background(), cfg, state, generation, set, retry); err != nil {
		t.Fatalf("waitForStartupRecovery() error = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("recovery attempts = %d, want 3", attempts)
	}
	if state.Snapshot().Active {
		t.Fatal("successful current generation remained in maintenance")
	}
}
