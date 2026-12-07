package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"github.com/webappsgo/casreg/src/securitydata"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

func TestOverlayAdminUpdatesPersistAndUpdateRuntimeConfig(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	torConfig := config.TorConfig{
		Binary: "/missing/tor", MaxCircuits: 32, StartupTimeout: 60,
		CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true,
		MaxStreamsPerCircuit: 100, BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80,
	}
	i2pConfig := config.I2PConfig{
		SAMAddress: "127.0.0.1:7656", VirtualPort: 80, InboundLength: 3,
		OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5,
		SignatureType: 7, BootstrapTimeout: 300,
	}
	cfg := &config.Config{ConfigDir: configDir, DataDir: t.TempDir(), LogDir: t.TempDir(), Server: config.ServerConfig{Tor: torConfig, I2P: i2pConfig}}
	runtime := newHealthRuntime(cfg, nil, nil)
	defer func() { _ = runtime.Close() }()

	torConfig.Expose = true
	if err := runtime.UpdateTorConfig(context.Background(), torConfig); err != nil {
		t.Fatalf("update Tor config: %v", err)
	}
	i2pConfig.Expose = true
	if err := runtime.UpdateI2PConfig(context.Background(), i2pConfig); err != nil {
		t.Fatalf("update I2P config: %v", err)
	}
	if !cfg.Server.Tor.Expose || !cfg.Server.I2P.Expose {
		t.Fatal("runtime configuration does not reflect saved overlay settings")
	}
	for _, name := range []string{"tor.yml", "i2p.yml"} {
		path := filepath.Join(configDir, "server.d", name)
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(contents), "expose: true") {
			t.Errorf("%s did not persist the expose setting: %s", name, contents)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s permissions = %04o, want 0600", name, info.Mode().Perm())
		}
	}
}

type healthCacheStub struct {
	err error
}

func (cache healthCacheStub) Probe(context.Context) error { return cache.err }
func (healthCacheStub) Close() error                      { return nil }

func TestHealthRuntimeRefreshesCachedCoreChecksAndFeatures(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	cfg := &config.Config{DataDir: dataDir, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true}, RateLimit: config.RateLimitConfig{Enabled: true}, Server: config.ServerConfig{Tor: config.TorConfig{Binary: "/missing/tor"}}}
	sched := scheduler.New(cfg, nil, nil)
	if err := sched.Register("health_test", "Health test", "@every 10s", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Stop()
	runtime := newHealthRuntime(cfg, db, sched)
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.refresh(context.Background())
	snapshot := runtime.Snapshot()
	for _, key := range []string{"database", "cache", "disk", "scheduler"} {
		if snapshot.Checks[key] != "ok" {
			t.Errorf("checks.%s = %q, want ok", key, snapshot.Checks[key])
		}
	}
	if snapshot.Status != "degraded" {
		t.Fatalf("status = %q, want degraded while GeoIP and blocklist datasets are unavailable", snapshot.Status)
	}
	if snapshot.Features["geoip"] != "active" || snapshot.Features["multi_user"] != true || snapshot.Features["organizations"] != true {
		t.Fatalf("unexpected configured features: %#v", snapshot.Features)
	}
	cfg.Organizations.Enabled = false
	runtime.refresh(context.Background())
	if runtime.Snapshot().Features["organizations"] != false {
		t.Fatal("organizations feature remained active while disabled in configuration")
	}
	cfg.Users.Enabled = false
	cfg.Organizations.Enabled = true
	runtime.refresh(context.Background())
	if runtime.Snapshot().Features["organizations"] != false {
		t.Fatal("organizations feature remained active while multi-user mode was disabled")
	}
	if snapshot.Features["tor"].(map[string]any)["status"] != "disabled" || snapshot.Features["i2p"].(map[string]any)["provider"] != "none" {
		t.Fatalf("optional overlay providers were not reported disabled: %#v", snapshot.Features)
	}
	snapshot.Features["cache"].(map[string]any)["fallback"] = true
	if runtime.Snapshot().Features["cache"].(map[string]any)["fallback"] != false {
		t.Fatal("health snapshot exposed mutable internal feature state")
	}
}

func TestHealthRuntimeRefreshesCachedProjectStatistics(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.Registry{}, &model.Repository{}, &model.Ticket{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true}, Support: config.SupportConfig{Enabled: true}}
	runtime := newHealthRuntime(cfg, db, nil)
	stats := metrics.NewStats()
	if err := runtime.registerProjectStats(stats); err != nil {
		t.Fatalf("register project statistics: %v", err)
	}
	user := model.User{Username: "counter-user", Email: "counter@example.test", Role: model.RoleUser}
	organization := model.Organization{Name: "counter-org", DisplayName: "Counter organization"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Ticket{UserID: user.ID, Title: "Counter ticket", Description: "Aggregate count fixture"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := runtime.refreshProjectStats(context.Background()); err != nil {
		t.Fatalf("refresh project statistics: %v", err)
	}
	snapshot := stats.Snapshot(time.Now().UTC())
	want := []metrics.ProjectStat{
		{Key: "registries_total", Value: 0},
		{Key: "repositories_total", Value: 0},
		{Key: "support_tickets_total", Value: 1},
		{Key: "users_total", Value: 1},
		{Key: "organizations_total", Value: 1},
	}
	if len(snapshot.ProjectStats) != len(want) {
		t.Fatalf("project stats = %#v, want %#v", snapshot.ProjectStats, want)
	}
	for index := range want {
		if snapshot.ProjectStats[index] != want[index] {
			t.Errorf("project stat[%d] = %#v, want %#v", index, snapshot.ProjectStats[index], want[index])
		}
	}
	if err := db.Create(&model.User{Username: "later-user", Email: "later@example.test", Role: model.RoleUser}).Error; err != nil {
		t.Fatal(err)
	}
	if got := stats.Snapshot(time.Now().UTC()).ProjectStats[3].Value; got != 1 {
		t.Fatalf("project counter changed without refresh: users_total=%d", got)
	}
	if err := runtime.refreshProjectStats(context.Background()); err != nil {
		t.Fatalf("refresh updated project statistics: %v", err)
	}
	if got := stats.Snapshot(time.Now().UTC()).ProjectStats[3].Value; got != 2 {
		t.Fatalf("refreshed users_total = %d, want 2", got)
	}
}

func TestHealthRuntimeMarksConfiguredCacheFailureDegraded(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: t.TempDir(), Redis: config.RedisConfig{Enabled: true}, RateLimit: config.RateLimitConfig{Enabled: true}, Server: config.ServerConfig{Tor: config.TorConfig{Binary: "/missing/tor"}}}
	sched := scheduler.New(cfg, nil, nil)
	if err := sched.Register("health_test", "Health test", "@every 10s", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Stop()
	runtime := newHealthRuntime(cfg, db, sched)
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.cache = healthCacheStub{err: errors.New("private backend error")}
	runtime.refresh(context.Background())
	snapshot := runtime.Snapshot()
	if snapshot.Status != "degraded" || snapshot.Checks["cache"] != "error" || snapshot.Features["cache"].(map[string]any)["fallback"] != true {
		t.Fatalf("configured cache failure was not degraded with fallback: %#v", snapshot)
	}
}

func TestHealthRuntimeReportsLegacyConfigurationConflictAsDegraded(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{DNSCredentialsError: "legacy DNS provider aliases conflict"}, Tor: config.TorConfig{Binary: "/missing/tor"}}}
	sched := scheduler.New(cfg, nil, nil)
	if err := sched.Register("health_test", "Health test", "@every 10s", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Stop()
	runtime := newHealthRuntime(cfg, db, sched)
	defer func() { _ = runtime.Close() }()
	runtime.refresh(context.Background())
	snapshot := runtime.Snapshot()
	if snapshot.Status != "degraded" || snapshot.Checks["configuration"] != "degraded" {
		t.Fatalf("configuration migration conflict was not reported as degraded: %#v", snapshot)
	}
}

func TestHealthRuntimeMarksDatabaseAndDiskFailuresUnhealthy(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{Tor: config.TorConfig{Binary: "/missing/tor"}}}
	sched := scheduler.New(cfg, nil, nil)
	if err := sched.Register("health_test", "Health test", "@every 10s", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Stop()
	runtime := newHealthRuntime(cfg, db, sched)
	runtime.refresh(context.Background())
	snapshot := runtime.Snapshot()
	if snapshot.Status != "unhealthy" || snapshot.Checks["database"] != "error" {
		t.Fatalf("database failure was not unhealthy: %#v", snapshot)
	}

	runtime.dataDir = cfg.DataDir + "/missing"
	runtime.refresh(context.Background())
	snapshot = runtime.Snapshot()
	if snapshot.Status != "unhealthy" || snapshot.Checks["disk"] != "error" {
		t.Fatalf("disk failure was not unhealthy: %#v", snapshot)
	}
}

func TestHealthRuntimeSnapshotTracksTorStateBetweenProbeRefreshes(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{Tor: config.TorConfig{Binary: "/missing/tor"}}}
	runtime := newHealthRuntime(cfg, nil, nil)
	runtime.tor.setState(torHealth{enabled: true, state: "error", status: "unavailable"})
	snapshot := runtime.Snapshot()
	if snapshot.Status != "degraded" || snapshot.Checks["tor"] != "degraded" {
		t.Fatalf("Tor state was not reported live: %#v", snapshot)
	}
	feature := snapshot.Features["tor"].(map[string]any)
	if feature["status"] != "unavailable" || feature["hostname"] != "" {
		t.Fatalf("unexpected Tor feature health: %#v", feature)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHealthRuntimeRegistersCachedDatasetChecksInStableOrder(t *testing.T) {
	dataDir := t.TempDir()
	cfg := &config.Config{DataDir: dataDir, Server: config.ServerConfig{Tor: config.TorConfig{Binary: "/missing/tor"}}}
	geoip, err := securitydata.NewGeoIPManager(dataDir, config.GeoIPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	blocklists, err := securitydata.NewBlocklistManager(dataDir, config.BlocklistsConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime := newHealthRuntime(cfg, nil, nil)
	defer func() { _ = runtime.Close() }()
	runtime.geoip, runtime.blocklists = geoip, blocklists
	geoip.SetHealthCheckRefresh(runtime.refreshDatasetChecksNow)
	blocklists.SetHealthCheckRefresh(runtime.refreshDatasetChecksNow)
	runtime.refreshDatasetChecksNow()

	snapshot := runtime.Snapshot()
	want := []string{"database", "cache", "disk", "scheduler", "geoip_asn", "geoip_country", "geoip_city_ipv4", "geoip_city_ipv6", "blocklist_firehol_level1"}
	if len(snapshot.CheckOrder) != len(want) {
		t.Fatalf("health check order = %v, want %v", snapshot.CheckOrder, want)
	}
	for index, key := range want {
		if snapshot.CheckOrder[index] != key {
			t.Errorf("health check order[%d] = %q, want %q", index, snapshot.CheckOrder[index], key)
		}
		if index >= 4 && snapshot.Checks[key] != "degraded" {
			t.Errorf("missing dataset check %q status = %q, want degraded", key, snapshot.Checks[key])
		}
	}
	if snapshot.Status != "unhealthy" {
		t.Fatalf("database failure with unavailable fail-open datasets yielded status %q, want unhealthy", snapshot.Status)
	}

	blocklists.ReplaceConfig(config.BlocklistsConfig{Enabled: false})
	snapshot = runtime.Snapshot()
	if _, exists := snapshot.Checks["blocklist_firehol_level1"]; exists {
		t.Fatal("disabled blocklists remained in health checks")
	}
}

func TestHealthCheckRegistryValidatesAndAggregatesRegisteredChecks(t *testing.T) {
	registry := newHealthCheckRegistry()
	if err := registry.Register("data_alpha", false, func() string { return "degraded" }); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("upstream_search", true, func() string { return "error" }); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("data_alpha", false, func() string { return "ok" }); err == nil {
		t.Fatal("duplicate health check registration was accepted")
	}
	if err := registry.Register("../private/path", false, func() string { return "ok" }); err == nil {
		t.Fatal("path-like health check key was accepted")
	}
	statuses, order, criticalFailure := registry.Snapshot([]string{"data_alpha", "upstream_search"})
	if statuses["data_alpha"] != "degraded" || statuses["upstream_search"] != "error" {
		t.Fatalf("registered health statuses = %#v", statuses)
	}
	if strings.Join(order, ",") != "data_alpha,upstream_search" {
		t.Fatalf("registered check order = %v", order)
	}
	if !criticalFailure {
		t.Fatal("critical dependency error was not reported")
	}
}

func TestHealthOverallStatusRecoversWhenNoncriticalDatasetRecovers(t *testing.T) {
	checks := map[string]string{
		"database":         "ok",
		"cache":            "ok",
		"disk":             "ok",
		"scheduler":        "ok",
		"blocklist_custom": "degraded",
	}
	if got := healthOverallStatus(checks, false); got != "degraded" {
		t.Fatalf("degraded dataset status = %q, want degraded", got)
	}
	checks["blocklist_custom"] = "ok"
	if got := healthOverallStatus(checks, false); got != "healthy" {
		t.Fatalf("recovered dataset status = %q, want healthy", got)
	}
	checks["database"] = "error"
	if got := healthOverallStatus(checks, false); got != "unhealthy" {
		t.Fatalf("database failure status = %q, want unhealthy", got)
	}
}

func TestBlocklistHealthIDPreservesConfiguredID(t *testing.T) {
	if got := blocklistHealthID("custom-feed"); got != "custom-feed" {
		t.Fatalf("hyphenated blocklist ID = %q", got)
	}
	if got := blocklistHealthID("custom_feed"); got != "custom_feed" {
		t.Fatalf("underscored blocklist ID = %q", got)
	}
	if blocklistHealthID("custom-feed") == blocklistHealthID("custom_feed") {
		t.Fatal("distinct blocklist IDs were changed into one health check key")
	}
	registry := newHealthCheckRegistry()
	if err := registry.Register("blocklist_"+blocklistHealthID("custom-feed"), false, func() string { return "ok" }); err != nil {
		t.Fatalf("register configured blocklist ID: %v", err)
	}
}
