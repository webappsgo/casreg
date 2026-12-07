package app

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/handler"
	appmiddleware "github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"github.com/webappsgo/casreg/src/securitydata"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

const healthRefreshInterval = 30 * time.Second

var healthCheckKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

type registeredHealthCheck struct {
	key      string
	critical bool
	check    func() string
}

type healthCheckRegistry struct {
	mu     sync.RWMutex
	checks map[string]registeredHealthCheck
}

func newHealthCheckRegistry() *healthCheckRegistry {
	return &healthCheckRegistry{checks: make(map[string]registeredHealthCheck)}
}

func (registry *healthCheckRegistry) Register(key string, critical bool, check func() string) error {
	if !healthCheckKeyPattern.MatchString(key) || check == nil {
		return fmt.Errorf("invalid health check registration")
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.checks[key]; exists {
		return fmt.Errorf("health check %q is already registered", key)
	}
	registry.checks[key] = registeredHealthCheck{key: key, critical: critical, check: check}
	return nil
}

func (registry *healthCheckRegistry) Snapshot(keys []string) (map[string]string, []string, bool) {
	registry.mu.RLock()
	checks := make(map[string]registeredHealthCheck, len(keys))
	for _, key := range keys {
		if check, exists := registry.checks[key]; exists {
			checks[key] = check
		}
	}
	registry.mu.RUnlock()

	statuses := make(map[string]string, len(checks))
	order := make([]string, 0, len(checks))
	criticalFailure := false
	for _, key := range keys {
		check, exists := checks[key]
		if !exists {
			continue
		}
		status := check.check()
		if status != "ok" && status != "degraded" && status != "error" {
			status = "error"
		}
		statuses[key] = status
		order = append(order, key)
		criticalFailure = criticalFailure || check.critical && status == "error"
	}
	return statuses, order, criticalFailure
}

type healthCacheProbe interface {
	Probe(context.Context) error
	Close() error
}

type redisHealthCache struct {
	client redis.UniversalClient
	prefix string
}

type unavailableHealthCache struct{ err error }

func (cache unavailableHealthCache) Probe(context.Context) error { return cache.err }
func (unavailableHealthCache) Close() error                      { return nil }

func (cache redisHealthCache) Probe(ctx context.Context) error {
	const value = "casreg-health-probe"
	probeKey := fmt.Sprintf("%shealthz:probe:%d", cache.prefix, time.Now().UnixNano())
	if err := cache.client.Set(ctx, probeKey, value, time.Minute).Err(); err != nil {
		return err
	}
	got, err := cache.client.Get(ctx, probeKey).Result()
	_ = cache.client.Del(ctx, probeKey).Err()
	if err != nil {
		return err
	}
	if got != value {
		return fmt.Errorf("cache probe value mismatch")
	}
	return nil
}

func (cache redisHealthCache) Close() error { return cache.client.Close() }

type healthRuntime struct {
	cfg           *config.Config
	dataDir       string
	db            *gorm.DB
	scheduler     *scheduler.Scheduler
	cache         healthCacheProbe
	tor           *TorManager
	i2p           *I2PManager
	acme          *acmeRuntime
	blocklists    *securitydata.BlocklistManager
	geoip         *securitydata.GeoIPManager
	healthChecks  *healthCheckRegistry
	datasetMu     sync.RWMutex
	datasetStatus map[string]string
	maintenance   *MaintenanceState
	updateActions adminUpdateActions

	mu           sync.RWMutex
	snapshot     handler.HealthRuntimeSnapshot
	projectStats map[string]*atomic.Uint64
}

func (r *healthRuntime) ACMERuntime() *acmeRuntime { return r.acme }

func (r *healthRuntime) MaintenanceState() *MaintenanceState { return r.maintenance }

func (r *healthRuntime) BlocklistManager() *securitydata.BlocklistManager { return r.blocklists }

func (r *healthRuntime) GeoIPManager() *securitydata.GeoIPManager { return r.geoip }

func (r *healthRuntime) AdminUpdateActions() adminUpdateActions { return r.updateActions }

func newHealthRuntime(cfg *config.Config, db *gorm.DB, sched *scheduler.Scheduler) *healthRuntime {
	dataDir := ""
	if cfg != nil {
		dataDir = cfg.DataDir
		if dataDir == "" {
			dataDir = cfg.DatabaseDir
		}
	}
	configDir, logDir := "", ""
	if cfg != nil {
		configDir, logDir = cfg.ConfigDir, cfg.LogDir
	}
	torConfig := config.TorConfig{}
	if cfg != nil {
		torConfig = cfg.Server.Tor
	}
	i2pConfig := config.I2PConfig{}
	if cfg != nil {
		i2pConfig = cfg.Server.I2P
	}
	runtime := &healthRuntime{cfg: cfg, dataDir: dataDir, db: db, scheduler: sched, tor: NewTorManager(context.Background(), torConfig, configDir, dataDir, logDir), i2p: NewI2PManager(context.Background(), i2pConfig, configDir, dataDir, logDir), healthChecks: newHealthCheckRegistry(), datasetStatus: make(map[string]string), projectStats: make(map[string]*atomic.Uint64)}
	if cfg != nil && cfg.Redis.Enabled {
		if client, err := appmiddleware.NewConfiguredRedisClient(cfg); err == nil {
			runtime.cache = redisHealthCache{client: client, prefix: cfg.Redis.Prefix}
		} else {
			runtime.cache = unavailableHealthCache{err: err}
		}
	}
	runtime.snapshot = handler.HealthRuntimeSnapshot{
		Status:   "healthy",
		Cluster:  map[string]any{"enabled": false},
		Features: runtime.featureSnapshot(false),
		Checks: map[string]string{
			"database":  "error",
			"cache":     "ok",
			"disk":      "error",
			"scheduler": "error",
		},
	}
	return runtime
}

func (runtime *healthRuntime) registerProjectStats(stats *metrics.Stats) error {
	if runtime == nil || stats == nil {
		return nil
	}
	sources := []struct {
		key   string
		model any
	}{
		{key: "registries_total", model: &model.Registry{}},
		{key: "repositories_total", model: &model.Repository{}},
	}
	if runtime.cfg != nil && runtime.cfg.Support.Enabled {
		sources = append(sources, struct {
			key   string
			model any
		}{key: "support_tickets_total", model: &model.Ticket{}})
	}
	if runtime.cfg != nil && runtime.cfg.Users.Enabled {
		sources = append(sources, struct {
			key   string
			model any
		}{key: "users_total", model: &model.User{}})
		if runtime.cfg.Organizations.Enabled {
			sources = append(sources, struct {
				key   string
				model any
			}{key: "organizations_total", model: &model.Organization{}})
		}
	}
	for _, source := range sources {
		value := &atomic.Uint64{}
		if err := stats.RegisterStat(source.key, value.Load); err != nil {
			return err
		}
		runtime.projectStats[source.key] = value
	}
	return nil
}

func (runtime *healthRuntime) refreshProjectStats(ctx context.Context) error {
	if runtime == nil || runtime.db == nil {
		return nil
	}
	sources := []struct {
		key   string
		model any
	}{
		{key: "registries_total", model: &model.Registry{}},
		{key: "repositories_total", model: &model.Repository{}},
	}
	if runtime.cfg != nil && runtime.cfg.Support.Enabled {
		sources = append(sources, struct {
			key   string
			model any
		}{key: "support_tickets_total", model: &model.Ticket{}})
	}
	if runtime.cfg != nil && runtime.cfg.Users.Enabled {
		sources = append(sources, struct {
			key   string
			model any
		}{key: "users_total", model: &model.User{}})
		if runtime.cfg.Organizations.Enabled {
			sources = append(sources, struct {
				key   string
				model any
			}{key: "organizations_total", model: &model.Organization{}})
		}
	}
	for _, source := range sources {
		value, ok := runtime.projectStats[source.key]
		if !ok {
			continue
		}
		var count int64
		if err := runtime.db.WithContext(ctx).Model(source.model).Count(&count).Error; err != nil {
			return fmt.Errorf("refresh %s: %w", source.key, err)
		}
		if count < 0 {
			return fmt.Errorf("refresh %s: database returned a negative count", source.key)
		}
		value.Store(uint64(count))
	}
	return nil
}

func (runtime *healthRuntime) Scheduler() *scheduler.Scheduler {
	return runtime.scheduler
}

func (runtime *healthRuntime) StartTor(handler http.Handler) {
	if runtime.tor != nil {
		runtime.tor.Start(handler)
	}
}

func (runtime *healthRuntime) StartI2P(handler http.Handler) {
	if runtime.i2p != nil {
		runtime.i2p.Start(handler)
	}
}

func (runtime *healthRuntime) TorOnionAddress() string {
	if runtime.tor == nil {
		return ""
	}
	health := runtime.tor.Health()
	if !health.enabled || !health.running || health.status != "healthy" {
		return ""
	}
	return runtime.tor.OnionAddress()
}

func (runtime *healthRuntime) TorAdminStatus() handler.OverlayStatus {
	status := handler.OverlayStatus{State: "disabled"}
	if runtime.tor == nil {
		return status
	}
	health := runtime.tor.Health()
	status.State = health.state
	if health.enabled {
		status.Provider = "tor"
	}
	if path, err := resolveTorBinary(runtime.tor.configuration().Binary); err == nil {
		status.BinaryPath = path
	}
	runtime.tor.mu.RLock()
	service := runtime.tor.service
	runtime.tor.mu.RUnlock()
	if service != nil {
		status.Address = service.onionAddress
		status.UptimeSeconds = int64(time.Since(service.startedAt).Seconds())
	}
	return status
}

func (runtime *healthRuntime) UpdateTorConfig(_ context.Context, cfg config.TorConfig) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	if validation := config.ValidateTorConfig(&cfg); len(validation) != 0 {
		return errors.New("tor configuration is invalid")
	}
	if runtime.cfg == nil {
		return errors.New("server configuration is unavailable")
	}
	if err := config.WriteOverlayConfig(runtime.cfg.ConfigDir, "tor", cfg); err != nil {
		return fmt.Errorf("persist Tor configuration: %w", err)
	}
	if err := runtime.tor.UpdateConfig(cfg); err != nil {
		return err
	}
	runtime.cfg.Server.Tor = cfg
	return nil
}

func (runtime *healthRuntime) RestartTor(_ context.Context) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	return runtime.tor.Restart()
}

func (runtime *healthRuntime) RegenerateTorAddress(ctx context.Context) (string, error) {
	if runtime.tor == nil {
		return "", errors.New("tor manager is unavailable")
	}
	return runtime.tor.RegenerateAddress(ctx)
}

func (runtime *healthRuntime) TorVanityStatus() handler.TorVanityStatus {
	if runtime.tor == nil {
		return handler.TorVanityStatus{State: "idle", Candidates: []string{}}
	}
	status := runtime.tor.VanityStatus()
	return handler.TorVanityStatus{State: status.State, Prefix: status.Prefix, Workers: status.Workers, Attempts: status.Attempts, Rate: status.Rate, ElapsedSeconds: status.ElapsedSeconds, Candidates: status.Candidates}
}

func (runtime *healthRuntime) StartTorVanity(ctx context.Context, prefix string, workers int) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	return runtime.tor.StartVanity(ctx, prefix, workers)
}

func (runtime *healthRuntime) CancelTorVanity(context.Context) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	runtime.tor.CancelVanity()
	return nil
}

func (runtime *healthRuntime) ApplyTorVanity(ctx context.Context, address string) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	_, err := runtime.tor.ApplyVanity(ctx, address)
	return err
}

func (runtime *healthRuntime) ImportTorKeys(ctx context.Context, files map[string][]byte) error {
	if runtime.tor == nil {
		return errors.New("tor manager is unavailable")
	}
	secret, public, hostname := files["hs_ed25519_secret_key"], files["hs_ed25519_public_key"], files["hostname"]
	if archive := files["archive"]; len(archive) > 0 {
		if len(secret)+len(public)+len(hostname) != 0 {
			return errors.New("provide Tor key files or an archive, not both")
		}
		reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return errors.New("tor key archive is invalid")
		}
		contents := map[string][]byte{}
		var total uint64
		for _, entry := range reader.File {
			base := path.Base(entry.Name)
			if base != "hs_ed25519_secret_key" && base != "hs_ed25519_public_key" && base != "hostname" {
				continue
			}
			if entry.FileInfo().Mode()&os.ModeSymlink != 0 || entry.UncompressedSize64 > 1024*1024 {
				return errors.New("tor key archive contains an unsafe or oversized file")
			}
			total += entry.UncompressedSize64
			if total > 2*1024*1024 {
				return errors.New("tor key archive expands beyond the size limit")
			}
			file, err := entry.Open()
			if err != nil {
				return errors.New("tor key archive is invalid")
			}
			data, readErr := io.ReadAll(io.LimitReader(file, 1024*1024+1))
			closeErr := file.Close()
			if readErr != nil || closeErr != nil || uint64(len(data)) != entry.UncompressedSize64 || len(data) > 1024*1024 {
				return errors.New("tor key archive is invalid")
			}
			if _, duplicate := contents[base]; duplicate {
				return errors.New("tor key archive contains duplicate files")
			}
			contents[base] = data
		}
		secret, public, hostname = contents["hs_ed25519_secret_key"], contents["hs_ed25519_public_key"], contents["hostname"]
	}
	if len(secret) == 0 || (len(public) == 0) != (len(hostname) == 0) {
		return errors.New("tor key import requires a secret key and an optional public key/hostname pair")
	}
	_, err := runtime.tor.ImportKeys(ctx, secret, public, string(hostname))
	return err
}

func (runtime *healthRuntime) I2PEepsiteAddress() string {
	if runtime.i2p == nil {
		return ""
	}
	health := runtime.i2p.Health()
	if !health.enabled || !health.running || health.status != "healthy" {
		return ""
	}
	return runtime.i2p.EepsiteAddress()
}

func (runtime *healthRuntime) I2PAdminStatus() handler.OverlayStatus {
	status := handler.OverlayStatus{State: "disabled", Provider: "none"}
	if runtime.i2p == nil {
		return status
	}
	health := runtime.i2p.Health()
	status.State = health.state
	status.Provider = health.provider
	status.Address = runtime.i2p.EepsiteAddress()
	return status
}

func (runtime *healthRuntime) UpdateI2PConfig(ctx context.Context, cfg config.I2PConfig) error {
	if runtime.i2p == nil {
		return errors.New("i2p manager is unavailable")
	}
	if runtime.cfg == nil {
		return errors.New("server configuration is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if validation := config.ValidateI2PConfig(&cfg); len(validation) != 0 {
		return errors.New("i2p configuration is invalid")
	}
	if err := config.WriteOverlayConfig(runtime.cfg.ConfigDir, "i2p", cfg); err != nil {
		return fmt.Errorf("persist I2P configuration: %w", err)
	}
	if err := runtime.i2p.UpdateConfig(ctx, cfg); err != nil {
		return err
	}
	runtime.cfg.Server.I2P = cfg
	return nil
}

func (runtime *healthRuntime) ValidateI2PConfig(cfg *config.I2PConfig) []config.I2PConfigValidation {
	return config.ValidateI2PConfig(cfg)
}

func (runtime *healthRuntime) RestartI2P(ctx context.Context) error {
	if runtime.i2p == nil {
		return errors.New("i2p manager is unavailable")
	}
	return runtime.i2p.Restart(ctx)
}

func (runtime *healthRuntime) RestartI2PIfUnavailable(ctx context.Context) error {
	if runtime.i2p == nil {
		return nil
	}
	return runtime.i2p.RestartIfUnavailable(ctx)
}

func (runtime *healthRuntime) RegenerateI2PAddress(ctx context.Context) (string, error) {
	if runtime.i2p == nil {
		return "", errors.New("i2p manager is unavailable")
	}
	return runtime.i2p.RegenerateAddress(ctx)
}

func (runtime *healthRuntime) Snapshot() handler.HealthRuntimeSnapshot {
	runtime.mu.RLock()
	snapshot := cloneHealthSnapshot(runtime.snapshot)
	runtime.mu.RUnlock()
	tor := runtime.tor.Health()
	snapshot.Features["tor"] = map[string]any{"enabled": tor.enabled, "running": tor.running, "state": tor.state, "status": tor.status, "hostname": tor.hostname}
	if tor.enabled {
		snapshot.Checks["tor"] = "ok"
		if tor.status == "unavailable" {
			snapshot.Checks["tor"] = "degraded"
			if snapshot.Status == "healthy" {
				snapshot.Status = "degraded"
			}
		}
	} else {
		delete(snapshot.Checks, "tor")
	}
	i2p := runtime.i2p.Health()
	snapshot.Features["i2p"] = map[string]any{"enabled": i2p.enabled, "running": i2p.running, "state": i2p.state, "status": i2p.status, "hostname": i2p.hostname, "provider": i2p.provider}
	if i2p.enabled {
		snapshot.Checks["i2p"] = "ok"
		if i2p.status == "unavailable" {
			snapshot.Checks["i2p"] = "degraded"
			if snapshot.Status == "healthy" {
				snapshot.Status = "degraded"
			}
		}
	} else {
		delete(snapshot.Checks, "i2p")
	}
	snapshot.CheckOrder = healthCheckOrder(snapshot.Checks, snapshot.CheckOrder)
	return snapshot
}

func (runtime *healthRuntime) Close() error {
	var errs []error
	if runtime.cache != nil {
		if err := runtime.cache.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if runtime.tor != nil {
		if err := runtime.tor.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if runtime.i2p != nil {
		if err := runtime.i2p.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (runtime *healthRuntime) refresh(ctx context.Context) {
	databaseStatus := runtime.checkDatabase(ctx)
	cacheStatus, cacheFallback := runtime.checkCache(ctx)
	diskStatus := "error"
	if runtime.dataDir != "" {
		diskStatus = checkHealthDisk(runtime.dataDir)
	}
	schedulerStatus := "error"
	if runtime.scheduler != nil && runtime.scheduler.Healthy() {
		schedulerStatus = "ok"
	}
	checks := map[string]string{
		"database":  databaseStatus,
		"cache":     cacheStatus,
		"disk":      diskStatus,
		"scheduler": schedulerStatus,
	}
	datasetKeys := runtime.refreshDatasetChecks()
	datasetChecks, datasetOrder, criticalDatasetFailure := runtime.healthChecks.Snapshot(datasetKeys)
	for key, value := range datasetChecks {
		checks[key] = value
	}
	if runtime.cfg != nil {
		switch {
		case runtime.cfg.SecretsUnreadable:
			checks["configuration"] = "degraded"
		case runtime.cfg.OperatorTokenInvalid:
			checks["configuration"] = "degraded"
		case runtime.cfg.Server.LetsEncrypt.DNSCredentialsError != "":
			checks["configuration"] = "degraded"
		}
	}
	tor := runtime.tor.Health()
	if tor.enabled {
		checks["tor"] = "ok"
		if tor.status == "unavailable" {
			checks["tor"] = "degraded"
		}
	}
	i2p := runtime.i2p.Health()
	if i2p.enabled {
		checks["i2p"] = "ok"
		if i2p.status == "unavailable" {
			checks["i2p"] = "degraded"
		}
	}
	status := healthOverallStatus(checks, criticalDatasetFailure)
	runtime.mu.Lock()
	runtime.snapshot = handler.HealthRuntimeSnapshot{
		Status:     status,
		Cluster:    map[string]any{"enabled": false},
		Features:   runtime.featureSnapshot(cacheFallback),
		Checks:     checks,
		CheckOrder: healthCheckOrder(checks, append([]string{"database", "cache", "disk", "scheduler", "tor", "i2p"}, datasetOrder...)),
	}
	runtime.mu.Unlock()
}

func (runtime *healthRuntime) refreshDatasetChecks() []string {
	var databases []securitydata.GeoIPDatabase
	if runtime.geoip != nil {
		databases = runtime.geoip.Databases()
	} else {
		databases = securitydata.UnavailableGeoIPDatabases()
	}
	var sources []securitydata.BlocklistSourceState
	if runtime.blocklists != nil {
		sources = runtime.blocklists.Sources()
	}

	active := make([]string, 0, len(databases)+len(sources))
	for _, database := range databases {
		key := "geoip_" + geoIPDatabaseID(database.File)
		status := "degraded"
		if database.Status == "active" {
			status = "ok"
		}
		runtime.setDatasetCheck(key, false, status)
		active = append(active, key)
	}
	for _, source := range sources {
		if !source.Enabled {
			continue
		}
		id := blocklistHealthID(source.ID)
		key := "blocklist_" + id
		status := "degraded"
		if source.Status == "active" {
			status = "ok"
		}
		runtime.setDatasetCheck(key, false, status)
		active = append(active, key)
	}
	return active
}

func blocklistHealthID(id string) string {
	return id
}

func (runtime *healthRuntime) refreshDatasetChecksNow() {
	keys := runtime.refreshDatasetChecks()
	statuses, order, criticalFailure := runtime.healthChecks.Snapshot(keys)
	runtime.mu.Lock()
	for key := range runtime.snapshot.Checks {
		if strings.HasPrefix(key, "geoip_") || strings.HasPrefix(key, "blocklist_") {
			delete(runtime.snapshot.Checks, key)
		}
	}
	for key, value := range statuses {
		runtime.snapshot.Checks[key] = value
	}
	runtime.snapshot.Status = healthOverallStatus(runtime.snapshot.Checks, criticalFailure)
	preferred := append([]string{"database", "cache", "disk", "scheduler", "tor", "i2p"}, order...)
	runtime.snapshot.CheckOrder = healthCheckOrder(runtime.snapshot.Checks, preferred)
	runtime.mu.Unlock()
}

func healthOverallStatus(checks map[string]string, criticalFailure bool) string {
	if criticalFailure || checks["database"] == "error" || checks["disk"] == "error" {
		return "unhealthy"
	}
	for _, status := range checks {
		if status != "ok" {
			return "degraded"
		}
	}
	return "healthy"
}

func (runtime *healthRuntime) setDatasetCheck(key string, critical bool, status string) {
	if runtime.healthChecks == nil {
		runtime.healthChecks = newHealthCheckRegistry()
	}
	_ = runtime.healthChecks.Register(key, critical, func() string {
		runtime.datasetMu.RLock()
		defer runtime.datasetMu.RUnlock()
		return runtime.datasetStatus[key]
	})
	runtime.datasetMu.Lock()
	runtime.datasetStatus[key] = status
	runtime.datasetMu.Unlock()
}

func geoIPDatabaseID(file string) string {
	id := strings.TrimSuffix(path.Base(file), path.Ext(file))
	id = strings.TrimPrefix(id, "origin-")
	id = strings.TrimPrefix(id, "user-")
	id = strings.TrimPrefix(id, "dbip-")
	return strings.ReplaceAll(id, "-", "_")
}

func healthCheckOrder(checks map[string]string, preferred []string) []string {
	order := make([]string, 0, len(checks))
	seen := make(map[string]struct{}, len(checks))
	for _, key := range preferred {
		if _, exists := checks[key]; exists {
			if _, duplicate := seen[key]; !duplicate {
				order = append(order, key)
				seen[key] = struct{}{}
			}
		}
	}
	for _, key := range []string{"database", "cache", "disk", "scheduler", "tor", "i2p"} {
		if _, exists := checks[key]; exists {
			if _, duplicate := seen[key]; !duplicate {
				order = append(order, key)
				seen[key] = struct{}{}
			}
		}
	}
	return order
}

func (runtime *healthRuntime) checkDatabase(parent context.Context) string {
	if runtime.db == nil {
		return "error"
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var result int
	if err := runtime.db.WithContext(ctx).Raw("SELECT 1").Scan(&result).Error; err != nil || result != 1 {
		return "error"
	}
	return "ok"
}

func (runtime *healthRuntime) checkCache(parent context.Context) (string, bool) {
	if runtime.cache == nil {
		return "ok", false
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	if runtime.cache.Probe(ctx) != nil {
		return "error", runtime.cfg != nil && runtime.cfg.RateLimit.Enabled
	}
	return "ok", false
}

func (runtime *healthRuntime) featureSnapshot(cacheFallback bool) map[string]any {
	usersEnabled := runtime.cfg != nil && runtime.cfg.Users.Enabled
	organizationsEnabled := usersEnabled && runtime.cfg.Organizations.Enabled
	torHealth := torHealth{state: "no_provider", status: "disabled"}
	if runtime.tor != nil {
		torHealth = runtime.tor.Health()
	}
	tor := map[string]any{"enabled": torHealth.enabled, "running": torHealth.running, "state": torHealth.state, "status": torHealth.status, "hostname": torHealth.hostname}
	i2pHealth := i2pHealth{state: "disabled", status: "disabled", provider: "none"}
	if runtime.i2p != nil {
		i2pHealth = runtime.i2p.Health()
	}
	i2p := map[string]any{"enabled": i2pHealth.enabled, "running": i2pHealth.running, "state": i2pHealth.state, "status": i2pHealth.status, "hostname": i2pHealth.hostname, "provider": i2pHealth.provider}
	return map[string]any{
		"tor":           tor,
		"i2p":           i2p,
		"geoip":         "active",
		"cache":         map[string]any{"fallback": cacheFallback},
		"multi_user":    usersEnabled,
		"organizations": organizationsEnabled,
	}
}

func cloneHealthSnapshot(source handler.HealthRuntimeSnapshot) handler.HealthRuntimeSnapshot {
	copy := source
	copy.RestartReason = append([]string(nil), source.RestartReason...)
	copy.CheckOrder = append([]string(nil), source.CheckOrder...)
	copy.Cluster = cloneAnyMap(source.Cluster)
	copy.Features = cloneAnyMap(source.Features)
	copy.Checks = make(map[string]string, len(source.Checks))
	for key, value := range source.Checks {
		copy.Checks[key] = value
	}
	return copy
}

func cloneAnyMap(source map[string]any) map[string]any {
	if source == nil {
		return nil
	}
	copy := make(map[string]any, len(source))
	for key, value := range source {
		if nested, ok := value.(map[string]any); ok {
			value = cloneAnyMap(nested)
		}
		copy[key] = value
	}
	return copy
}
