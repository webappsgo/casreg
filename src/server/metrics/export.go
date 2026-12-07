package metrics

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// Exporter owns the Prometheus registry and low-cardinality server metrics.
type Exporter struct {
	registry         *prometheus.Registry
	requests         *prometheus.CounterVec
	requestLatency   *prometheus.HistogramVec
	requestSize      *prometheus.HistogramVec
	responseSize     *prometheus.HistogramVec
	active           prometheus.Gauge
	dbQueries        *prometheus.CounterVec
	dbQueryLatency   *prometheus.HistogramVec
	dbErrors         *prometheus.CounterVec
	authAttempts     *prometheus.CounterVec
	schedulerRuns    *prometheus.CounterVec
	schedulerTime    *prometheus.HistogramVec
	schedulerRunning *prometheus.GaugeVec
	schedulerLastRun *prometheus.GaugeVec
	rateLimits       *prometheus.CounterVec
	rateLimited      *prometheus.CounterVec
	cacheHits        *prometheus.CounterVec
	cacheMisses      *prometheus.CounterVec
	cacheEvictions   *prometheus.CounterVec
	cacheSize        *prometheus.GaugeVec
}

// NewExporter registers application, HTTP, database, and runtime metrics.
func NewExporter(version, commit, buildDate string, started time.Time, db *gorm.DB, configs ...*config.Config) *Exporter {
	registry := prometheus.NewRegistry()
	includeRuntime := true
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
		if cfg != nil {
			includeRuntime = cfg.Server.Metrics.IncludeRuntime
		}
	}
	exporter := &Exporter{
		registry:         registry,
		requests:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_http_requests_total", Help: "Total HTTP requests processed."}, []string{"method", "path", "status"}),
		requestLatency:   prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "casreg_http_request_duration_seconds", Help: "HTTP request latency in seconds.", Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}}, []string{"method", "path"}),
		requestSize:      prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "casreg_http_request_size_bytes", Help: "HTTP request body size in bytes.", Buckets: []float64{100, 1000, 10000, 100000, 1000000, 10000000}}, []string{"method", "path"}),
		responseSize:     prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "casreg_http_response_size_bytes", Help: "HTTP response body size in bytes.", Buckets: []float64{100, 1000, 10000, 100000, 1000000, 10000000}}, []string{"method", "path"}),
		active:           prometheus.NewGauge(prometheus.GaugeOpts{Name: "casreg_http_active_requests", Help: "Number of HTTP requests currently being processed."}),
		dbQueries:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_db_queries_total", Help: "Total database operations."}, []string{"operation", "table"}),
		dbQueryLatency:   prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "casreg_db_query_duration_seconds", Help: "Database operation latency in seconds.", Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}}, []string{"operation", "table"}),
		dbErrors:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_db_errors_total", Help: "Total database operation errors."}, []string{"operation", "error_type"}),
		authAttempts:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_auth_attempts_total", Help: "Total authentication attempts."}, []string{"method", "status"}),
		schedulerRuns:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_scheduler_tasks_total", Help: "Total scheduled task executions."}, []string{"task", "status"}),
		schedulerTime:    prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "casreg_scheduler_task_duration_seconds", Help: "Scheduled task execution duration in seconds.", Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}}, []string{"task"}),
		schedulerRunning: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "casreg_scheduler_tasks_running", Help: "Number of currently running instances of each scheduled task."}, []string{"task"}),
		schedulerLastRun: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "casreg_scheduler_last_run_timestamp", Help: "Unix timestamp of the last scheduled task execution."}, []string{"task"}),
		rateLimits:       prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_ratelimit_requests_total", Help: "Total rate-limited request decisions."}, []string{"limit", "status"}),
		rateLimited:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_ratelimit_blocked_total", Help: "Total requests blocked by rate limiting."}, []string{"limit"}),
		cacheHits:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_cache_hits_total", Help: "Total cache hits."}, []string{"cache"}),
		cacheMisses:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_cache_misses_total", Help: "Total cache misses."}, []string{"cache"}),
		cacheEvictions:   prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_cache_evictions_total", Help: "Total cache evictions."}, []string{"cache"}),
		cacheSize:        prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "casreg_cache_size", Help: "Current number of items stored in a cache."}, []string{"cache"}),
	}
	registry.MustRegister(exporter.requests, exporter.requestLatency, exporter.requestSize, exporter.responseSize, exporter.active, exporter.dbQueries, exporter.dbQueryLatency, exporter.dbErrors, exporter.authAttempts, exporter.schedulerRuns, exporter.schedulerTime, exporter.schedulerRunning, exporter.schedulerLastRun, exporter.rateLimits, exporter.rateLimited, exporter.cacheHits, exporter.cacheMisses, exporter.cacheEvictions, exporter.cacheSize)
	appInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "casreg_app_info", Help: "Application build information."}, []string{"version", "commit", "build_date", "go_version"})
	appInfo.WithLabelValues(version, commit, buildDate, runtime.Version()).Set(1)
	registry.MustRegister(appInfo)
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_app_uptime_seconds", Help: "Seconds since application start."}, func() float64 { return time.Since(started).Seconds() }))
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_app_start_timestamp", Help: "Unix timestamp when the application started."}, func() float64 { return float64(started.Unix()) }))
	if includeRuntime {
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_go_goroutines", Help: "Current number of goroutines."}, func() float64 { return float64(runtime.NumGoroutine()) }))
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_go_mem_alloc_bytes", Help: "Bytes allocated and in use on the Go heap."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.HeapAlloc)
		}))
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_go_mem_sys_bytes", Help: "Bytes obtained from the Go runtime by the system."}, func() float64 { var stats runtime.MemStats; runtime.ReadMemStats(&stats); return float64(stats.Sys) }))
		registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "casreg_go_gc_runs_total", Help: "Total number of completed Go garbage collections."}, func() float64 { var stats runtime.MemStats; runtime.ReadMemStats(&stats); return float64(stats.NumGC) }))
		registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "casreg_go_gc_pause_total_seconds", Help: "Total time spent in garbage collection pauses."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.PauseTotalNs) / float64(time.Second)
		}))
	}
	if cfg != nil && cfg.Server.Metrics.IncludeSystem && cfg.DataDir != "" {
		registerSystemMetrics(registry, cfg.DataDir)
	}
	if sqlDB, err := databaseHandle(db); err == nil {
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_db_connections_open", Help: "Number of open database connections."}, func() float64 { return float64(sqlDB.Stats().OpenConnections) }))
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_db_connections_in_use", Help: "Number of database connections currently in use."}, func() float64 { return float64(sqlDB.Stats().InUse) }))
	}
	if db != nil && db.Migrator().HasTable(&model.UserSession{}) && db.Migrator().HasTable(&model.AdminSession{}) {
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_auth_sessions_active", Help: "Number of active user and administrator sessions."}, func() float64 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, internalMetricsQueryKey{}, true)
			now := time.Now()
			var users, admins int64
			if db.WithContext(ctx).Model(&model.UserSession{}).Where("revoked_at IS NULL AND expires_at > ?", now).Count(&users).Error != nil {
				return 0
			}
			if db.WithContext(ctx).Model(&model.AdminSession{}).Where("expires_at > ?", now).Count(&admins).Error != nil {
				return 0
			}
			return float64(users + admins)
		}))
	}
	if db != nil && db.Migrator().HasTable(&model.User{}) && db.Migrator().HasTable(&model.Token{}) {
		registerBusinessMetrics(registry, db)
	}
	exporter.instrumentDatabase(db)
	return exporter
}

func registerBusinessMetrics(registry *prometheus.Registry, db *gorm.DB) {
	count := func(query func(context.Context) int64) func() float64 {
		return func() float64 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, internalMetricsQueryKey{}, true)
			return float64(query(ctx))
		}
	}
	registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_users_total", Help: "Total registered users."}, count(func(ctx context.Context) int64 {
			var value int64
			_ = db.WithContext(ctx).Model(&model.User{}).Count(&value).Error
			return value
		})),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_users_active", Help: "Users active in the last 24 hours."}, count(func(ctx context.Context) int64 {
			var value int64
			_ = db.WithContext(ctx).Model(&model.User{}).Where("last_login >= ?", time.Now().Add(-24*time.Hour)).Count(&value).Error
			return value
		})),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_api_tokens_active", Help: "Active API tokens that have not expired."}, count(func(ctx context.Context) int64 {
			var value int64
			_ = db.WithContext(ctx).Model(&model.Token{}).Where("is_active = ? AND (expires_at IS NULL OR expires_at > ?)", true, time.Now()).Count(&value).Error
			return value
		})),
	)
}

// RecordSchedulerTaskStarted updates the bounded running-task gauge.
func (e *Exporter) RecordSchedulerTaskStarted(taskID string) {
	if e == nil {
		return
	}
	e.schedulerRunning.WithLabelValues(normalizeMetricTask(taskID)).Inc()
}

// RecordSchedulerTask records a task outcome, duration, last-run time and gauge.
func (e *Exporter) RecordSchedulerTask(taskID, status string, duration time.Duration) {
	if e == nil {
		return
	}
	task := normalizeMetricTask(taskID)
	if status == "failed" {
		status = "error"
	}
	if status != "success" && status != "error" {
		status = "error"
	}
	e.schedulerRuns.WithLabelValues(task, status).Inc()
	e.schedulerTime.WithLabelValues(task).Observe(duration.Seconds())
	e.schedulerLastRun.WithLabelValues(task).Set(float64(time.Now().Unix()))
	e.schedulerRunning.WithLabelValues(task).Dec()
}

func normalizeMetricTask(taskID string) string {
	knownTasks := map[string]bool{
		"ssl_renewal": true, "geoip_update": true, "blocklist_update": true,
		"security_cleanup": true, "keyserver_retry": true, "cve_update": true,
		"update_check": true, "session_cleanup": true, "privacy_request_worker": true,
		"privacy_request_cleanup": true, "public_ip_refresh": true, "ip_block_cleanup": true,
		"token_cleanup": true, "log_rotation": true, "backup_daily": true,
		"backup_hourly": true, "healthcheck_self": true, "tor_health": true,
		"i2p_health": true, "cluster_heartbeat": true, "cleanup": true, "backup": true,
		"sync": true, "gc_sweep": true, "scan_db_update": true, "replication_sync": true,
		"simplestreams_index_rebuild": true, "spotlight_recalculation": true,
	}
	if knownTasks[taskID] {
		return taskID
	}
	return "other"
}

// RecordRateLimit records a limiter decision without retaining client identity.
func (e *Exporter) RecordRateLimit(limit, status string) {
	if e == nil {
		return
	}
	if limit != "global" && limit != "per_ip" && limit != "per_user" && limit != "per_endpoint" {
		limit = "global"
	}
	if status != "allowed" && status != "limited" {
		status = "allowed"
	}
	e.rateLimits.WithLabelValues(limit, status).Inc()
	if status == "limited" {
		e.rateLimited.WithLabelValues(limit).Inc()
	}
}

func (e *Exporter) RecordCacheHit(cache string) {
	if e != nil {
		e.cacheHits.WithLabelValues(cache).Inc()
	}
}

func (e *Exporter) RecordCacheMiss(cache string) {
	if e != nil {
		e.cacheMisses.WithLabelValues(cache).Inc()
	}
}

func (e *Exporter) RecordCacheEviction(cache string) {
	if e != nil {
		e.cacheEvictions.WithLabelValues(cache).Inc()
	}
}

func (e *Exporter) SetCacheSize(cache string, size int) {
	if e != nil && size >= 0 {
		e.cacheSize.WithLabelValues(cache).Set(float64(size))
	}
}

// RecordAuthAttempt records an authentication result with bounded labels.
func (e *Exporter) RecordAuthAttempt(method, status string) {
	if e == nil {
		return
	}
	methods := map[string]bool{"password": true, "api_token": true, "oidc": true, "ldap": true, "2fa": true}
	statuses := map[string]bool{"success": true, "failed": true, "blocked": true}
	if !methods[method] {
		method = "password"
	}
	if !statuses[status] {
		status = "failed"
	}
	e.authAttempts.WithLabelValues(method, status).Inc()
}

func (e *Exporter) instrumentDatabase(db *gorm.DB) {
	if db == nil {
		return
	}
	before := func(tx *gorm.DB) { tx.InstanceSet("casreg:metrics:started", time.Now()) }
	_ = db.Callback().Query().Before("gorm:query").Register("casreg:metrics:query:before", before)
	_ = db.Callback().Query().After("gorm:query").Register("casreg:metrics:query:after", e.databaseObserver("select"))
	_ = db.Callback().Create().Before("gorm:create").Register("casreg:metrics:create:before", before)
	_ = db.Callback().Create().After("gorm:create").Register("casreg:metrics:create:after", e.databaseObserver("insert"))
	_ = db.Callback().Update().Before("gorm:update").Register("casreg:metrics:update:before", before)
	_ = db.Callback().Update().After("gorm:update").Register("casreg:metrics:update:after", e.databaseObserver("update"))
	_ = db.Callback().Delete().Before("gorm:delete").Register("casreg:metrics:delete:before", before)
	_ = db.Callback().Delete().After("gorm:delete").Register("casreg:metrics:delete:after", e.databaseObserver("delete"))
}

func (e *Exporter) databaseObserver(operation string) func(*gorm.DB) {
	return func(tx *gorm.DB) {
		if tx.Statement.Context != nil {
			if _, internal := tx.Statement.Context.Value(internalMetricsQueryKey{}).(bool); internal {
				return
			}
		}
		startedValue, ok := tx.InstanceGet("casreg:metrics:started")
		if !ok {
			return
		}
		started, ok := startedValue.(time.Time)
		if !ok {
			return
		}
		table := normalizeMetricTable(tx.Statement.Table)
		e.dbQueries.WithLabelValues(operation, table).Inc()
		e.dbQueryLatency.WithLabelValues(operation, table).Observe(time.Since(started).Seconds())
		if tx.Error != nil {
			e.dbErrors.WithLabelValues(operation, classifyDatabaseError(tx.Error)).Inc()
		}
	}
}

type internalMetricsQueryKey struct{}

func normalizeMetricTable(table string) string {
	table = strings.ToLower(table)
	if table == "" {
		return "unknown"
	}
	for _, character := range table {
		if character < 'a' || character > 'z' {
			if character < '0' || character > '9' {
				if character != '_' {
					return "unknown"
				}
			}
		}
	}
	return table
}

func classifyDatabaseError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	case errors.Is(err, driver.ErrBadConn):
		return "connection"
	case errors.Is(err, gorm.ErrDuplicatedKey):
		return "duplicate"
	case errors.Is(err, gorm.ErrForeignKeyViolated):
		return "constraint"
	default:
		return "other"
	}
}

func databaseHandle(db *gorm.DB) (*sql.DB, error) {
	if db == nil {
		return nil, fmt.Errorf("database is unavailable")
	}
	return db.DB()
}

// Middleware records HTTP observations and excludes metrics scrapes.
func (e *Exporter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/metrics") {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		e.active.Inc()
		observer := &metricsResponseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			e.active.Dec()
			route := chi.RouteContext(r.Context())
			path := ""
			if route != nil {
				path = route.RoutePattern()
			}
			if path == "" {
				path = normalizeMetricPath(r.URL.Path)
			}
			e.requests.WithLabelValues(r.Method, path, fmt.Sprint(observer.status)).Inc()
			e.requestLatency.WithLabelValues(r.Method, path).Observe(time.Since(started).Seconds())
			e.requestSize.WithLabelValues(r.Method, path).Observe(float64(max(r.ContentLength, 0)))
			e.responseSize.WithLabelValues(r.Method, path).Observe(float64(observer.size))
		}()
		next.ServeHTTP(observer, r)
	})
}

// Handler returns the Prometheus text exposition endpoint.
func (e *Exporter) Handler() http.Handler {
	return promhttp.HandlerFor(e.registry, promhttp.HandlerOpts{EnableOpenMetrics: false})
}

func normalizeMetricPath(path string) string {
	parts := strings.Split(path, "/")
	for index, part := range parts {
		if part == "" || strings.HasPrefix(part, "{") || strings.HasPrefix(part, ":") {
			continue
		}
		if len(part) >= 16 {
			parts[index] = ":id"
		}
		if _, err := fmt.Sscan(part, new(int64)); err == nil {
			parts[index] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

type metricsResponseWriter struct {
	http.ResponseWriter
	status int
	size   int
	wrote  bool
}

func (w *metricsResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *metricsResponseWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if !w.wrote {
		w.wrote = true
	}
	w.size += n
	return n, err
}

func (w *metricsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *metricsResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
