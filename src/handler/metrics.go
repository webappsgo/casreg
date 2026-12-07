package handler

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server/metrics"
)

// MetricsHandler serves one authenticated internal monitoring service.
func MetricsHandler(cfg *config.Config, exporter *metrics.Exporter, service string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Server.Metrics.Enabled || exporter == nil {
			http.NotFound(w, r)
			return
		}
		if service != "" && service != "prometheus" && service != "grafana" && service != "loki" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Has("token") {
			writeError(w, r, http.StatusBadRequest, "INVALID_METRICS_AUTH", "Metrics credentials must use the Authorization header", nil)
			return
		}
		if !cfg.Server.Metrics.AllowUnauthenticated && !validMetricsToken(r.Header.Get("Authorization"), metricsToken(cfg, service)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="casreg metrics"`)
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "A valid metrics service bearer token is required", nil)
			return
		}
		switch service {
		case "", "prometheus":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			exporter.Handler().ServeHTTP(w, r)
		case "grafana":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(grafanaDashboard)
		case "loki":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false, "state": "disabled", "queue_depth": 0, "last_success_at": nil, "last_failure_code": nil})
		default:
			http.NotFound(w, r)
		}
	}
}

func metricsToken(cfg *config.Config, service string) string {
	switch service {
	case "", "prometheus":
		return cfg.Server.Metrics.PrometheusToken
	case "grafana":
		return cfg.Server.Metrics.GrafanaToken
	case "loki":
		return cfg.Server.Metrics.LokiToken
	default:
		return ""
	}
}

func validMetricsToken(header, expected string) bool {
	if expected == "" {
		return false
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) == 1
}

var grafanaDatasource = map[string]any{"type": "prometheus", "uid": "${datasource}"}

var grafanaDashboard = map[string]any{
	"title":         "casreg service metrics",
	"uid":           "casreg-service-metrics",
	"schemaVersion": 42,
	"timezone":      "browser",
	"refresh":       "30s",
	"templating": map[string]any{"list": []any{
		map[string]any{
			"name": "datasource", "label": "Prometheus", "type": "datasource",
			"query": "prometheus", "refresh": 1, "hide": 0,
			"current": map[string]any{"selected": true, "text": "Prometheus", "value": "Prometheus"},
			"options": []any{},
		},
	}},
	"panels": []any{
		grafanaPanel(1, "timeseries", "HTTP request rate", "requests/sec", "rate(casreg_http_requests_total[$__rate_interval])", "{{method}} {{status}}"),
		grafanaPanel(2, "timeseries", "HTTP request latency p95", "s", "histogram_quantile(0.95, sum by (le) (rate(casreg_http_request_duration_seconds_bucket[$__rate_interval])))", "p95"),
		grafanaPanel(3, "timeseries", "HTTP response status rate", "requests/sec", "sum by (status) (rate(casreg_http_requests_total[$__rate_interval]))", "{{status}}"),
		grafanaPanel(4, "gauge", "Active HTTP requests", "short", "casreg_http_active_requests", "active"),
		grafanaPanel(5, "timeseries", "HTTP request size p95", "bytes", "histogram_quantile(0.95, sum by (le) (rate(casreg_http_request_size_bytes_bucket[$__rate_interval])))", "p95"),
		grafanaPanel(6, "timeseries", "HTTP response size p95", "bytes", "histogram_quantile(0.95, sum by (le) (rate(casreg_http_response_size_bytes_bucket[$__rate_interval])))", "p95"),
		grafanaPanel(7, "timeseries", "Database operations", "ops/sec", "sum by (operation) (rate(casreg_db_queries_total[$__rate_interval]))", "{{operation}}"),
		grafanaPanel(8, "timeseries", "Database query latency p95", "s", "histogram_quantile(0.95, sum by (le, operation) (rate(casreg_db_query_duration_seconds_bucket[$__rate_interval])))", "{{operation}}"),
		grafanaPanel(9, "timeseries", "Database errors", "errors/sec", "sum by (operation, error_type) (rate(casreg_db_errors_total[$__rate_interval]))", "{{operation}} / {{error_type}}"),
		grafanaPanel(10, "timeseries", "Database connections", "short", "casreg_db_connections_open", "open"),
		grafanaPanel(11, "timeseries", "Database connections in use", "short", "casreg_db_connections_in_use", "in use"),
		grafanaPanel(12, "timeseries", "Scheduler task outcomes", "runs/sec", "sum by (task, status) (rate(casreg_scheduler_tasks_total[$__rate_interval]))", "{{task}} / {{status}}"),
		grafanaPanel(13, "timeseries", "Scheduler task duration p95", "s", "histogram_quantile(0.95, sum by (le, task) (rate(casreg_scheduler_task_duration_seconds_bucket[$__rate_interval])))", "{{task}}"),
		grafanaPanel(14, "stat", "Running scheduled tasks", "short", "sum(casreg_scheduler_tasks_running)", "running"),
		grafanaPanel(15, "timeseries", "Time since last scheduled run", "s", "time() - casreg_scheduler_last_run_timestamp", "{{task}}"),
		grafanaPanel(16, "timeseries", "Rate limit decisions", "requests/sec", "sum by (limit, status) (rate(casreg_ratelimit_requests_total[$__rate_interval]))", "{{limit}} / {{status}}"),
		grafanaPanel(17, "timeseries", "System CPU usage", "percent", "casreg_system_cpu_usage_percent", "CPU"),
		grafanaPanel(18, "timeseries", "System memory usage", "percent", "casreg_system_memory_usage_percent", "memory"),
		grafanaPanel(19, "timeseries", "System memory used", "bytes", "casreg_system_memory_used_bytes", "used"),
		grafanaPanel(20, "timeseries", "System memory total", "bytes", "casreg_system_memory_total_bytes", "total"),
		grafanaPanel(21, "timeseries", "System data disk usage", "percent", "casreg_system_disk_usage_percent", "{{path}}"),
		grafanaPanel(22, "timeseries", "System data disk used", "bytes", "casreg_system_disk_used_bytes", "{{path}}"),
		grafanaPanel(23, "timeseries", "System data disk total", "bytes", "casreg_system_disk_total_bytes", "{{path}}"),
		grafanaPanel(24, "stat", "Registered users", "short", "casreg_users_total", "users"),
		grafanaPanel(25, "stat", "Active users in the last 24 hours", "short", "casreg_users_active", "users"),
		grafanaPanel(26, "stat", "Active API tokens", "short", "casreg_api_tokens_active", "tokens"),
		grafanaPanel(27, "stat", "Active sessions", "short", "casreg_auth_sessions_active", "sessions"),
		grafanaPanel(28, "timeseries", "Authentication attempts", "attempts/sec", "sum by (method, status) (rate(casreg_auth_attempts_total[$__rate_interval]))", "{{method}} / {{status}}"),
		grafanaPanel(29, "stat", "Application uptime", "s", "casreg_app_uptime_seconds", "uptime"),
		grafanaPanel(30, "timeseries", "Go heap allocation", "bytes", "casreg_go_mem_alloc_bytes", "heap"),
		grafanaPanel(31, "timeseries", "Go goroutines", "short", "casreg_go_goroutines", "goroutines"),
		grafanaPanel(32, "stat", "Application start time", "dateTimeAsIso", "casreg_app_start_timestamp", "started"),
		grafanaPanel(33, "stat", "Application build", "short", "casreg_app_info", "{{version}} / {{commit}}"),
		grafanaPanel(34, "timeseries", "Go runtime memory from system", "bytes", "casreg_go_mem_sys_bytes", "system"),
		grafanaPanel(35, "timeseries", "Go garbage collection runs", "runs/sec", "rate(casreg_go_gc_runs_total[$__rate_interval])", "GC runs"),
		grafanaPanel(36, "timeseries", "Go garbage collection pause time", "s/sec", "rate(casreg_go_gc_pause_total_seconds[$__rate_interval])", "GC pauses"),
		grafanaPanel(37, "timeseries", "System metric collection errors", "errors/sec", "sum by (metric) (rate(casreg_system_metrics_collection_errors_total[$__rate_interval]))", "{{metric}}"),
		grafanaPanel(38, "timeseries", "Rate limited requests", "requests/sec", "sum by (limit) (rate(casreg_ratelimit_blocked_total[$__rate_interval]))", "{{limit}}"),
		grafanaPanel(39, "timeseries", "Cache hits", "operations/sec", "sum by (cache) (rate(casreg_cache_hits_total[$__rate_interval]))", "{{cache}}"),
		grafanaPanel(40, "timeseries", "Cache misses", "operations/sec", "sum by (cache) (rate(casreg_cache_misses_total[$__rate_interval]))", "{{cache}} misses"),
		grafanaPanel(41, "timeseries", "Cache evictions", "evictions/sec", "sum by (cache) (rate(casreg_cache_evictions_total[$__rate_interval]))", "{{cache}}"),
		grafanaPanel(42, "gauge", "Cache size", "short", "casreg_cache_size", "{{cache}} items"),
	},
}

func grafanaPanel(id int, panelType, title, unit, expression, legend string) map[string]any {
	return map[string]any{
		"id": id, "type": panelType, "title": title,
		"datasource":  grafanaDatasource,
		"targets":     []any{map[string]any{"expr": expression, "refId": "A", "legendFormat": legend}},
		"gridPos":     map[string]int{"x": ((id - 1) % 2) * 12, "y": ((id - 1) / 2) * 8, "w": 12, "h": 8},
		"fieldConfig": map[string]any{"defaults": map[string]any{"unit": unit, "min": 0}, "overrides": []any{}},
		"options":     map[string]any{"legend": map[string]any{"displayMode": "list", "placement": "bottom", "showLegend": panelType == "timeseries"}, "tooltip": map[string]any{"mode": "multi", "sort": "desc"}},
	}
}
