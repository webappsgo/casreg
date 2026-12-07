package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/server/metrics"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

type healthDocument struct {
	Project         map[string]string `json:"project"`
	Status          string            `json:"status"`
	DegradedReasons []string          `json:"degraded_reasons,omitempty"`
	PendingRestart  bool              `json:"pending_restart,omitempty"`
	RestartReason   []string          `json:"restart_reason,omitempty"`
	Maintenance     any               `json:"maintenance,omitempty"`
	Version         string            `json:"version"`
	GoVersion       string            `json:"go_version"`
	Build           map[string]string `json:"build"`
	Uptime          string            `json:"uptime"`
	Mode            string            `json:"mode"`
	Timestamp       string            `json:"timestamp"`
	Cluster         map[string]any    `json:"cluster"`
	Features        map[string]any    `json:"features"`
	Checks          map[string]string `json:"checks"`
	CheckOrder      []string          `json:"-"`
	Stats           healthStats       `json:"stats"`
	Language        string            `json:"-"`
}

func (doc healthDocument) MarshalJSON() ([]byte, error) {
	project, err := marshalOrderedHealthMap(stringMapAsAny(doc.Project), []string{"name", "tagline", "description"})
	if err != nil {
		return nil, err
	}
	build, err := marshalOrderedHealthMap(stringMapAsAny(doc.Build), []string{"commit", "date"})
	if err != nil {
		return nil, err
	}
	cluster, err := marshalOrderedHealthMap(doc.Cluster, []string{"enabled", "status", "primary", "nodes", "node_count", "role"})
	if err != nil {
		return nil, err
	}
	features := make(map[string]any, len(doc.Features))
	for name, feature := range doc.Features {
		if fields, ok := feature.(map[string]any); ok {
			order := []string{"enabled", "running", "state", "status", "hostname", "provider", "fallback"}
			encoded, marshalErr := marshalOrderedHealthMap(fields, order)
			if marshalErr != nil {
				return nil, marshalErr
			}
			feature = json.RawMessage(encoded)
		}
		features[name] = feature
	}
	featuresJSON, err := marshalOrderedHealthMap(features, []string{"tor", "i2p", "geoip", "cache", "multi_user", "organizations"})
	if err != nil {
		return nil, err
	}
	checks := make(map[string]any, len(doc.Checks))
	for name, status := range doc.Checks {
		checks[name] = status
	}
	checksJSON, err := marshalOrderedHealthMap(checks, healthChecksOrder(doc.Checks, doc.CheckOrder))
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Project         json.RawMessage `json:"project"`
		Status          string          `json:"status"`
		DegradedReasons []string        `json:"degraded_reasons,omitempty"`
		PendingRestart  bool            `json:"pending_restart,omitempty"`
		RestartReason   []string        `json:"restart_reason,omitempty"`
		Maintenance     any             `json:"maintenance,omitempty"`
		Version         string          `json:"version"`
		GoVersion       string          `json:"go_version"`
		Build           json.RawMessage `json:"build"`
		Uptime          string          `json:"uptime"`
		Mode            string          `json:"mode"`
		Timestamp       string          `json:"timestamp"`
		Cluster         json.RawMessage `json:"cluster"`
		Features        json.RawMessage `json:"features"`
		Checks          json.RawMessage `json:"checks"`
		Stats           healthStats     `json:"stats"`
	}{
		Project: json.RawMessage(project), Status: doc.Status, DegradedReasons: doc.DegradedReasons, PendingRestart: doc.PendingRestart,
		RestartReason: doc.RestartReason, Maintenance: doc.Maintenance, Version: doc.Version,
		GoVersion: doc.GoVersion, Build: json.RawMessage(build), Uptime: doc.Uptime,
		Mode: doc.Mode, Timestamp: doc.Timestamp, Cluster: json.RawMessage(cluster),
		Features: json.RawMessage(featuresJSON), Checks: json.RawMessage(checksJSON), Stats: doc.Stats,
	})
}

func stringMapAsAny(values map[string]string) map[string]any {
	converted := make(map[string]any, len(values))
	for key, value := range values {
		converted[key] = value
	}
	return converted
}

func marshalOrderedHealthMap(values map[string]any, priority []string) ([]byte, error) {
	keys := make([]string, 0, len(values))
	used := make(map[string]struct{}, len(values))
	for _, key := range priority {
		if _, ok := values[key]; ok {
			keys = append(keys, key)
			used[key] = struct{}{}
		}
	}
	extra := make([]string, 0, len(values)-len(keys))
	for key := range values {
		if _, ok := used[key]; !ok {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	keys = append(keys, extra...)
	var output bytes.Buffer
	output.WriteByte('{')
	for index, key := range keys {
		if index > 0 {
			output.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		encodedValue, err := json.Marshal(values[key])
		if err != nil {
			return nil, err
		}
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

type healthStats struct {
	RequestsTotal     uint64                `json:"requests_total"`
	Requests24h       uint64                `json:"requests_24h"`
	ActiveConnections uint64                `json:"active_connections"`
	ProjectStats      []metrics.ProjectStat `json:"-"`
}

func (stats healthStats) MarshalJSON() ([]byte, error) {
	values := map[string]any{
		"requests_total":     stats.RequestsTotal,
		"requests_24h":       stats.Requests24h,
		"active_connections": stats.ActiveConnections,
	}
	ordered := []string{"requests_total", "requests_24h", "active_connections"}
	for _, stat := range stats.ProjectStats {
		values[stat.Key] = stat.Value
		ordered = append(ordered, stat.Key)
	}
	return marshalOrderedHealthMap(values, ordered)
}

// HealthRuntimeSnapshot contains public-safe state cached by the managers that
// own probes and optional features. Implementations must not perform probes in
// Snapshot; request handlers only read the most recently refreshed values.
type HealthRuntimeSnapshot struct {
	Status         string
	PendingRestart bool
	RestartReason  []string
	Maintenance    any
	Cluster        map[string]any
	Features       map[string]any
	Checks         map[string]string
	CheckOrder     []string
}

// HealthRuntimeProvider returns the most recently refreshed public health
// state. Probe execution belongs to the scheduler or the owning manager.
type HealthRuntimeProvider interface {
	Snapshot() HealthRuntimeSnapshot
}

// HealthHandler serves the public health document in HTML, text, or JSON.
func HealthHandler(version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode string, collectors ...*metrics.Stats) http.HandlerFunc {
	return healthHandler(nil, version, commit, buildDate, started, db, store, templates, mode, "casreg", "", nil, collectors...)
}

func HealthHandlerWithBranding(version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode, applicationName, tagline string, collectors ...*metrics.Stats) http.HandlerFunc {
	return healthHandler(nil, version, commit, buildDate, started, db, store, templates, mode, applicationName, tagline, nil, collectors...)
}

func HealthHandlerWithBrandingAndConfig(cfg *config.Config, version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode, applicationName, tagline string, collectors ...*metrics.Stats) http.HandlerFunc {
	return healthHandler(cfg, version, commit, buildDate, started, db, store, templates, mode, applicationName, tagline, nil, collectors...)
}

// HealthHandlerWithRuntimeProvider serves health using cached state supplied by
// the managers responsible for component probes and optional feature status.
func HealthHandlerWithRuntimeProvider(version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode, applicationName, tagline string, provider HealthRuntimeProvider, collectors ...*metrics.Stats) http.HandlerFunc {
	return healthHandler(nil, version, commit, buildDate, started, db, store, templates, mode, applicationName, tagline, provider, collectors...)
}

func HealthHandlerWithRuntimeProviderAndConfig(cfg *config.Config, version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode, applicationName, tagline string, provider HealthRuntimeProvider, collectors ...*metrics.Stats) http.HandlerFunc {
	return healthHandler(cfg, version, commit, buildDate, started, db, store, templates, mode, applicationName, tagline, provider, collectors...)
}

func healthHandler(cfg *config.Config, version, commit, buildDate string, started time.Time, db *gorm.DB, store storage.Storage, templates fs.FS, mode, applicationName, tagline string, provider HealthRuntimeProvider, collectors ...*metrics.Stats) http.HandlerFunc {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if applicationName == "" {
		applicationName = "casreg"
	}
	page, templateErr := parsePublicPageTemplate(templates, "server/template/page/healthz.tmpl")
	var stats *metrics.Stats
	if len(collectors) > 0 {
		stats = collectors[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		status := http.StatusOK
		databaseStatus := "ok"
		if db == nil {
			databaseStatus = "error"
			status = http.StatusServiceUnavailable
		} else if provider == nil {
			sqlDB, err := db.DB()
			if err != nil || sqlDB.PingContext(r.Context()) != nil {
				databaseStatus = "error"
				status = http.StatusServiceUnavailable
			}
		}
		storageStatus := "ok"
		if store == nil {
			storageStatus = "error"
			status = http.StatusServiceUnavailable
		}
		state := "healthy"
		if status != http.StatusOK {
			state = "unhealthy"
		}
		if mode == "" {
			mode = "production"
		}
		now := time.Now().UTC().Truncate(time.Second)
		counts := stats.Snapshot(now)
		doc := healthDocument{
			Project:   map[string]string{"name": applicationName, "tagline": tagline, "description": "Self-hosted OCI and Incus image registry"},
			Status:    state,
			Version:   version,
			GoVersion: runtime.Version(),
			Build:     map[string]string{"commit": commit, "date": buildDate},
			Uptime:    compactUptime(time.Since(started)),
			Mode:      mode,
			Timestamp: now.Format(time.RFC3339),
			Cluster:   map[string]any{"enabled": false},
			Features: map[string]any{
				"tor":           map[string]any{"enabled": false, "running": false, "state": "disabled", "status": "disabled", "hostname": ""},
				"i2p":           map[string]any{"enabled": false, "running": false, "state": "disabled", "status": "disabled", "hostname": "", "provider": "none"},
				"geoip":         "active",
				"cache":         map[string]any{"fallback": false},
				"multi_user":    false,
				"organizations": false,
			},
			Checks:     map[string]string{"database": databaseStatus, "cache": "ok", "disk": storageStatus, "scheduler": "ok"},
			CheckOrder: []string{"database", "cache", "disk", "scheduler"},
			Stats: healthStats{
				RequestsTotal:     counts.RequestsTotal,
				Requests24h:       counts.Requests24h,
				ActiveConnections: counts.ActiveConnections,
				ProjectStats:      counts.ProjectStats,
			},
			Language: accountLanguage(cfg, r),
		}
		if cfg.OperatorTokenInvalid {
			doc.DegradedReasons = append(doc.DegradedReasons, "server_token_invalid")
		}
		if cfg.SecretsUnreadable {
			doc.DegradedReasons = append(doc.DegradedReasons, "secrets_unreadable")
		}
		if provider != nil {
			cached := provider.Snapshot()
			doc.PendingRestart = cached.PendingRestart
			if cached.PendingRestart {
				doc.RestartReason = append([]string(nil), cached.RestartReason...)
			}
			if cached.Status == "maintenance" {
				doc.Maintenance = cached.Maintenance
			}
			if cached.Cluster != nil {
				doc.Cluster = cached.Cluster
			}
			if cached.Features != nil {
				for key, value := range cached.Features {
					doc.Features[key] = value
				}
			}
			if cached.Checks != nil {
				for key, value := range cached.Checks {
					doc.Checks[key] = value
				}
			}
			doc.CheckOrder = healthChecksOrder(doc.Checks, cached.CheckOrder)
			switch cached.Status {
			case "degraded":
				if status == http.StatusOK {
					state = "degraded"
				}
			case "maintenance", "shutting_down", "unhealthy":
				state = cached.Status
				status = http.StatusServiceUnavailable
			case "restart_required":
				if status == http.StatusOK {
					state = "restart_required"
				}
			}
			doc.Status = state
		}
		if len(doc.DegradedReasons) > 0 && doc.Status != "maintenance" && doc.Status != "unhealthy" && doc.Status != "shutting_down" {
			doc.Status = "degraded"
		}
		if cfg == nil || !cfg.Server.Tor.Expose {
			if feature, ok := doc.Features["tor"].(map[string]any); ok {
				publicFeature := make(map[string]any, len(feature))
				for key, value := range feature {
					publicFeature[key] = value
				}
				publicFeature["hostname"] = ""
				doc.Features["tor"] = publicFeature
			}
		}
		if cfg == nil || !cfg.Server.I2P.Expose {
			if feature, ok := doc.Features["i2p"].(map[string]any); ok {
				publicFeature := make(map[string]any, len(feature))
				for key, value := range feature {
					publicFeature[key] = value
				}
				publicFeature["hostname"] = ""
				doc.Features["i2p"] = publicFeature
			}
		}

		accept := strings.ToLower(r.Header.Get("Accept"))
		userAgent := strings.ToLower(r.UserAgent())
		textFile := strings.HasSuffix(r.URL.Path, ".txt")
		forceText := strings.Contains(accept, "text/plain")
		forceJSON := strings.Contains(accept, "application/json")
		forceHTML := strings.Contains(accept, "text/html")
		httpTool := userAgent != "" && (strings.Contains(userAgent, "curl") || strings.Contains(userAgent, "wget") || strings.Contains(userAgent, "httpie"))
		apiRoute := strings.HasPrefix(r.URL.Path, "/api/")
		if apiRoute {
			if textFile || forceText && !forceJSON || httpTool && !forceJSON {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(status)
				if r.Method != http.MethodHead {
					writeAPIHealthText(w, doc)
				}
				return
			}
			writeJSON(w, r, status, doc)
			return
		}
		if forceJSON {
			writeJSON(w, r, status, doc)
			return
		}
		if forceText || (!forceHTML && httpTool) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(status)
			if r.Method != http.MethodHead {
				timezone := displayTimezone(cfg, "")
				formattedNow := formatTimeForRequest(r, now, doc.Language, timezone, middleware.IsTorRequest(r), cfg.Server.Timezone)
				formattedBuild := doc.Build["date"]
				if buildTime, err := time.Parse(time.RFC3339, formattedBuild); err == nil {
					formattedBuild = formatTimeForRequest(r, buildTime, doc.Language, timezone, middleware.IsTorRequest(r), cfg.Server.Timezone)
				}
				writeFrontendHealthText(w, doc, formattedNow, formattedBuild)
			}
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			return
		}
		if templateErr != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to render service status", nil)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method != http.MethodHead {
			view := publicShellTemplateData(doc, cfg, r, "Service status", doc.Project["description"])
			view["ApplicationName"] = applicationName
			view["Tagline"] = tagline
			view["BuildDisplayDate"] = doc.Build["date"]
			if buildTime, err := time.Parse(time.RFC3339, doc.Build["date"]); err == nil {
				view["BuildDisplayDate"] = formatTimeForRequest(r, buildTime, doc.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			}
			view["DisplayTimestamp"] = formatTimeForRequest(r, now, doc.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			view["Mode"] = "health"
			var output bytes.Buffer
			if err := executePageTemplate(&output, page, view); err != nil {
				http.Error(w, "Health page is unavailable", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(status)
			_, _ = output.WriteTo(w)
			return
		}
		w.WriteHeader(status)
	}
}

func writeAPIHealthText(w http.ResponseWriter, doc healthDocument) {
	_, _ = fmt.Fprintf(w, "project.name: %s\nproject.tagline: %s\nproject.description: %s\n", doc.Project["name"], doc.Project["tagline"], doc.Project["description"])
	_, _ = fmt.Fprintf(w, "status: %s\n", doc.Status)
	if len(doc.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(doc.DegradedReasons, ", "))
	}
	_, _ = fmt.Fprintf(w, "version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\n", doc.Version, doc.GoVersion, doc.Build["commit"], doc.Build["date"])
	_, _ = fmt.Fprintf(w, "uptime: %s\nmode: %s\ntimestamp: %s\n", doc.Uptime, doc.Mode, doc.Timestamp)
	_, _ = fmt.Fprintf(w, "cluster.enabled: %t\n", doc.Cluster["enabled"])
	if feature, ok := doc.Features["tor"].(map[string]any); ok {
		_, _ = fmt.Fprintf(w, "features.tor: %s", feature["status"])
		if hostname, ok := feature["hostname"].(string); ok && hostname != "" {
			_, _ = fmt.Fprintf(w, " %s", hostname)
		}
		_, _ = fmt.Fprintln(w)
	}
	if feature, ok := doc.Features["i2p"].(map[string]any); ok {
		_, _ = fmt.Fprintf(w, "features.i2p: %s\n", feature["status"])
	}
	_, _ = fmt.Fprintf(w, "features.geoip: %s\nfeatures.multi_user: %t\nfeatures.organizations: %t\n", boolStatus(doc.Features["geoip"]), doc.Features["multi_user"] == true, doc.Features["organizations"] == true)
	for _, key := range healthChecksOrder(doc.Checks, doc.CheckOrder) {
		_, _ = fmt.Fprintf(w, "checks.%s: %s\n", key, doc.Checks[key])
	}
	_, _ = fmt.Fprintf(w, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", doc.Stats.RequestsTotal, doc.Stats.Requests24h, doc.Stats.ActiveConnections)
	for _, stat := range doc.Stats.ProjectStats {
		_, _ = fmt.Fprintf(w, "stats.%s: %d\n", stat.Key, stat.Value)
	}
}

func writeFrontendHealthText(w http.ResponseWriter, doc healthDocument, formattedNow, formattedBuild string) {
	_, _ = fmt.Fprintf(w, "%s\n%s\n\nStatus\n  %s\n", doc.Project["name"], doc.Project["description"], doc.Status)
	if len(doc.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "  degraded_reasons: %s\n", strings.Join(doc.DegradedReasons, ", "))
	}
	_, _ = fmt.Fprintf(w, "\nVersion\n  %s\n  Commit: %s\n  Built: %s\n\nRuntime\n  Go: %s\n  Mode: %s\n  Uptime: %s\n  Updated: %s\n\nCluster\n  Disabled\n\nChecks\n", doc.Version, doc.Build["commit"], formattedBuild, doc.GoVersion, doc.Mode, humanDuration(parseCompactUptime(doc.Uptime)), formattedNow)
	for _, key := range healthChecksOrder(doc.Checks, doc.CheckOrder) {
		if value, ok := doc.Checks[key]; ok {
			_, _ = fmt.Fprintf(w, "  %-24s %s\n", healthCheckLabel(doc.Language, key), value)
		}
	}
	_, _ = fmt.Fprintf(w, "\n%s\n  %s: %s\n  %s: %s\n  %s: %s\n", i18n.Translate(doc.Language, "health.stat.heading"),
		i18n.Translate(doc.Language, "health.stat.requests_total"), formatCount(doc.Stats.RequestsTotal),
		i18n.Translate(doc.Language, "health.stat.requests_24h"), formatCount(doc.Stats.Requests24h),
		i18n.Translate(doc.Language, "health.stat.active_connections"), formatCount(doc.Stats.ActiveConnections))
	for _, stat := range doc.Stats.ProjectStats {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", healthStatLabel(doc.Language, stat.Key), formatCount(stat.Value))
	}
}

func healthChecksOrder(checks map[string]string, preferred []string) []string {
	order := make([]string, 0, len(checks))
	seen := make(map[string]struct{}, len(checks))
	for _, key := range append([]string{"database", "cache", "disk", "scheduler", "tor", "i2p"}, preferred...) {
		if _, exists := checks[key]; !exists {
			continue
		}
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		order = append(order, key)
	}
	extra := make([]string, 0, len(checks)-len(order))
	for key := range checks {
		if _, exists := seen[key]; !exists {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	return append(order, extra...)
}

func healthCheckLabel(language, key string) string {
	messageKey := "health.check." + key
	label := i18n.Translate(language, messageKey)
	if label == messageKey {
		return i18n.TranslateFormat(language, "health.check.unknown", map[string]string{"key": key})
	}
	return label
}

func displayTimezone(cfg *config.Config, preferred string) string {
	if preferred = strings.TrimSpace(preferred); preferred != "" {
		if _, err := time.LoadLocation(preferred); err == nil {
			return preferred
		}
	}
	if cfg != nil {
		return cfg.Server.Timezone
	}
	return ""
}

func healthStatLabel(language, key string) string {
	messageKey := "health.stat." + key
	label := i18n.Translate(language, messageKey)
	if label == messageKey {
		return i18n.TranslateFormat(language, "health.stat.unknown", map[string]string{"key": key})
	}
	return label
}

func boolStatus(value any) string {
	if value == true || value == "active" {
		return "active"
	}
	return "disabled"
}

func parseCompactUptime(value string) time.Duration {
	var duration time.Duration
	for _, part := range strings.Fields(value) {
		unit := part[len(part)-1:]
		amount, err := strconv.Atoi(strings.TrimSuffix(part, unit))
		if err != nil || amount < 0 {
			continue
		}
		switch unit {
		case "d":
			duration += time.Duration(amount) * 24 * time.Hour
		case "h":
			duration += time.Duration(amount) * time.Hour
		case "m":
			duration += time.Duration(amount) * time.Minute
		case "s":
			duration += time.Duration(amount) * time.Second
		}
	}
	return duration
}

func humanDuration(duration time.Duration) string {
	if duration < time.Minute {
		return fmt.Sprintf("%d seconds", int(duration.Seconds()))
	}
	minutes := int(duration.Minutes())
	days, hours := minutes/(24*60), minutes/60%24
	minutes %= 60
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d days", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d hours", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%d minutes", minutes))
	}
	return strings.Join(parts, " ")
}

func formatCount(value uint64) string {
	text := fmt.Sprintf("%d", value)
	for index := len(text) - 3; index > 0; index -= 3 {
		text = text[:index] + "," + text[index:]
	}
	return text
}

// StaticHandler serves embedded first-party assets without directory listings.
func StaticHandler(assets fs.FS) http.Handler {
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assetPath := strings.TrimPrefix(r.URL.Path, "/")
		if !fs.ValidPath(assetPath) {
			http.NotFound(w, r)
			return
		}
		info, err := fs.Stat(assets, assetPath)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		stamp := server.AssetStamp()
		etagHash := sha256.Sum256([]byte(assetPath))
		etag := `"` + stamp + `-` + hex.EncodeToString(etagHash[:8]) + `"`
		w.Header().Set("ETag", etag)
		if r.URL.Query().Get("v") == stamp {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		http.FileServer(http.FS(assets)).ServeHTTP(w, r)
	}))
}

func compactUptime(uptime time.Duration) string {
	if uptime < time.Minute {
		return fmt.Sprintf("%ds", int(uptime.Seconds()))
	}
	minutes := int(uptime.Minutes())
	days := minutes / (24 * 60)
	hours := (minutes % (24 * 60)) / 60
	minutes %= 60
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	return strings.Join(parts, " ")
}
