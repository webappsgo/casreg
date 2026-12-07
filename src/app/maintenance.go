package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

const defaultMaintenanceRetryInterval = 30 * time.Second

// MaintenanceSelfHealing contains the public-safe retry state exposed by health checks.
type MaintenanceSelfHealing struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    uint64     `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

// MaintenanceSnapshot is the immutable state published to maintenance responses.
type MaintenanceSnapshot struct {
	Active            bool                   `json:"-"`
	Reason            string                 `json:"reason"`
	Message           string                 `json:"message"`
	Since             time.Time              `json:"since"`
	ReadOnlyAvailable bool                   `json:"-"`
	SelfHealing       MaintenanceSelfHealing `json:"self_healing"`
}

// MaintenanceState safely coordinates maintenance entry and self-healing updates.
type MaintenanceState struct {
	mu         sync.RWMutex
	snapshot   MaintenanceSnapshot
	generation uint64
}

// Enter activates maintenance. Repeated reports of the same active cause preserve
// its start time, retry count, and timestamps while refreshing its safe message.
func (state *MaintenanceState) Enter(reason, message string, now time.Time, retryInterval time.Duration, readOnlyPolicy ...bool) {
	if state == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	reason = safeMaintenanceReason(reason)
	message = safeMaintenanceMessage(message)
	if retryInterval <= 0 {
		retryInterval = defaultMaintenanceRetryInterval
	}
	readOnlyAvailable := defaultMaintenanceReadOnlyAvailability(reason)
	if len(readOnlyPolicy) > 0 {
		readOnlyAvailable = readOnlyPolicy[0]
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.snapshot.Active && state.snapshot.Reason == reason {
		state.snapshot.Message = message
		if len(readOnlyPolicy) > 0 {
			state.snapshot.ReadOnlyAvailable = readOnlyAvailable
		}
		return
	}
	state.generation++
	next := now.Add(retryInterval)
	state.snapshot = MaintenanceSnapshot{
		Active:            true,
		Reason:            reason,
		Message:           message,
		Since:             now,
		ReadOnlyAvailable: readOnlyAvailable,
		SelfHealing:       MaintenanceSelfHealing{Enabled: true, NextAttempt: &next},
	}
}

// SetReadOnlyAvailable updates read access for the current maintenance generation.
func (state *MaintenanceState) SetReadOnlyAvailable(generation uint64, available bool) bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.snapshot.Active || state.generation != generation {
		return false
	}
	state.snapshot.ReadOnlyAvailable = available
	return true
}

// RecordAttempt updates retry state and returns true when a successful attempt
// cleared maintenance. A failed attempt at a positive configured limit exhausts
// retries; a zero limit means retry forever.
func (state *MaintenanceState) RecordAttempt(generation uint64, success bool, now time.Time, retryInterval time.Duration, maxAttempts uint64) bool {
	if state == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if retryInterval <= 0 {
		retryInterval = defaultMaintenanceRetryInterval
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.snapshot.Active {
		return false
	}
	if generation != state.generation {
		return false
	}
	if state.snapshot.SelfHealing.Exhausted {
		return false
	}
	if success {
		state.snapshot = MaintenanceSnapshot{}
		state.generation++
		return true
	}
	state.snapshot.SelfHealing.Attempts++
	last := now
	state.snapshot.SelfHealing.LastAttempt = &last
	if maxAttempts > 0 && state.snapshot.SelfHealing.Attempts >= maxAttempts {
		state.snapshot.SelfHealing.Enabled = false
		state.snapshot.SelfHealing.Exhausted = true
		state.snapshot.SelfHealing.NextAttempt = nil
		return false
	}
	next := now.Add(retryInterval)
	state.snapshot.SelfHealing.Enabled = true
	state.snapshot.SelfHealing.Exhausted = false
	state.snapshot.SelfHealing.NextAttempt = &next
	return false
}

// Snapshot returns a concurrency-safe copy of the current maintenance state.
func (state *MaintenanceState) Snapshot() MaintenanceSnapshot {
	if state == nil {
		return MaintenanceSnapshot{}
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	snapshot := state.snapshot
	if snapshot.SelfHealing.LastAttempt != nil {
		value := *snapshot.SelfHealing.LastAttempt
		snapshot.SelfHealing.LastAttempt = &value
	}
	if snapshot.SelfHealing.NextAttempt != nil {
		value := *snapshot.SelfHealing.NextAttempt
		snapshot.SelfHealing.NextAttempt = &value
	}
	return snapshot
}

// Generation returns the current maintenance generation. A retry should capture
// this value before running so stale results cannot update a newer incident.
func (state *MaintenanceState) Generation() uint64 {
	if state == nil {
		return 0
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.generation
}

// Reset clears maintenance state after recovery or an operator restart.
func (state *MaintenanceState) Reset() {
	if state == nil {
		return
	}
	state.mu.Lock()
	state.snapshot = MaintenanceSnapshot{}
	state.generation++
	state.mu.Unlock()
}

type maintenanceHealthDocument struct {
	Project     map[string]string   `json:"project"`
	Status      string              `json:"status"`
	Version     string              `json:"version"`
	Mode        string              `json:"mode"`
	Uptime      string              `json:"uptime"`
	GoVersion   string              `json:"go_version"`
	Build       map[string]string   `json:"build"`
	Timestamp   string              `json:"timestamp"`
	Maintenance MaintenanceSnapshot `json:"maintenance"`
	Checks      map[string]string   `json:"checks"`
}

// MaintenanceMetadata contains non-sensitive public values for maintenance health.
type MaintenanceMetadata struct {
	ApplicationName string
	Tagline         string
	Description     string
	Version         string
	Commit          string
	BuildDate       string
	StartedAt       time.Time
	AdminPath       string
	BaseURLPrefix   string
	Timezone        string
}

type maintenanceErrorDocument struct {
	OK      bool               `json:"ok"`
	Error   string             `json:"error"`
	Message string             `json:"message"`
	Details maintenanceDetails `json:"details"`
}

type maintenanceDetails struct {
	Reason      string `json:"reason"`
	SelfHealing bool   `json:"self_healing"`
}

// MaintenanceHandler returns middleware that serves only health and the
// read-only maintenance dashboard while maintenance is active.
func MaintenanceHandler(next http.Handler, state *MaintenanceState, configuredMode, apiVersion string, retryInterval time.Duration, metadataValues ...MaintenanceMetadata) http.Handler {
	if retryInterval <= 0 {
		retryInterval = defaultMaintenanceRetryInterval
	}
	configuredMode = safeConfiguredMode(configuredMode)
	apiVersion = strings.Trim(apiVersion, "/")
	metadata := defaultMaintenanceMetadata()
	if len(metadataValues) > 0 {
		metadata = normalizeMaintenanceMetadata(metadataValues[0])
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshot := state.Snapshot()
		if !snapshot.Active {
			if next != nil {
				next.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		requestPath := stripMaintenanceBaseURLPrefix(r.URL.Path, metadata.BaseURLPrefix)
		clusterIdentityPath := apiVersion != "" && requestPath == "/api/"+apiVersion+"/server/cluster/identity"
		if snapshot.Reason == "cluster_join" && clusterIdentityPath && r.Method == http.MethodGet {
			if next != nil {
				next.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if isMaintenanceHealthPath(requestPath, apiVersion) {
			serveMaintenanceHealth(w, r, requestPath, snapshot, configuredMode, retryInterval, metadata)
			return
		}
		if isMaintenanceDashboardPath(requestPath, metadata.AdminPath) && isDatabaseUnavailableReason(snapshot.Reason) && !snapshot.ReadOnlyAvailable && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			serveMaintenanceDashboard(w, r, snapshot, retryInterval, metadata)
			return
		}
		if snapshot.ReadOnlyAvailable && (r.Method == http.MethodGet || r.Method == http.MethodHead) && next != nil {
			next.ServeHTTP(w, r)
			return
		}
		serveMaintenanceUnavailable(w, r, snapshot, retryInterval)
	})
}

func isDatabaseUnavailableReason(reason string) bool {
	return strings.HasPrefix(reason, "database_")
}

func isMaintenanceHealthPath(requestPath, apiVersion string) bool {
	if requestPath == "/server/healthz" {
		return true
	}
	if apiVersion == "" {
		return false
	}
	base := "/api/" + apiVersion + "/server/healthz"
	return requestPath == base || requestPath == base+".txt"
}

func serveMaintenanceHealth(w http.ResponseWriter, r *http.Request, requestPath string, snapshot MaintenanceSnapshot, mode string, retryInterval time.Duration, metadata MaintenanceMetadata) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		serveMaintenanceUnavailable(w, r, snapshot, retryInterval)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", snapshot.Reason)
	w.Header().Set("Retry-After", retryAfterValue(snapshot, retryInterval))
	format := maintenanceHealthFormat(r, requestPath)
	switch format {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method == http.MethodHead {
		return
	}
	if format == "html" {
		_, _ = w.Write([]byte(maintenanceHTMLForRequest(r, snapshot, mode, metadata)))
		return
	}
	if format == "text" {
		_, _ = w.Write([]byte(maintenanceText(snapshot, mode, metadata)))
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	_ = json.NewEncoder(w).Encode(maintenanceHealthDocument{
		Project:     map[string]string{"name": metadata.ApplicationName, "tagline": metadata.Tagline, "description": metadata.Description},
		Status:      "maintenance",
		Version:     metadata.Version,
		Mode:        mode,
		Uptime:      maintenanceUptime(metadata.StartedAt, now),
		GoVersion:   runtime.Version(),
		Build:       map[string]string{"commit": metadata.Commit, "date": metadata.BuildDate},
		Timestamp:   now.Format(time.RFC3339),
		Maintenance: snapshot,
		Checks:      map[string]string{"database": "error", "disk": "ok", "config": "ok"},
	})
}

func serveMaintenanceDashboard(w http.ResponseWriter, r *http.Request, snapshot MaintenanceSnapshot, retryInterval time.Duration, metadata MaintenanceMetadata) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", snapshot.Reason)
	w.Header().Set("Retry-After", retryAfterValue(snapshot, retryInterval))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(maintenanceDashboardHTMLForRequest(r, snapshot, metadata)))
}

func isMaintenanceDashboardPath(requestPath, adminPath string) bool {
	return adminPath != "" && requestPath == "/server/"+adminPath+"/maintenance"
}

func serveMaintenanceUnavailable(w http.ResponseWriter, r *http.Request, snapshot MaintenanceSnapshot, retryInterval time.Duration) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", retryAfterValue(snapshot, retryInterval))
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", snapshot.Reason)
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(maintenanceErrorDocument{
		OK:      false,
		Error:   "MAINTENANCE",
		Message: "Server is in maintenance mode due to: " + snapshot.Message,
		Details: maintenanceDetails{Reason: snapshot.Reason, SelfHealing: snapshot.SelfHealing.Enabled},
	})
}

func maintenanceHealthFormat(r *http.Request, requestPath string) string {
	if strings.HasSuffix(requestPath, ".txt") {
		return "text"
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") && !strings.HasPrefix(requestPath, "/api/") {
		return "html"
	}
	if strings.Contains(accept, "text/plain") {
		return "text"
	}
	return "json"
}

func maintenanceHTMLForRequest(r *http.Request, snapshot MaintenanceSnapshot, mode string, metadata MaintenanceMetadata) string {
	return renderMaintenancePage(r, snapshot, mode, metadata, false)
}

func maintenanceDashboardHTMLForRequest(r *http.Request, snapshot MaintenanceSnapshot, metadata MaintenanceMetadata) string {
	return renderMaintenancePage(r, snapshot, "", metadata, true)
}

var maintenanceTemplatesOnce sync.Once
var maintenanceHealthTemplate *template.Template
var maintenanceDashboardTemplate *template.Template
var maintenanceHealthTemplateErr error
var maintenanceDashboardTemplateErr error

func renderMaintenancePage(r *http.Request, snapshot MaintenanceSnapshot, mode string, metadata MaintenanceMetadata, dashboard bool) string {
	maintenanceTemplatesOnce.Do(parseMaintenanceTemplates)
	page := maintenanceHealthTemplate
	layout := "layout/public"
	templateErr := maintenanceHealthTemplateErr
	if dashboard {
		page = maintenanceDashboardTemplate
		layout = "layout/admin"
		templateErr = maintenanceDashboardTemplateErr
	}
	if page == nil {
		logrus.WithError(templateErr).Error("maintenance page template is unavailable")
		return ""
	}
	language := i18n.LangFromRequest(r)
	zone := metadata.Timezone
	formatTime := func(value time.Time) string {
		return i18n.FormatTimeForRequest(value, language, zone, middleware.IsTorRequest(r), zone)
	}
	applicationName := safeMetadataText(metadata.ApplicationName)
	adminPath := ""
	if dashboard {
		applicationName = ""
		adminPath = metadata.AdminPath
		if adminPath == "" {
			adminPath = "admin"
		}
	}
	data := map[string]any{
		"ApplicationName": applicationName,
		"AdminPath":       adminPath,
		"Description":     safeMetadataText(metadata.Description),
		"PageDescription": i18n.Translate(language, "maintenance.description"),
		"Title":           i18n.Translate(language, "maintenance.title"),
		"Language":        language,
		"Dir":             i18n.Direction(language),
		"Theme":           maintenanceTheme(r),
		"Mode":            mode,
		"BaseURL":         normalizeMaintenanceBaseURLPrefix(metadata.BaseURLPrefix),
		"MaintenancePage": true,
		"ShowMode":        !dashboard,
		"Status":          "maintenance",
		"Reason":          snapshot.Reason,
		"Message":         snapshot.Message,
		"SinceISO":        snapshot.Since.UTC().Format(time.RFC3339),
		"SinceDisplay":    formatTime(snapshot.Since),
		"Attempts":        snapshot.SelfHealing.Attempts,
		"Enabled":         snapshot.SelfHealing.Enabled,
		"Exhausted":       snapshot.SelfHealing.Exhausted,
		"LastAttemptISO":  maintenanceTimeISO(snapshot.SelfHealing.LastAttempt),
		"LastAttempt":     maintenanceTimeDisplay(snapshot.SelfHealing.LastAttempt, formatTime),
		"NextAttemptISO":  maintenanceTimeISO(snapshot.SelfHealing.NextAttempt),
		"NextAttempt":     maintenanceTimeDisplay(snapshot.SelfHealing.NextAttempt, formatTime),
		"Preferences":     map[string]any{"FontSize": "medium", "ReduceMotion": false},
	}
	data["RuntimeCSSURL"] = maintenanceTemplateAsset(data, "/static/css/runtime.css")
	var output bytes.Buffer
	if err := page.ExecuteTemplate(&output, layout, data); err != nil {
		logrus.WithError(err).Error("maintenance page could not be rendered")
		return ""
	}
	return output.String()
}

func parseMaintenanceTemplates() {
	functions := template.FuncMap{
		"t": i18n.Translate,
		"tf": func(language, key string, values ...any) string {
			arguments := make(map[string]string, len(values)/2)
			for index := 0; index+1 < len(values); index += 2 {
				arguments[maintenanceString(values[index])] = maintenanceString(values[index+1])
			}
			return i18n.TranslateFormat(language, key, arguments)
		},
		"path":  maintenanceTemplatePath,
		"asset": maintenanceTemplateAsset,
	}
	base := []string{
		"server/template/layout/base.tmpl",
		"server/template/partial/head.tmpl",
		"server/template/partial/skip_links.tmpl",
		"server/template/partial/banner_dock.tmpl",
		"server/template/partial/toast.tmpl",
		"server/template/partial/confirm_dialog.tmpl",
		"server/template/partial/scripts.tmpl",
	}
	publicFiles := append(append([]string{}, base...), "server/template/partial/public/header.tmpl", "server/template/partial/public/nav.tmpl", "server/template/partial/public/footer.tmpl")
	publicFiles = append(publicFiles,
		"server/template/partial/public/actions.tmpl",
		"server/template/partial/public/actions_guest.tmpl",
		"server/template/partial/public/actions_user.tmpl",
		"server/template/partial/public/nav_drawer.tmpl",
		"server/template/layout/public.tmpl",
		"server/template/page/maintenance_health.tmpl",
	)
	publicPage, publicErr := template.New("maintenance-public").Funcs(functions).ParseFS(server.Assets, publicFiles...)
	if publicErr == nil {
		maintenanceHealthTemplate = publicPage
	} else {
		maintenanceHealthTemplateErr = publicErr
	}
	adminFiles := append(append([]string{}, base...), "server/template/partial/admin/header.tmpl", "server/template/partial/admin/sidebar.tmpl", "server/template/partial/admin/footer.tmpl", "server/template/layout/admin.tmpl", "server/template/page/maintenance_dashboard.tmpl")
	adminPage, adminErr := template.New("maintenance-admin").Funcs(functions).ParseFS(server.Assets, adminFiles...)
	if adminErr == nil {
		maintenanceDashboardTemplate = adminPage
	} else {
		maintenanceDashboardTemplateErr = adminErr
	}
}

func maintenanceTemplatePath(view any, target string) string {
	baseURL := ""
	if values, ok := view.(map[string]any); ok {
		baseURL, _ = values["BaseURL"].(string)
	}
	if baseURL == "" {
		return target
	}
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(target, "/")
}

func maintenanceTemplateAsset(view any, target string) string {
	value := maintenanceTemplatePath(view, target)
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	query := parsed.Query()
	query.Set("v", server.AssetStamp())
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func maintenanceString(value any) string {
	return fmt.Sprint(value)
}

func maintenanceTheme(r *http.Request) string {
	if r == nil {
		return "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "light" || cookie.Value == "auto") {
		return cookie.Value
	}
	return "dark"
}

func maintenanceTimeISO(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func maintenanceTimeDisplay(value *time.Time, format func(time.Time) string) string {
	if value == nil {
		return ""
	}
	return format(*value)
}

func maintenanceText(snapshot MaintenanceSnapshot, mode string, metadata MaintenanceMetadata) string {
	now := time.Now().UTC().Truncate(time.Second)
	return "project.name: " + metadata.ApplicationName + "\nproject.tagline: " + metadata.Tagline + "\nproject.description: " + metadata.Description + "\nstatus: maintenance\nversion: " + metadata.Version + "\ngo_version: " + runtime.Version() + "\nmode: " + mode + "\nuptime: " + maintenanceUptime(metadata.StartedAt, now) + "\nbuild.commit: " + metadata.Commit + "\nbuild.date: " + metadata.BuildDate + "\ntimestamp: " + now.Format(time.RFC3339) + "\nmaintenance.reason: " + snapshot.Reason + "\nmaintenance.message: " + snapshot.Message + "\nmaintenance.since: " + snapshot.Since.UTC().Format(time.RFC3339) + "\nmaintenance.self_healing.enabled: " + strconv.FormatBool(snapshot.SelfHealing.Enabled) + "\nmaintenance.self_healing.exhausted: " + strconv.FormatBool(snapshot.SelfHealing.Exhausted) + "\nmaintenance.self_healing.attempts: " + strconv.FormatUint(snapshot.SelfHealing.Attempts, 10) + "\nmaintenance.self_healing.last_attempt: " + maintenanceTime(snapshot.SelfHealing.LastAttempt) + "\nmaintenance.self_healing.next_attempt: " + maintenanceTime(snapshot.SelfHealing.NextAttempt) + "\nchecks.database: error\nchecks.disk: ok\nchecks.config: ok\n"
}

func maintenanceTime(value *time.Time) string {
	if value == nil {
		return "null"
	}
	return value.UTC().Format(time.RFC3339)
}

func defaultMaintenanceReadOnlyAvailability(reason string) bool {
	switch reason {
	case "database_write":
		return true
	default:
		return !strings.HasPrefix(reason, "database_") && !strings.HasPrefix(reason, "cache_")
	}
}

func retryAfterValue(snapshot MaintenanceSnapshot, interval time.Duration) string {
	if snapshot.SelfHealing.NextAttempt == nil {
		return strconv.Itoa(max(1, int(interval.Seconds())))
	}
	seconds := int(time.Until(*snapshot.SelfHealing.NextAttempt).Seconds())
	return strconv.Itoa(max(1, seconds))
}

func safeMaintenanceReason(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "unknown"
	}
	var result strings.Builder
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			result.WriteRune(r)
		} else if r == ' ' || r == '.' {
			result.WriteByte('_')
		}
	}
	if result.Len() == 0 {
		return "unknown"
	}
	safe := []rune(result.String())
	if len(safe) > 80 {
		safe = safe[:80]
	}
	return string(safe)
}

func safeMaintenanceMessage(value string) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 && r != '\t' {
			return ' '
		}
		return r
	}, value))
	message := []rune(value)
	if len(message) > 512 {
		message = message[:512]
	}
	if len(message) == 0 {
		return "A critical service dependency is unavailable."
	}
	return string(message)
}

func safeConfiguredMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "development", "debug":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "production"
	}
}

func defaultMaintenanceMetadata() MaintenanceMetadata {
	return MaintenanceMetadata{
		ApplicationName: "casreg",
		Description:     "Self-hosted OCI and Incus image registry",
		Version:         "unknown",
		Commit:          "unknown",
		BuildDate:       "unknown",
		AdminPath:       "administration",
	}
}

func normalizeMaintenanceMetadata(metadata MaintenanceMetadata) MaintenanceMetadata {
	defaults := defaultMaintenanceMetadata()
	if strings.TrimSpace(metadata.ApplicationName) != "" {
		defaults.ApplicationName = safeMetadataText(metadata.ApplicationName)
	}
	defaults.Tagline = safeMetadataText(metadata.Tagline)
	if strings.TrimSpace(metadata.Description) != "" {
		defaults.Description = safeMetadataText(metadata.Description)
	}
	if strings.TrimSpace(metadata.Version) != "" {
		defaults.Version = safeMetadataText(metadata.Version)
	}
	if strings.TrimSpace(metadata.Commit) != "" {
		defaults.Commit = safeMetadataText(metadata.Commit)
	}
	if strings.TrimSpace(metadata.BuildDate) != "" {
		defaults.BuildDate = safeMetadataText(metadata.BuildDate)
	}
	if !metadata.StartedAt.IsZero() {
		defaults.StartedAt = metadata.StartedAt
	}
	adminPath := strings.Trim(metadata.AdminPath, "/")
	if validMaintenancePathSegment(adminPath) {
		defaults.AdminPath = adminPath
	}
	defaults.BaseURLPrefix = normalizeMaintenanceBaseURLPrefix(metadata.BaseURLPrefix)
	defaults.Timezone = strings.TrimSpace(metadata.Timezone)
	return defaults
}

func stripMaintenanceBaseURLPrefix(requestPath, prefix string) string {
	if prefix == "" {
		return requestPath
	}
	if requestPath == prefix {
		return "/"
	}
	if strings.HasPrefix(requestPath, prefix+"/") {
		return strings.TrimPrefix(requestPath, prefix)
	}
	return requestPath
}

func normalizeMaintenanceBaseURLPrefix(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\?#%\r\n\t ") {
		return ""
	}
	value = strings.TrimSuffix(value, "/")
	for _, segment := range strings.Split(strings.TrimPrefix(value, "/"), "/") {
		if !validMaintenancePathSegment(segment) {
			return ""
		}
	}
	return value
}

func safeMetadataText(value string) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 {
			return ' '
		}
		return r
	}, value))
	text := []rune(value)
	if len(text) > 256 {
		text = text[:256]
	}
	return string(text)
}

func validMaintenancePathSegment(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func maintenanceUptime(startedAt, now time.Time) string {
	if startedAt.IsZero() {
		return "unknown"
	}
	minutes := int64(now.Sub(startedAt).Seconds() / 60)
	if minutes < 0 {
		minutes = 0
	}
	days := minutes / (24 * 60)
	hours := minutes / 60 % 24
	remainingMinutes := minutes % 60
	if days > 0 {
		return strconv.FormatInt(days, 10) + "d " + strconv.FormatInt(hours, 10) + "h " + strconv.FormatInt(remainingMinutes, 10) + "m"
	}
	if hours > 0 {
		return strconv.FormatInt(hours, 10) + "h " + strconv.FormatInt(remainingMinutes, 10) + "m"
	}
	return strconv.FormatInt(remainingMinutes, 10) + "m"
}
