package handler

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

const (
	adminLogPageDefaultLimit = 100
	adminLogPageMaxLimit     = 500
	adminLogChunkBytes       = 8 << 20
	adminLogQueryMaxLength   = 1024
	adminAuditScanLimit      = 5000
)

var (
	adminLogTypeFiles = map[string]string{
		"access":   "access.log",
		"server":   "server.log",
		"error":    "error.log",
		"security": "security.log",
		"debug":    "debug.log",
	}
	adminLogSensitiveValuePattern = regexp.MustCompile(`(?i)(authorization|cookie|set-cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|recovery[_-]?key|totp|session[_-]?token)(["']?\s*[:=]\s*["']?)([^\s,;"'}&]+)`)
	adminLogBearerPattern         = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	adminLogApacheTimePattern     = regexp.MustCompile(`\[([^\]]+)\]`)
)

// LogTypeOption describes one selectable log without exposing its filesystem path.
type LogTypeOption struct {
	Value     string
	Label     string
	Available bool
}

// LogEntry contains a sanitized, displayable log record.
type LogEntry struct {
	Timestamp        string            `json:"timestamp,omitempty"`
	DisplayTimestamp string            `json:"-"`
	Message          string            `json:"message"`
	Fields           map[string]string `json:"fields,omitempty"`
}

type adminLogFileInfo struct {
	Type      string     `json:"type"`
	Filename  string     `json:"filename"`
	Available bool       `json:"available"`
	Size      int64      `json:"size"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

type adminLogQuery struct {
	Limit    int
	Cursor   string
	Query    string
	Category string
	Severity string
	Result   string
	Actor    string
	IP       string
	Range    string
	Since    *time.Time
	Until    *time.Time
}

type adminLogCursor struct {
	Version    int    `json:"v"`
	Type       string `json:"t"`
	Filter     string `json:"f"`
	Snapshot   string `json:"s"`
	Offset     int64  `json:"o,omitempty"`
	LastID     uint   `json:"i,omitempty"`
	SnapshotID uint   `json:"m,omitempty"`
}

type parsedAdminLogEntry struct {
	Entry     LogEntry
	Timestamp *time.Time
	Start     int64
	End       int64
}

type adminLogsPageData struct {
	adminPageView
	Type           string
	Types          []LogTypeOption
	Limit          int
	Query          string
	Since          string
	Until          string
	Category       string
	Severity       string
	Result         string
	Actor          string
	IP             string
	DownloadURL    string
	CSVURL         string
	CurrentJSONURL string
	CurrentCSVURL  string
	FullJSONURL    string
	FullCSVURL     string
	Timezone       string
	Entries        []LogEntry
	NextCursor     string
	PreviousCursor string
	CanClear       bool
}

// AdminLogsListAPI returns safe metadata for the supported log files.
func AdminLogsListAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAdminLogAPI(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		files, err := adminLogFiles(cfg, db)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Log files are unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"logs": files})
	}
}

// AdminLogsEntriesAPI returns one bounded, newest-first log page.
func AdminLogsEntriesAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAdminLogAPI(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		logType := chi.URLParam(r, "type")
		if _, ok := adminLogTypeFiles[logType]; !ok && logType != "audit" {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Log type not found", nil)
			return
		}
		query, err := parseAdminLogQuery(r)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_LOG_QUERY", "Log filters are invalid", nil)
			return
		}
		var page []LogEntry
		var nextCursor string
		page, nextCursor, err = readAdminFileLogPage(cfg, logType, query)
		if err != nil {
			if errors.Is(err, errAdminLogCursorInvalid) {
				writeError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Log cursor is invalid", nil)
				return
			}
			if errors.Is(err, errAdminLogCursorStale) {
				writeError(w, r, http.StatusConflict, "STALE_CURSOR", "The log file changed; reload the first page", nil)
				return
			}
			writeError(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Log entries are unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"entries": page, "next_cursor": nullableAdminLogCursor(nextCursor)})
	}
}

// AdminLogsDownloadAPI streams one supported log as a private attachment.
func AdminLogsDownloadAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAdminLogAPI(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		logType := chi.URLParam(r, "type")
		if _, ok := adminLogTypeFiles[logType]; !ok && logType != "audit" {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Log type not found", nil)
			return
		}
		if logType == "audit" {
			if _, err := parseAdminLogQuery(r); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_LOG_QUERY", "Audit export filters are invalid", nil)
				return
			}
			format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
			if format != "" && format != "json" && format != "csv" {
				writeError(w, r, http.StatusBadRequest, "INVALID_LOG_QUERY", "Audit export format is invalid", nil)
				return
			}
			if err := streamAdminAuditDownload(w, r, cfg); err != nil {
				status, code, message := http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Audit log is unavailable"
				if errors.Is(err, os.ErrNotExist) {
					status, code, message = http.StatusNotFound, "NOT_FOUND", "Audit log not found"
				} else if errors.Is(err, errAdminLogCursorInvalid) {
					status, code, message = http.StatusBadRequest, "INVALID_CURSOR", "Log cursor is invalid"
				} else if errors.Is(err, errAdminLogCursorStale) {
					status, code, message = http.StatusConflict, "STALE_CURSOR", "The log file changed; reload the first page"
				}
				writeError(w, r, status, code, message, nil)
			}
			return
		}
		path, err := adminLogPath(cfg, logType)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Log file is unavailable", nil)
			return
		}
		file, info, err := openAdminLogFile(path)
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Log file not found", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Log file is unavailable", nil)
			return
		}
		defer func() { _ = file.Close() }()
		setAdminLogDownloadHeaders(w, adminLogTypeFiles[logType], "text/plain; charset=utf-8")
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
			return
		}
		if _, err := io.Copy(w, file); err != nil {
			return
		}
	}
}

// AdminLogsDeleteAPI truncates a writable log; audit logs are immutable.
func AdminLogsDeleteAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAdminLogAPI(w, r) {
			return
		}
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		logType := chi.URLParam(r, "type")
		if logType == "audit" {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "The audit log is append-only", nil)
			return
		}
		if _, ok := adminLogTypeFiles[logType]; !ok {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Log type not found", nil)
			return
		}
		path, err := adminLogPath(cfg, logType)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", "Log file is unavailable", nil)
			return
		}
		if err := truncateAdminLogFile(path); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "LOG_CLEAR_FAILED", "Log file could not be cleared", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"type": logType, "cleared": true})
	}
}

// AdminLogsPage renders the log selector and first page without requiring JavaScript.
func AdminLogsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, applicationName, tagline string) http.HandlerFunc {
	return adminLogsPage(cfg, db, assets, "", applicationName, tagline)
}

// AdminLogViewPage renders one log type with the same filters as its API route.
func AdminLogViewPage(cfg *config.Config, db *gorm.DB, assets fs.FS, applicationName, tagline string) http.HandlerFunc {
	return adminLogsPage(cfg, db, assets, "route", applicationName, tagline)
}

// AdminLogsClearWebAction handles the CSRF-protected typed-confirmation form.
func AdminLogsClearWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		logType := chi.URLParam(r, "type")
		if _, ok := adminLogTypeFiles[logType]; !ok || logType == "audit" {
			redirectAdminLogAction(w, r, cfg, logType, "invalid")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil || r.FormValue("confirm") != "CLEAR" {
			redirectAdminLogAction(w, r, cfg, logType, "confirmation")
			return
		}
		path, err := adminLogPath(cfg, logType)
		if err != nil || truncateAdminLogFile(path) != nil {
			redirectAdminLogAction(w, r, cfg, logType, "unavailable")
			return
		}
		redirectAdminLogAction(w, r, cfg, logType, "cleared")
	}
}

func adminLogsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, typeSource, applicationName, tagline string) http.HandlerFunc {
	page, parseErr := template.New("page").Funcs(pageTemplateFuncs()).ParseFS(assets,
		"server/template/page/admin_logs.tmpl",
		"server/template/layout/base.tmpl",
		"server/template/layout/admin.tmpl",
		"server/template/partial/head.tmpl",
		"server/template/partial/skip_links.tmpl",
		"server/template/partial/banner_dock.tmpl",
		"server/template/partial/toast.tmpl",
		"server/template/partial/confirm_dialog.tmpl",
		"server/template/partial/scripts.tmpl",
		"server/template/partial/public/actions.tmpl",
		"server/template/partial/public/actions_guest.tmpl",
		"server/template/partial/public/actions_user.tmpl",
		"server/template/partial/admin/header.tmpl",
		"server/template/partial/admin/sidebar.tmpl",
		"server/template/partial/admin/footer.tmpl",
	)
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Logs page unavailable", http.StatusInternalServerError)
			return
		}
		logType := r.URL.Query().Get("type")
		if typeSource == "route" {
			logType = chi.URLParam(r, "type")
			if logType == "" && strings.HasSuffix(r.URL.Path, "/logs/audit") {
				logType = "audit"
			}
		}
		if logType != "" {
			if _, ok := adminLogTypeFiles[logType]; !ok && logType != "audit" {
				http.NotFound(w, r)
				return
			}
		}
		query, err := parseAdminLogQuery(r)
		if err != nil {
			http.Error(w, "Log filters are invalid", http.StatusBadRequest)
			return
		}
		pageTitle := "Server logs"
		if logType != "" {
			pageTitle = strings.ToUpper(logType[:1]) + logType[1:] + " log"
		}
		view := adminLogsPageData{adminPageView: newAdminPageView(cfg, r, admin, pageTitle), Type: logType, Limit: query.Limit, Query: query.Query}
		view.CurrentPage = "logs"
		view.Description = "Review recent server activity and download supported log files."
		view.Since = r.URL.Query().Get("since")
		view.Until = r.URL.Query().Get("until")
		view.Category, view.Severity = query.Category, query.Severity
		view.Result, view.Actor, view.IP = query.Result, query.Actor, query.IP
		if logType == "audit" {
			base := pagePath(r, cfg, "/server/"+cfgPath(r)+"/logs/audit/download")
			filters := adminLogExportValues(query)
			matching := cloneURLValues(filters)
			matching.Set("range", "matching")
			view.DownloadURL = base + "?" + matching.Encode()
			matching.Set("format", "csv")
			view.CSVURL = base + "?" + matching.Encode()
			current := cloneURLValues(filters)
			current.Set("range", "current")
			current.Set("limit", strconv.Itoa(query.Limit))
			if query.Cursor != "" {
				current.Set("cursor", query.Cursor)
			}
			view.CurrentJSONURL = base + "?" + current.Encode()
			current.Set("format", "csv")
			view.CurrentCSVURL = base + "?" + current.Encode()
			full := url.Values{"range": []string{"full"}}
			view.FullJSONURL = base + "?" + full.Encode()
			full.Set("format", "csv")
			view.FullCSVURL = base + "?" + full.Encode()
		}
		view.CanClear = logType != "" && logType != "audit"
		view.Notice = adminLogPageNotice(r.URL.Query().Get("notice"))
		view.Error = adminLogPageError(r.URL.Query().Get("error"))
		applyPageBranding(&view.ApplicationName, &view.Tagline, []string{applicationName, tagline})
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		files, fileErr := adminLogFiles(cfg, db)
		view.Types = adminLogTypeOptions(files)
		if fileErr != nil {
			view.Error = "Log files are unavailable."
		} else if logType == "" {
			view.Description = "Choose a log type to review recent server activity."
		} else if logType == "audit" {
			view.Entries, view.NextCursor, err = readAdminAuditPage(cfg, logType, query)
		} else {
			view.Entries, view.NextCursor, err = readAdminFileLogPage(cfg, logType, query)
		}
		if err != nil {
			if errors.Is(err, errAdminLogCursorStale) {
				view.Error = "The log changed while paging. Reload the first page."
			} else if errors.Is(err, errAdminLogCursorInvalid) {
				view.Error = "The page cursor is invalid. Reload the first page."
			} else {
				view.Error = "Log entries are unavailable."
			}
			view.Entries = nil
			view.NextCursor = ""
		}
		location := i18n.ResolveTimeZone(displayTimezone(cfg, ""), middleware.IsTorRequest(r))
		view.Timezone = location.String()
		for index := range view.Entries {
			parsed, parseErr := time.Parse(time.RFC3339Nano, view.Entries[index].Timestamp)
			if parseErr == nil {
				view.Entries[index].DisplayTimestamp = formatTimeInZoneForRequest(r, parsed, accountLanguage(cfg, r), location)
			}
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func requireAdminLogAPI(w http.ResponseWriter, r *http.Request) bool {
	if middleware.GetServerAdminFromContext(r.Context()) != nil {
		return true
	}
	writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
	return false
}

func parseAdminLogQuery(r *http.Request) (adminLogQuery, error) {
	query := adminLogQuery{Limit: adminLogPageDefaultLimit, Query: r.URL.Query().Get("q")}
	if len(query.Query) > adminLogQueryMaxLength {
		return adminLogQuery{}, errors.New("query is too long")
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > adminLogPageMaxLimit {
			return adminLogQuery{}, errors.New("limit is outside the permitted range")
		}
		query.Limit = limit
	}
	for name, target := range map[string]*string{"category": &query.Category, "severity": &query.Severity, "result": &query.Result, "actor": &query.Actor, "ip": &query.IP} {
		value := strings.TrimSpace(r.URL.Query().Get(name))
		if len(value) > adminLogQueryMaxLength {
			return adminLogQuery{}, errors.New("filter is too long")
		}
		*target = value
	}
	if query.Severity != "" && !adminLogOneOf(strings.ToLower(query.Severity), "info", "warn", "warning", "error", "critical") {
		return adminLogQuery{}, errors.New("severity filter is invalid")
	}
	if query.Result != "" && !adminLogOneOf(strings.ToLower(query.Result), "success", "failure") {
		return adminLogQuery{}, errors.New("result filter is invalid")
	}
	query.Cursor = strings.TrimSpace(r.URL.Query().Get("cursor"))
	query.Range = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if query.Range == "" {
		query.Range = "matching"
	}
	if !adminLogOneOf(query.Range, "matching", "current", "full") {
		return adminLogQuery{}, errors.New("export range is invalid")
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		value, err := parseAdminLogTime(raw)
		if err != nil {
			return adminLogQuery{}, err
		}
		query.Since = &value
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("until")); raw != "" {
		value, err := parseAdminLogTime(raw)
		if err != nil {
			return adminLogQuery{}, err
		}
		query.Until = &value
	}
	if query.Since != nil && query.Until != nil && !query.Until.After(*query.Since) {
		return adminLogQuery{}, errors.New("until must be after since")
	}
	return query, nil
}

func parseAdminLogTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, errors.New("timestamp is not RFC 3339")
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, errors.New("timestamp is not UTC")
	}
	return parsed.UTC(), nil
}

func adminLogFilterSignature(logType string, query adminLogQuery) string {
	since, until := "", ""
	if query.Since != nil {
		since = query.Since.Format(time.RFC3339Nano)
	}
	if query.Until != nil {
		until = query.Until.Format(time.RFC3339Nano)
	}
	data := strings.Join([]string{logType, strconv.Itoa(query.Limit), query.Query, query.Category, query.Severity, query.Result, query.Actor, query.IP, since, until}, "\x00")
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:16])
}

func encodeAdminLogCursor(cursor adminLogCursor) string {
	data, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(data)
}

func nullableAdminLogCursor(cursor string) any {
	if cursor == "" {
		return nil
	}
	return cursor
}

func decodeAdminLogCursor(value, logType, signature string) (adminLogCursor, error) {
	if value == "" {
		return adminLogCursor{}, nil
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(data) > 2048 {
		return adminLogCursor{}, errAdminLogCursorInvalid
	}
	var cursor adminLogCursor
	if err := json.Unmarshal(data, &cursor); err != nil || cursor.Version != 1 || cursor.Type != logType || cursor.Filter != signature {
		return adminLogCursor{}, errAdminLogCursorInvalid
	}
	return cursor, nil
}

var (
	errAdminLogCursorInvalid = errors.New("invalid log cursor")
	errAdminLogCursorStale   = errors.New("stale log cursor")
)

func adminLogFiles(cfg *config.Config, db *gorm.DB) ([]adminLogFileInfo, error) {
	if cfg == nil || strings.TrimSpace(cfg.LogDir) == "" {
		return nil, errors.New("log directory is not configured")
	}
	files := make([]adminLogFileInfo, 0, len(adminLogTypeFiles)+1)
	for _, logType := range []string{"access", "server", "error", "security", "debug"} {
		path, err := adminLogPath(cfg, logType)
		if err != nil {
			return nil, err
		}
		item := adminLogFileInfo{Type: logType, Filename: adminLogTypeFiles[logType]}
		if info, err := os.Lstat(path); err == nil {
			if info.Mode().IsRegular() {
				item.Available = true
				item.Size = info.Size()
				updated := info.ModTime().UTC()
				item.UpdatedAt = &updated
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		files = append(files, item)
	}
	auditPath, err := adminLogPath(cfg, "audit")
	if err != nil {
		return nil, err
	}
	auditSettings, _ := cfg.Logs.Effective("audit")
	auditInfo := adminLogFileInfo{Type: "audit", Filename: auditSettings.Filename}
	if info, statErr := os.Lstat(auditPath); statErr == nil && info.Mode().IsRegular() {
		auditInfo.Available = true
		auditInfo.Size = info.Size()
		updated := info.ModTime().UTC()
		auditInfo.UpdatedAt = &updated
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	files = append(files, auditInfo)
	return files, nil
}

func adminLogTypeOptions(files []adminLogFileInfo) []LogTypeOption {
	labels := map[string]string{"access": "Access", "server": "Server", "error": "Error", "security": "Security", "debug": "Debug", "audit": "Audit"}
	options := make([]LogTypeOption, 0, len(files))
	for _, file := range files {
		options = append(options, LogTypeOption{Value: file.Type, Label: labels[file.Type], Available: file.Available})
	}
	return options
}

func adminLogPath(cfg *config.Config, logType string) (string, error) {
	filename, ok := adminLogTypeFiles[logType]
	if logType == "audit" && cfg != nil {
		settings, found := cfg.Logs.Effective("audit")
		if found {
			filename, ok = settings.Filename, true
		}
	}
	if !ok || cfg == nil || strings.TrimSpace(cfg.LogDir) == "" {
		return "", errors.New("log file is unavailable")
	}
	if filename == "" || filepath.IsAbs(filename) || filepath.Base(filename) != filename || strings.HasPrefix(filename, "..") {
		return "", errors.New("invalid log filename")
	}
	root, err := filepath.Abs(filepath.Clean(cfg.LogDir))
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, filename)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel != filename || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid log path")
	}
	return path, nil
}

func openAdminLogFile(path string) (*os.File, os.FileInfo, error) {
	observed, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !observed.Mode().IsRegular() {
		return nil, nil, errors.New("log path is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(observed, opened) {
		_ = file.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("log path changed while opening")
	}
	return file, opened, nil
}

func truncateAdminLogFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		return errors.New("log path is not a regular file")
	}
	observed, err := os.Lstat(path)
	if err != nil || !observed.Mode().IsRegular() || !os.SameFile(opened, observed) {
		return errors.New("log path changed while opening")
	}
	return file.Truncate(0)
}

func readAdminFileLogPage(cfg *config.Config, logType string, query adminLogQuery) ([]LogEntry, string, error) {
	path, err := adminLogPath(cfg, logType)
	if err != nil {
		return nil, "", err
	}
	file, info, err := openAdminLogFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []LogEntry{}, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = file.Close() }()
	snapshot := fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
	signature := adminLogFilterSignature(logType, query)
	cursor, err := decodeAdminLogCursor(query.Cursor, logType, signature)
	if err != nil {
		return nil, "", err
	}
	upper := info.Size()
	if query.Cursor != "" {
		if cursor.Snapshot != snapshot || cursor.Offset < 0 || cursor.Offset > info.Size() {
			return nil, "", errAdminLogCursorStale
		}
		upper = cursor.Offset
	}
	entries, olderOffset, err := readAdminLogChunk(file, info.Size(), upper, query)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if olderOffset >= 0 {
		next = encodeAdminLogCursor(adminLogCursor{Version: 1, Type: logType, Filter: signature, Snapshot: snapshot, Offset: olderOffset})
	}
	return entries, next, nil
}

func readAdminLogChunk(file *os.File, fileSize, upper int64, query adminLogQuery) ([]LogEntry, int64, error) {
	lower := upper - adminLogChunkBytes
	if lower < 0 {
		lower = 0
	}
	length := upper - lower
	buffer := make([]byte, length)
	if length > 0 {
		if _, err := file.ReadAt(buffer, lower); err != nil && err != io.EOF {
			return nil, -1, err
		}
	}
	if upper < fileSize && len(buffer) > 0 && buffer[len(buffer)-1] != '\n' {
		if boundary := bytes.LastIndexByte(buffer, '\n'); boundary >= 0 {
			buffer = buffer[:boundary+1]
		} else {
			buffer = nil
		}
	}
	lines := make([]parsedAdminLogEntry, 0)
	start := 0
	for index, value := range buffer {
		if value != '\n' {
			continue
		}
		end := index + 1
		parsed := parseAdminLogLine(buffer[start:index])
		parsed.Start = lower + int64(start)
		parsed.End = lower + int64(end)
		lines = append(lines, parsed)
		start = end
	}
	if start < len(buffer) {
		parsed := parseAdminLogLine(buffer[start:])
		parsed.Start = lower + int64(start)
		parsed.End = upper
		lines = append(lines, parsed)
	}
	if lower > 0 && len(lines) > 0 {
		var prior [1]byte
		priorIsLineBreak := false
		if _, err := file.ReadAt(prior[:], lower-1); err == nil {
			priorIsLineBreak = prior[0] == '\n'
		}
		if !priorIsLineBreak {
			lines = lines[1:]
		}
	}
	entries := make([]LogEntry, 0, query.Limit)
	for index := len(lines) - 1; index >= 0; index-- {
		line := lines[index]
		if !adminLogMatches(line.Entry, line.Timestamp, query) {
			continue
		}
		if len(entries) == query.Limit {
			return entries, line.End, nil
		}
		entries = append(entries, line.Entry)
	}
	if lower > 0 && len(buffer) > 0 {
		return entries, lower, nil
	}
	if fileSize > 0 && upper == fileSize && len(buffer) == 0 {
		return entries, -1, nil
	}
	return entries, -1, nil
}

func parseAdminLogLine(raw []byte) parsedAdminLogEntry {
	line := strings.TrimSuffix(string(raw), "\r")
	line = redactAdminLogText(line)
	if line == "" {
		return parsedAdminLogEntry{Entry: LogEntry{Message: ""}}
	}
	entry := LogEntry{Message: line}
	var structured map[string]any
	if json.Unmarshal(raw, &structured) == nil && structured != nil {
		entry.Message, _ = structured["msg"].(string)
		if entry.Message == "" {
			entry.Message, _ = structured["message"].(string)
		}
		if entry.Message == "" {
			entry.Message, _ = structured["event"].(string)
		}
		entry.Message = redactAdminLogText(entry.Message)
		entry.Fields = safeAdminLogFields(structured)
		if timeValue, ok := structured["time"].(string); ok {
			if parsed, err := time.Parse(time.RFC3339Nano, timeValue); err == nil {
				parsed = parsed.UTC()
				entry.Timestamp = parsed.Format(time.RFC3339Nano)
				return parsedAdminLogEntry{Entry: entry, Timestamp: &parsed}
			}
		}
		if timeValue, ok := structured["timestamp"].(string); ok {
			if parsed, err := time.Parse(time.RFC3339Nano, timeValue); err == nil {
				parsed = parsed.UTC()
				entry.Timestamp = parsed.Format(time.RFC3339Nano)
				return parsedAdminLogEntry{Entry: entry, Timestamp: &parsed}
			}
		}
		return parsedAdminLogEntry{Entry: entry}
	}
	if parsed, rest, ok := parseAdminLogTextTimestamp(line); ok {
		entry.Timestamp = parsed.Format(time.RFC3339Nano)
		entry.Message = rest
		return parsedAdminLogEntry{Entry: entry, Timestamp: &parsed}
	}
	if match := adminLogApacheTimePattern.FindStringSubmatch(line); len(match) == 2 {
		if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", match[1]); err == nil {
			parsed = parsed.UTC()
			entry.Timestamp = parsed.Format(time.RFC3339Nano)
			return parsedAdminLogEntry{Entry: entry, Timestamp: &parsed}
		}
	}
	return parsedAdminLogEntry{Entry: entry}
}

func parseAdminLogTextTimestamp(line string) (time.Time, string, bool) {
	if len(line) < len(time.RFC3339) {
		return time.Time{}, line, false
	}
	end := strings.IndexByte(line, ' ')
	if end < 0 || end > 64 {
		return time.Time{}, line, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, line[:end])
	if err != nil {
		return time.Time{}, line, false
	}
	parsed = parsed.UTC()
	return parsed, strings.TrimSpace(line[end+1:]), true
}

func safeAdminLogFields(values map[string]any) map[string]string {
	fields := make(map[string]string)
	for key, value := range values {
		lower := strings.ToLower(key)
		if lower == "time" || lower == "timestamp" || lower == "msg" || lower == "message" {
			continue
		}
		if adminLogSensitiveField(lower) {
			fields[key] = "xxxxx"
			continue
		}
		if text, ok := value.(string); ok {
			fields[key] = redactAdminLogText(text)
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			continue
		}
		fields[key] = redactAdminLogText(string(encoded))
	}
	if len(fields) == 0 {
		return nil
	}
	return fields
}

func adminLogSensitiveField(key string) bool {
	for _, marker := range []string{"authorization", "cookie", "password", "passwd", "secret", "token", "api_key", "api-key", "private_key", "private-key", "recovery_key", "recovery-key", "totp", "session_token", "session-token", "credential"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func redactAdminLogText(value string) string {
	value = adminLogSensitiveValuePattern.ReplaceAllString(value, "$1$2xxxxx")
	return adminLogBearerPattern.ReplaceAllString(value, "Bearer xxxxx")
}

func adminLogMatches(entry LogEntry, timestamp *time.Time, query adminLogQuery) bool {
	fields := entry.Fields
	if query.Category != "" && !strings.EqualFold(fields["category"], query.Category) {
		return false
	}
	if query.Severity != "" && !adminLogSeverityMatches(fields["severity"], query.Severity) {
		return false
	}
	if query.Result != "" && !strings.EqualFold(fields["result"], query.Result) {
		return false
	}
	if query.Actor != "" && !strings.Contains(strings.ToLower(fields["actor"]), strings.ToLower(query.Actor)) {
		return false
	}
	if query.IP != "" && !strings.Contains(strings.ToLower(fields["actor"]), strings.ToLower(query.IP)) && !strings.Contains(strings.ToLower(fields["ip_address"]), strings.ToLower(query.IP)) {
		return false
	}
	if query.Since != nil || query.Until != nil {
		if timestamp == nil {
			return false
		}
		if query.Since != nil && timestamp.Before(*query.Since) {
			return false
		}
		if query.Until != nil && !timestamp.Before(*query.Until) {
			return false
		}
	}
	if query.Query == "" {
		return true
	}
	needle := strings.ToLower(query.Query)
	if strings.Contains(strings.ToLower(entry.Message), needle) {
		return true
	}
	for key, value := range entry.Fields {
		if strings.Contains(strings.ToLower(key), needle) || strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func adminLogSeverityMatches(actual, requested string) bool {
	if strings.EqualFold(actual, requested) {
		return true
	}
	return strings.EqualFold(requested, "warn") && strings.EqualFold(actual, "warning")
}

func adminLogExportValues(query adminLogQuery) url.Values {
	values := url.Values{}
	if query.Query != "" {
		values.Set("q", query.Query)
	}
	if query.Category != "" {
		values.Set("category", query.Category)
	}
	if query.Severity != "" {
		values.Set("severity", query.Severity)
	}
	if query.Result != "" {
		values.Set("result", query.Result)
	}
	if query.Actor != "" {
		values.Set("actor", query.Actor)
	}
	if query.IP != "" {
		values.Set("ip", query.IP)
	}
	if query.Since != nil {
		values.Set("since", query.Since.Format(time.RFC3339Nano))
	}
	if query.Until != nil {
		values.Set("until", query.Until.Format(time.RFC3339Nano))
	}
	return values
}

func cloneURLValues(values url.Values) url.Values {
	clone := make(url.Values, len(values))
	for key, items := range values {
		clone[key] = append([]string(nil), items...)
	}
	return clone
}

func adminLogOneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}

func readAdminAuditPage(cfg *config.Config, logType string, query adminLogQuery) ([]LogEntry, string, error) {
	return readAdminFileLogPage(cfg, logType, query)
}

func streamAdminAuditDownload(w http.ResponseWriter, r *http.Request, cfg *config.Config) error {
	path, err := adminLogPath(cfg, "audit")
	if err != nil {
		return err
	}
	file, info, err := openAdminLogFile(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	query, err := parseAdminLogQuery(r)
	if err != nil {
		return err
	}
	var currentEntries []LogEntry
	if query.Range == "current" {
		currentEntries, _, err = readAdminAuditPage(cfg, "audit", query)
		if err != nil {
			return err
		}
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		return errors.New("unsupported audit export format")
	}
	filename := filepath.Base(path)
	contentType := "application/x-ndjson; charset=utf-8"
	if format == "csv" {
		filename = strings.TrimSuffix(filename, filepath.Ext(filename)) + ".csv"
		contentType = "text/csv; charset=utf-8"
	}
	setAdminLogDownloadHeaders(w, filename, contentType)
	if r.Method == http.MethodHead {
		if format == "json" && query.Range == "full" {
			w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		}
		return nil
	}
	w.WriteHeader(http.StatusOK)
	if query.Range == "current" {
		return writeCurrentAuditExport(w, file, currentEntries, format)
	}
	if query.Range == "full" {
		query = adminLogQuery{Limit: adminLogPageDefaultLimit}
	}
	if format == "csv" {
		return writeAuditCSV(w, file, query)
	}
	if !hasAdminLogFilters(query) {
		_, err = io.Copy(w, file)
		return err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		parsed := parseAdminLogLine(line)
		if adminLogMatches(parsed.Entry, parsed.Timestamp, query) {
			if _, err := w.Write(append(line, '\n')); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func writeCurrentAuditExport(destination io.Writer, file *os.File, entries []LogEntry, format string) error {
	if len(entries) == 0 {
		return nil
	}
	wanted := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		wanted[entry.Fields["id"]] = struct{}{}
	}
	lines := make(map[string][]byte, len(entries))
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		parsed := parseAdminLogLine(line)
		id := parsed.Entry.Fields["id"]
		if _, ok := wanted[id]; ok {
			lines[id] = line
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	var buffer bytes.Buffer
	for _, entry := range entries {
		line := lines[entry.Fields["id"]]
		if len(line) > 0 {
			buffer.Write(line)
			buffer.WriteByte('\n')
		}
	}
	if strings.EqualFold(format, "csv") {
		return writeAuditCSV(destination, &buffer, adminLogQuery{})
	}
	_, err := io.Copy(destination, &buffer)
	return err
}

func hasAdminLogFilters(query adminLogQuery) bool {
	return query.Query != "" || query.Category != "" || query.Severity != "" || query.Result != "" || query.Actor != "" || query.IP != "" || query.Since != nil || query.Until != nil
}

func writeAuditCSV(destination io.Writer, source io.Reader, query adminLogQuery) error {
	writer := csv.NewWriter(destination)
	if err := writer.Write([]string{"time", "event", "category", "severity", "actor_type", "actor_id", "ip", "result", "target", "details", "source"}); err != nil {
		return err
	}
	scanner := bufio.NewScanner(source)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		parsed := parseAdminLogLine(line)
		if !adminLogMatches(parsed.Entry, parsed.Timestamp, query) {
			continue
		}
		var record struct {
			Time     string `json:"time"`
			Event    string `json:"event"`
			Category string `json:"category"`
			Severity string `json:"severity"`
			Actor    struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				IP   string `json:"ip"`
			} `json:"actor"`
			Result  string `json:"result"`
			Target  any    `json:"target"`
			Details any    `json:"details"`
			Source  string `json:"source"`
		}
		if err := json.Unmarshal(line, &record); err != nil {
			return err
		}
		target, _ := json.Marshal(record.Target)
		details, _ := json.Marshal(record.Details)
		if err := writer.Write([]string{record.Time, record.Event, record.Category, record.Severity, record.Actor.Type, record.Actor.ID, record.Actor.IP, record.Result, string(target), string(details), record.Source}); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	writer.Flush()
	return writer.Error()
}

func setAdminLogDownloadHeaders(w http.ResponseWriter, filename, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(filename)+"\"")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func adminLogPageNotice(code string) string {
	return map[string]string{"cleared": "The selected log was cleared."}[code]
}

func adminLogPageError(code string) string {
	return map[string]string{"invalid": "This log cannot be cleared.", "confirmation": "Enter CLEAR exactly to clear this log.", "unavailable": "The selected log could not be cleared."}[code]
}

func redirectAdminLogAction(w http.ResponseWriter, r *http.Request, cfg *config.Config, logType, status string) {
	path := pagePath(r, cfg, "/server/"+cfgPath(r)+"/logs/"+url.PathEscape(logType))
	query := url.Values{}
	if status == "cleared" {
		query.Set("notice", status)
	} else {
		query.Set("error", status)
	}
	http.Redirect(w, r, path+"?"+query.Encode(), http.StatusSeeOther)
}
