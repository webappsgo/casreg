package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminLogPageFiltersNewestFirstAndBindsCursor(t *testing.T) {
	logDir := t.TempDir()
	content := strings.Join([]string{
		`{"time":"2026-11-01T00:00:00Z","level":"info","msg":"older"}`,
		`{"time":"2026-11-01T00:01:00Z","level":"info","msg":"needle middle","password":"hidden"}`,
		`{"time":"2026-11-01T00:02:00Z","level":"info","msg":"newest","authorization":"Bearer private"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logDir, "server.log"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{LogDir: logDir}
	query := adminLogQuery{Limit: 2}
	first, cursor, err := readAdminFileLogPage(cfg, "server", query)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].Message != "newest" || first[1].Message != "needle middle" || cursor == "" {
		t.Fatalf("unexpected first page: entries=%+v cursor=%q", first, cursor)
	}
	if first[0].Fields["authorization"] != "xxxxx" || first[1].Fields["password"] != "xxxxx" {
		t.Fatalf("structured secrets were not redacted: %+v", first)
	}
	query.Cursor = cursor
	second, next, err := readAdminFileLogPage(cfg, "server", query)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 || second[0].Message != "older" || next != "" {
		t.Fatalf("unexpected second page: entries=%+v cursor=%q", second, next)
	}
	query.Cursor = cursor
	query.Query = "needle"
	if _, _, err := readAdminFileLogPage(cfg, "server", query); err != errAdminLogCursorInvalid {
		t.Fatalf("cursor reused with different filters: got %v", err)
	}
}

func TestAdminLogPathAllowlistAndSnapshotValidation(t *testing.T) {
	cfg := &config.Config{LogDir: t.TempDir()}
	if _, err := adminLogPath(cfg, "../secret"); err == nil {
		t.Fatal("path traversal log type was accepted")
	}
	path, err := adminLogPath(cfg, "access")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	query := adminLogQuery{Limit: 1}
	_, cursor, err := readAdminFileLogPage(cfg, "access", query)
	if err != nil || cursor != "" {
		t.Fatalf("unexpected single-entry page cursor=%q error=%v", cursor, err)
	}
	query.Cursor = encodeAdminLogCursor(adminLogCursor{Version: 1, Type: "access", Filter: adminLogFilterSignature("access", query), Offset: 1, Snapshot: "stale"})
	if _, _, err := readAdminFileLogPage(cfg, "access", query); err != errAdminLogCursorStale {
		t.Fatalf("stale snapshot cursor error=%v", err)
	}
}

func TestAdminLogsAPIRequiresAdminContext(t *testing.T) {
	router := chi.NewRouter()
	router.Get("/logs/{type}", AdminLogsEntriesAPI(&config.Config{LogDir: t.TempDir()}, nil))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/logs/server", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminLogUTCFilterParsing(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/logs?since=2026-11-01T00:00:00Z&until=2026-11-02T00:00:00Z&limit=500", nil)
	query, err := parseAdminLogQuery(request)
	if err != nil || query.Limit != 500 || query.Since == nil || query.Until == nil || !query.Since.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("valid UTC filters rejected: query=%+v error=%v", query, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/logs?since=2026-11-01T01:00:00%2B01:00", nil)
	if _, err := parseAdminLogQuery(request); err == nil {
		t.Fatal("non-UTC RFC3339 timestamp was accepted")
	}
}

func TestAuditLogViewerReadsConfiguredAuthoritativeFile(t *testing.T) {
	logDir := t.TempDir()
	cfg := &config.Config{LogDir: logDir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Audit.Filename = "events.jsonl"
	content := "{\"id\":\"01JHZQ8M3K5N7P9R2T4V6W8X0Y\",\"time\":\"2026-12-03T08:09:10.123Z\",\"event\":\"admin.login\",\"category\":\"authentication\",\"severity\":\"info\",\"actor\":{\"type\":\"admin\",\"id\":\"7\",\"ip\":\"192.0.2.5\"},\"result\":\"success\",\"prev\":\"" + strings.Repeat("0", 64) + "\"}\n"
	if err := os.WriteFile(filepath.Join(logDir, "events.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, cursor, err := readAdminAuditPage(cfg, "audit", adminLogQuery{Limit: 10})
	if err != nil || cursor != "" || len(entries) != 1 {
		t.Fatalf("authoritative audit file was not paginated: entries=%+v cursor=%q err=%v", entries, cursor, err)
	}
	if entries[0].Message != "admin.login" || entries[0].Timestamp != "2026-12-03T08:09:10.123Z" || entries[0].Fields["category"] != "authentication" {
		t.Fatalf("audit record was not parsed for the server page: %+v", entries[0])
	}
	response := httptest.NewRecorder()
	if err := streamAdminAuditDownload(response, httptest.NewRequest(http.MethodGet, "/logs/audit/download", nil), cfg); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Body.String() != content || !strings.Contains(response.Header().Get("Content-Disposition"), "events.jsonl") {
		t.Fatalf("audit download did not preserve source bytes: status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestAuditExportSupportsFilteredCSVAndCurrentPage(t *testing.T) {
	logDir := t.TempDir()
	cfg := &config.Config{LogDir: logDir, Logs: config.DefaultLogsConfig()}
	lines := []string{
		`{"id":"01JHZQ8M3K5N7P9R2T4V6W8X0Y","time":"2026-12-03T08:09:10.123Z","event":"admin.login","category":"authentication","severity":"info","actor":{"type":"admin","id":"7","ip":"192.0.2.5"},"result":"success","prev":"` + strings.Repeat("0", 64) + `"}`,
		`{"id":"01JHZQ8M3K5N7P9R2T4V6W8X0Z","time":"2026-12-03T08:10:10.123Z","event":"security.blocked","category":"security","severity":"warn","actor":{"type":"anonymous","ip":"192.0.2.6"},"result":"failure","prev":"` + strings.Repeat("1", 64) + `"}`,
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logDir, "audit.log"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/logs/audit/download?format=csv&category=authentication", nil)
	response := httptest.NewRecorder()
	if err := streamAdminAuditDownload(response, request, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response.Header().Get("Content-Type"), "text/csv") || !strings.Contains(response.Body.String(), "admin.login") || strings.Contains(response.Body.String(), "security.blocked") {
		t.Fatalf("filtered CSV export is incorrect: headers=%v body=%q", response.Header(), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/logs/audit/download?range=current&limit=1", nil)
	response = httptest.NewRecorder()
	if err := streamAdminAuditDownload(response, request, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Body.String(), "admin.login") || !strings.Contains(response.Body.String(), "security.blocked") {
		t.Fatalf("current page export did not match newest-first view: %q", response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/logs/audit/download?range=full", nil)
	response = httptest.NewRecorder()
	if err := streamAdminAuditDownload(response, request, cfg); err != nil {
		t.Fatal(err)
	}
	if response.Body.String() != content {
		t.Fatalf("full export changed source JSONL: %q", response.Body.String())
	}
}

func TestAdminLogCursorResponseUsesNullForFinalPage(t *testing.T) {
	if got := nullableAdminLogCursor(""); got != nil {
		t.Fatalf("empty cursor response = %#v, want null", got)
	}
	if got := nullableAdminLogCursor("opaque"); got != "opaque" {
		t.Fatalf("non-empty cursor response = %#v, want opaque cursor", got)
	}
}

func TestAdminLogRoutesRequireAuthenticationAndServePages(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	logDir := t.TempDir()
	cfg.LogDir = logDir
	content := "{\"time\":\"2026-12-04T12:00:00Z\",\"level\":\"info\",\"msg\":\"ready\"}\n"
	if err := os.WriteFile(filepath.Join(logDir, "server.log"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	api := chi.NewRouter()
	api.Get("/api/v1/logs", AdminLogsListAPI(cfg, db))
	api.Get("/api/v1/logs/{type}", AdminLogsEntriesAPI(cfg, db))
	api.Get("/api/v1/logs/{type}/download", AdminLogsDownloadAPI(cfg, db))
	apiHandler := middleware.AdminAuthenticate(cfg, db)(api)
	for _, test := range []struct {
		path string
		want int
	}{
		{path: "/api/v1/logs", want: http.StatusUnauthorized},
		{path: "/api/v1/logs/server", want: http.StatusUnauthorized},
		{path: "/api/v1/logs/server/download", want: http.StatusUnauthorized},
	} {
		response := httptest.NewRecorder()
		apiHandler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.want {
			t.Fatalf("unauthenticated GET %s status=%d body=%s", test.path, response.Code, response.Body.String())
		}
	}
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		apiHandler.ServeHTTP(res, req)
		return res
	}
	list := request("/api/v1/logs")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"server.log"`) {
		t.Fatalf("admin log listing status=%d body=%s", list.Code, list.Body.String())
	}
	entries := request("/api/v1/logs/server")
	var payload struct {
		Data struct {
			Entries []LogEntry `json:"entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(entries.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if entries.Code != http.StatusOK || len(payload.Data.Entries) != 1 || payload.Data.Entries[0].Message != "ready" {
		t.Fatalf("admin log entries status=%d body=%s", entries.Code, entries.Body.String())
	}
	download := request("/api/v1/logs/server/download")
	if download.Code != http.StatusOK || download.Body.String() != content || download.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin log download status=%d headers=%v body=%q", download.Code, download.Header(), download.Body.String())
	}

	pages := chi.NewRouter()
	pages.Get("/server/administration/logs", AdminLogsPage(cfg, db, server.Assets, "Casreg", "Registry"))
	pages.Get("/server/administration/logs/{type}", AdminLogViewPage(cfg, db, server.Assets, "Casreg", "Registry"))
	protected := protectedAdminPage(cfg, db, pages)
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/server/administration/logs", want: "Choose a log type"},
		{path: "/server/administration/logs/server", want: "ready"},
	} {
		req := httptest.NewRequest(http.MethodGet, test.path, nil)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, req)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) {
			t.Fatalf("admin page GET %s status=%d body=%s", test.path, response.Code, response.Body.String())
		}
	}
}

func TestAdminLogDeleteAndFilterHelpers(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.LogDir = t.TempDir()
	path := filepath.Join(cfg.LogDir, "server.log")
	if err := os.WriteFile(path, []byte("one log entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Delete("/api/v1/logs/{type}", AdminLogsDeleteAPI(cfg, db))
	api := middleware.AdminAuthenticate(cfg, db)(router)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/logs/server", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	contents, err := os.ReadFile(path)
	if err != nil || response.Code != http.StatusOK || len(contents) != 0 {
		t.Fatalf("log delete status=%d contents=%q error=%v body=%s", response.Code, contents, err, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/logs/audit", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("audit log delete status=%d body=%s", response.Code, response.Body.String())
	}

	since := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	query := adminLogQuery{Query: "search", Category: "security", Severity: "warning", Result: "blocked", Actor: "admin", IP: "192.0.2.1", Since: &since, Until: &until}
	values := adminLogExportValues(query)
	if values.Get("q") != "search" || values.Get("category") != "security" || values.Get("severity") != "warning" || values.Get("result") != "blocked" || values.Get("actor") != "admin" || values.Get("ip") != "192.0.2.1" || values.Get("since") == "" || values.Get("until") == "" {
		t.Fatalf("admin log export filters = %v", values)
	}
	source := url.Values{"q": {"one", "two"}}
	cloned := cloneURLValues(source)
	cloned.Set("q", "changed")
	if source.Get("q") != "one" || !adminLogSeverityMatches("WARNING", "warn") || adminLogSeverityMatches("error", "warn") {
		t.Fatalf("log filter helpers did not preserve isolated values or warning aliases: source=%v clone=%v", source, cloned)
	}
}

func TestAdminLogsClearWebActionRequiresTypedConfirmation(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.LogDir = t.TempDir()
	path := filepath.Join(cfg.LogDir, "server.log")
	if err := os.WriteFile(path, []byte("clear me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Post("/server/administration/logs/{type}/clear", AdminLogsClearWebAction(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"confirm": {"CLEAR"}, "csrf_token": {csrf}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/logs/server/clear", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	contents, err := os.ReadFile(path)
	if err != nil || response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=cleared") || len(contents) != 0 {
		t.Fatalf("clear action status=%d location=%q contents=%q error=%v", response.Code, response.Header().Get("Location"), contents, err)
	}

	values.Set("confirm", "wrong")
	request = httptest.NewRequest(http.MethodPost, "/server/administration/logs/server/clear", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "error=confirmation") {
		t.Fatalf("unconfirmed clear status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
}
