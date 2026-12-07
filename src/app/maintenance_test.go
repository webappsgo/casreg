package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMaintenanceHandlerServesSafeHealthFormatsAndBlocksOtherRoutes(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_connection", "Database is unavailable.", time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), 30*time.Second)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	metadata := MaintenanceMetadata{ApplicationName: "Casreg", Tagline: "Registry", Description: "Public image registry", Version: "1.2.3", Commit: "abc123", BuildDate: "2026-12-01", StartedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), AdminPath: "ops"}
	handler := MaintenanceHandler(next, state, "development", "v3", 30*time.Second, metadata)
	tests := []struct {
		name        string
		path        string
		accept      string
		contentType string
		contains    []string
	}{
		{name: "browser dashboard", path: "/server/healthz", accept: "text/html", contentType: "text/html; charset=utf-8", contains: []string{"Maintenance mode", "database_connection", "development", "Operator guidance"}},
		{name: "versioned json", path: "/api/v3/server/healthz", accept: "application/json", contentType: "application/json; charset=utf-8", contains: []string{`"project":{"description":"Public image registry","name":"Casreg","tagline":"Registry"}`, `"status":"maintenance"`, `"version":"1.2.3"`, `"go_version":"go`, `"mode":"development"`, `"build":{"commit":"abc123","date":"2026-12-01"}`, `"checks":{"config":"ok","database":"error","disk":"ok"}`, `"attempts":0`}},
		{name: "versioned text", path: "/api/v3/server/healthz.txt", accept: "application/json", contentType: "text/plain; charset=utf-8", contains: []string{"project.name: Casreg", "status: maintenance", "version: 1.2.3", "self_healing.enabled: true", "checks.database: error"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body=%s", response.Code, response.Body.String())
			}
			if response.Header().Get("Content-Type") != test.contentType || response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("X-Maintenance-Reason") != "database_connection" || response.Header().Get("Retry-After") == "" {
				t.Fatalf("unexpected maintenance headers: %#v", response.Header())
			}
			for _, value := range test.contains {
				if !strings.Contains(response.Body.String(), value) {
					t.Errorf("response lacks %q: %s", value, response.Body.String())
				}
			}
		})
	}
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/users/settings", nil))
	if blocked.Code != http.StatusServiceUnavailable || blocked.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(blocked.Body.String(), `"error":"MAINTENANCE"`) {
		t.Fatalf("blocked route response status=%d headers=%v body=%s", blocked.Code, blocked.Header(), blocked.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(blocked.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["details"] == nil || body["message"] == nil {
		t.Fatalf("maintenance response lacks canonical details: %#v", body)
	}
}

func TestMaintenanceDashboardIsNarrowReadOnlyAndDatabaseIndependent(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_connection", "Database is unavailable.", time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), 30*time.Second)
	handler := MaintenanceHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("dashboard called the application router") }), state, "production", "v1", 30*time.Second, MaintenanceMetadata{AdminPath: "ops", BaseURLPrefix: "/registry"})
	request := httptest.NewRequest(http.MethodGet, "/registry/server/ops/maintenance", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("dashboard status=%d content-type=%q body=%s", response.Code, response.Header().Get("Content-Type"), body)
	}
	for _, want := range []string{"database_connection", "Database is unavailable.", "2026-12-03T12:00:00Z", "Operator guidance", "maintenance CLI"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard lacks %q: %s", want, body)
		}
	}
	for _, forbidden := range []string{"production", "config_dir", "server.yml", "secret", "password", "database_url", "/root/", "<form", "<button"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(forbidden)) {
			t.Errorf("dashboard includes prohibited content %q: %s", forbidden, body)
		}
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/registry/server/ops/maintenance", nil))
	if post.Code != http.StatusServiceUnavailable || !strings.Contains(post.Body.String(), `"error":"MAINTENANCE"`) {
		t.Fatalf("dashboard mutation status=%d body=%s", post.Code, post.Body.String())
	}
	wrongAdminPath := httptest.NewRecorder()
	handler.ServeHTTP(wrongAdminPath, httptest.NewRequest(http.MethodGet, "/registry/server/administration/maintenance", nil))
	if wrongAdminPath.Code != http.StatusServiceUnavailable || strings.Contains(wrongAdminPath.Body.String(), "Operator guidance") {
		t.Fatalf("wrong dashboard path was not blocked: status=%d body=%s", wrongAdminPath.Code, wrongAdminPath.Body.String())
	}
}

func TestMaintenanceDashboardUsesAuthenticatedRouterWhenDatabaseIsAvailable(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_write", "Database writes are unavailable.", time.Now().UTC(), time.Minute)
	state.SetReadOnlyAvailable(state.Generation(), true)
	called := 0
	handler := MaintenanceHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}), state, "production", "v1", time.Minute, MaintenanceMetadata{AdminPath: "ops"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/ops/maintenance", nil))
	if called != 1 || response.Code != http.StatusOK {
		t.Fatalf("dashboard did not reach authenticated router: called=%d status=%d body=%s", called, response.Code, response.Body.String())
	}
}

func TestMaintenanceHealthRouteHonorsBaseURLPrefix(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_connection", "Database is unavailable.", time.Now().UTC(), time.Minute)
	handler := MaintenanceHandler(nil, state, "production", "v1", time.Minute, MaintenanceMetadata{BaseURLPrefix: "/registry"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/registry/api/v1/server/healthz.txt", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "status: maintenance") {
		t.Fatalf("prefixed health response status=%d type=%q body=%s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestMaintenanceAllowsOnlyReadMethodsWhenReadPolicyAllows(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("filesystem_write", "Required storage is read-only.", time.Now().UTC(), time.Minute)
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	handler := MaintenanceHandler(next, state, "production", "v1", time.Minute)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "/registries", nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("read method %s status=%d, want application response", method, response.Code)
		}
	}
	if called != 2 {
		t.Fatalf("read routes reached application %d times, want 2", called)
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/registries", nil))
	if post.Code != http.StatusServiceUnavailable || !strings.Contains(post.Body.String(), `"error":"MAINTENANCE"`) || called != 2 {
		t.Fatalf("mutation was not blocked: status=%d called=%d body=%s", post.Code, called, post.Body.String())
	}
	generation := state.Generation()
	if !state.SetReadOnlyAvailable(generation, false) {
		t.Fatal("current generation read policy was not updated")
	}
	blockedRead := httptest.NewRecorder()
	handler.ServeHTTP(blockedRead, httptest.NewRequest(http.MethodGet, "/registries", nil))
	if blockedRead.Code != http.StatusServiceUnavailable || called != 2 {
		t.Fatalf("read route ignored unavailable database/cache policy: status=%d called=%d", blockedRead.Code, called)
	}
}

func TestMaintenanceHTMLContainsOnlySafeDiagnostics(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("database_write", `<script>alert("private")</script>`, time.Now().UTC(), time.Minute)
	handler := MaintenanceHandler(nil, state, "production", "v1", time.Minute)
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(body, "&lt;script&gt;") || strings.Contains(body, "<script>") {
		t.Fatalf("maintenance HTML status=%d did not escape message: %s", response.Code, body)
	}
	for _, forbidden := range []string{"/root/", "server.yml", "secret", "password", "database_url", "logs", "<form", "<button"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("maintenance HTML contains forbidden item %q: %s", forbidden, body)
		}
	}
}

func TestMaintenanceStateRetryExhaustionRecoveryAndConcurrentSnapshots(t *testing.T) {
	state := &MaintenanceState{}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	state.Enter("disk_full", "Disk pressure.", now, 30*time.Second)
	state.Enter("disk_full", "Disk still full.", now.Add(time.Minute), 30*time.Second)
	snapshot := state.Snapshot()
	if !snapshot.Active || snapshot.Since != now || snapshot.Message != "Disk still full." || snapshot.SelfHealing.Attempts != 0 {
		t.Fatalf("same-cause update reset maintenance state: %+v", snapshot)
	}
	generation := state.Generation()
	if state.RecordAttempt(generation, false, now.Add(time.Minute), 30*time.Second, 2) {
		t.Fatal("failed attempt reported recovery")
	}
	if state.Snapshot().SelfHealing.Exhausted {
		t.Fatal("retry exhausted before configured limit")
	}
	if state.RecordAttempt(generation, false, now.Add(2*time.Minute), 30*time.Second, 2) {
		t.Fatal("failed attempt reported recovery")
	}
	snapshot = state.Snapshot()
	if !snapshot.SelfHealing.Exhausted || snapshot.SelfHealing.Enabled || snapshot.SelfHealing.Attempts != 2 || snapshot.SelfHealing.NextAttempt != nil {
		t.Fatalf("retry exhaustion state incorrect: %+v", snapshot.SelfHealing)
	}
	if state.RecordAttempt(generation, true, now.Add(3*time.Minute), 30*time.Second, 2) || !state.Snapshot().Active {
		t.Fatal("successful retry cleared an exhausted maintenance incident without an operator restart")
	}
	state.Enter("filesystem_write", "Retrying.", now, time.Second)
	generation = state.Generation()
	if state.RecordAttempt(generation-1, false, now, time.Second, 0) || state.Snapshot().SelfHealing.Attempts != 0 {
		t.Fatal("stale retry result changed the current maintenance incident")
	}
	var wait sync.WaitGroup
	for index := 0; index < 16; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for range 25 {
				_ = state.Snapshot()
				state.RecordAttempt(generation, false, now, time.Second, 0)
			}
		}()
	}
	wait.Wait()
	if got := state.Snapshot().SelfHealing.Attempts; got != 16*25 {
		t.Fatalf("concurrent retry count = %d, want %d", got, 16*25)
	}
	state.Reset()
	if state.Snapshot().Active {
		t.Fatal("reset left maintenance active")
	}
}

func TestMaintenanceHandlerHealthHeadAndInactivePassThrough(t *testing.T) {
	state := &MaintenanceState{}
	state.Enter("filesystem_read", "Required file unavailable.", time.Now().UTC(), time.Minute)
	handler := MaintenanceHandler(http.NotFoundHandler(), state, "unknown", "v1", time.Minute)
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/server/healthz", nil))
	if head.Code != http.StatusServiceUnavailable || head.Body.Len() != 0 || head.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("health HEAD status=%d type=%q body=%q", head.Code, head.Header().Get("Content-Type"), head.Body.String())
	}
	notAllowed := httptest.NewRecorder()
	handler.ServeHTTP(notAllowed, httptest.NewRequest(http.MethodPost, "/server/healthz", nil))
	if notAllowed.Code != http.StatusServiceUnavailable || notAllowed.Header().Get("Allow") != "GET, HEAD" || !strings.Contains(notAllowed.Body.String(), `"error":"MAINTENANCE"`) {
		t.Fatalf("health POST status=%d allow=%q body=%s", notAllowed.Code, notAllowed.Header().Get("Allow"), notAllowed.Body.String())
	}
	state.Reset()
	passThrough := httptest.NewRecorder()
	handler.ServeHTTP(passThrough, httptest.NewRequest(http.MethodGet, "/users/settings", nil))
	if passThrough.Code != http.StatusNotFound {
		t.Fatalf("inactive maintenance middleware status=%d, want pass-through 404", passThrough.Code)
	}
}
