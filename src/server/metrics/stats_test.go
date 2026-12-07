package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestStatsTracksRequestsConnectionsAndRollingWindow(t *testing.T) {
	stats := NewStats()
	base := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{base.Add(-23 * time.Hour), base.Add(-24 * time.Hour), base} {
		stats.record(httptest.NewRequest(http.MethodGet, "/app", nil), at)
	}
	snapshot := stats.Snapshot(base)
	if snapshot.RequestsTotal != 3 || snapshot.Requests24h != 2 || snapshot.ActiveConnections != 0 {
		t.Fatalf("snapshot = %+v, want total=3, last day=2, in-flight=0", snapshot)
	}
}

func TestStatsMiddlewareRecordsCompletedRequests(t *testing.T) {
	stats := NewStats()
	handler := stats.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if got := stats.Snapshot(time.Now()).ActiveConnections; got != 1 {
			t.Errorf("in-flight requests = %d inside handler, want 1", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/private/path/123", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("response status = %d, want 204", response.Code)
	}
	if got := stats.Snapshot(time.Now()).RequestsTotal; got != 1 {
		t.Fatalf("request total = %d, want 1", got)
	}
	if got := stats.Snapshot(time.Now()).ActiveConnections; got != 0 {
		t.Fatalf("in-flight requests after handler = %d, want 0", got)
	}
}

func TestStatsExcludeHealthAndMetricsScrapes(t *testing.T) {
	stats := NewStats()
	for _, path := range []string{"/server/healthz", "/api/v1/server/healthz", "/metrics", "/server/metrics/prometheus", "/api/v1/server/metrics", "/api/v1/server/metrics/grafana"} {
		handler := stats.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	if got := stats.Snapshot(time.Now()).RequestsTotal; got != 0 {
		t.Fatalf("health and metrics request total = %d, want 0", got)
	}
}

func TestStatsPersistAndRestoreCounters(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/stats.db"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.RequestCounter{}); err != nil {
		t.Fatal(err)
	}
	first := NewStats()
	if err := first.Start(db); err != nil {
		t.Fatal(err)
	}
	tracked := first.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tracked.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/images", nil))
	if err := first.Stop(); err != nil {
		t.Fatalf("flush on stop: %v", err)
	}
	second := NewStats()
	if err := second.Start(db); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := second.Stop(); err != nil {
			t.Errorf("stop restored collector: %v", err)
		}
	}()
	snapshot := second.Snapshot(time.Now())
	if snapshot.RequestsTotal != 1 || snapshot.Requests24h != 1 {
		t.Fatalf("restored snapshot = %+v, want total=1, last day=1", snapshot)
	}
}

func TestStatsRegistersProjectCountersInOrder(t *testing.T) {
	stats := NewStats()
	if err := stats.RegisterStat("images_total", func() uint64 { return 12 }); err != nil {
		t.Fatal(err)
	}
	if err := stats.RegisterStat("images_active", func() uint64 { return 3 }); err != nil {
		t.Fatal(err)
	}
	snapshot := stats.Snapshot(time.Now())
	if len(snapshot.ProjectStats) != 2 || snapshot.ProjectStats[0] != (ProjectStat{Key: "images_total", Value: 12}) || snapshot.ProjectStats[1] != (ProjectStat{Key: "images_active", Value: 3}) {
		t.Fatalf("project stats = %+v, want registration order and values", snapshot.ProjectStats)
	}
}

func TestStatsRejectsInvalidAndDuplicateProjectCounters(t *testing.T) {
	stats := NewStats()
	invalid := []string{"", "Requests_total", "requests_total", "active_connections", "users", "users.total", "images_24h_extra", "image__total"}
	for _, key := range invalid {
		if err := stats.RegisterStat(key, func() uint64 { return 1 }); err == nil {
			t.Errorf("RegisterStat(%q) succeeded, want validation error", key)
		}
	}
	if err := stats.RegisterStat("images_total", func() uint64 { return 1 }); err != nil {
		t.Fatal(err)
	}
	if err := stats.RegisterStat("images_total", func() uint64 { return 2 }); err == nil {
		t.Fatal("duplicate project statistic registration succeeded")
	}
	if err := stats.RegisterStat("images_active", nil); err == nil {
		t.Fatal("nil project statistic callback registration succeeded")
	}
}
