package metrics

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

type hijackMetricsTestWriter struct {
	*httptest.ResponseRecorder
	called bool
}

func (w *hijackMetricsTestWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.called = true
	server, client := net.Pipe()
	_ = client.Close()
	return server, bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server)), nil
}

func TestExporterMiddlewarePreservesHijackerCapability(t *testing.T) {
	exporter := NewExporter("1.2.3", "abc1234", "2026-12-01", time.Now(), nil)
	underlying := &hijackMetricsTestWriter{ResponseRecorder: httptest.NewRecorder()}
	handler := exporter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("metrics response writer does not expose http.Hijacker")
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Fatalf("hijack response: %v", err)
		}
		_ = conn.Close()
	}))
	handler.ServeHTTP(underlying, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if !underlying.called {
		t.Fatal("metrics response writer did not forward Hijack")
	}
}

func TestExporterRecordsLowCardinalityHTTPMetrics(t *testing.T) {
	exporter := NewExporter("1.2.3", "abc1234", "2026-12-01", time.Now(), nil)
	exporter.RecordAuthAttempt("password", "success")
	exporter.RecordSchedulerTaskStarted("cleanup")
	exporter.RecordSchedulerTask("cleanup", "success", 250*time.Millisecond)
	exporter.RecordSchedulerTaskStarted("task-with-arbitrary-id")
	exporter.RecordSchedulerTask("task-with-arbitrary-id", "failed", time.Second)
	exporter.RecordRateLimit("per_ip", "limited")
	exporter.RecordCacheHit("rate_limit")
	exporter.RecordCacheMiss("rate_limit")
	exporter.RecordCacheEviction("rate_limit")
	exporter.SetCacheSize("rate_limit", 12)
	router := chi.NewRouter()
	router.Use(exporter.Middleware)
	router.Post("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("created"))
	})
	request := httptest.NewRequest(http.MethodPost, "/users/12345", strings.NewReader("payload"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("response status = %d", response.Code)
	}
	metricsResponse := httptest.NewRecorder()
	exporter.Handler().ServeHTTP(metricsResponse, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := metricsResponse.Body.String()
	for _, value := range []string{
		`casreg_http_requests_total{method="POST",path="/users/{id}",status="201"} 1`,
		`casreg_http_request_duration_seconds_count{method="POST",path="/users/{id}"} 1`,
		`casreg_http_request_size_bytes_count{method="POST",path="/users/{id}"} 1`,
		`casreg_http_response_size_bytes_count{method="POST",path="/users/{id}"} 1`,
		"casreg_http_active_requests 0",
		`casreg_auth_attempts_total{method="password",status="success"} 1`,
		`casreg_scheduler_tasks_total{status="success",task="cleanup"} 1`,
		`casreg_scheduler_tasks_total{status="error",task="other"} 1`,
		`casreg_scheduler_task_duration_seconds_count{task="cleanup"} 1`,
		`casreg_scheduler_tasks_running{task="cleanup"} 0`,
		`casreg_scheduler_last_run_timestamp{task="cleanup"}`,
		`casreg_ratelimit_requests_total{limit="per_ip",status="limited"} 1`,
		`casreg_ratelimit_blocked_total{limit="per_ip"} 1`,
		`casreg_cache_hits_total{cache="rate_limit"} 1`,
		`casreg_cache_misses_total{cache="rate_limit"} 1`,
		`casreg_cache_evictions_total{cache="rate_limit"} 1`,
		`casreg_cache_size{cache="rate_limit"} 12`,
	} {
		if !strings.Contains(body, value) {
			t.Errorf("metrics output missing %q:\n%s", value, body)
		}
	}
}

func TestExporterRecordsDatabaseOperations(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		ID uint
	}
	if err := db.AutoMigrate(&row{}, &model.UserSession{}, &model.AdminSession{}); err != nil {
		t.Fatal(err)
	}
	exporter := NewExporter("1", "abc", "date", time.Now(), db)
	now := time.Now()
	if err := db.Create(&model.UserSession{UserID: 1, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&row{}).Error; err != nil {
		t.Fatal(err)
	}
	var rows []row
	if err := db.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	exporter.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, expected := range []string{
		`casreg_db_queries_total{operation="insert",table="rows"} 1`,
		`casreg_db_queries_total{operation="select",table="rows"} 1`,
		`casreg_db_query_duration_seconds_count{operation="select",table="rows"} 1`,
		"casreg_auth_sessions_active 1",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("database metrics missing %q:\n%s", expected, response.Body.String())
		}
	}
}

func TestExporterRecordsBusinessMetrics(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Token{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	user := model.User{Username: "metrics-user", Email: "metrics@example.test", PasswordHash: "hash", LastLogin: &now}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Token{UserID: user.ID, Name: "active", TokenHash: model.HashToken(testutil.Credential(t, "")), IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	exporter := NewExporter("1", "abc", "date", now, db)
	response := httptest.NewRecorder()
	exporter.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, expected := range []string{"casreg_users_total 1", "casreg_users_active 1", "casreg_api_tokens_active 1"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("business metrics missing %q:\n%s", expected, response.Body.String())
		}
	}
}

func TestExporterRespectsSystemAndRuntimeMetricSettings(t *testing.T) {
	cfg := &config.Config{DataDir: ".", Server: config.ServerConfig{Metrics: config.MetricsConfig{IncludeSystem: true, IncludeRuntime: false}}}
	exporter := NewExporter("1", "abc", "date", time.Now(), nil, cfg)
	response := httptest.NewRecorder()
	exporter.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	for _, expected := range []string{
		"casreg_system_cpu_usage_percent ",
		"casreg_system_memory_usage_percent ",
		`casreg_system_disk_usage_percent{path="."}`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("system metrics output missing %q:\n%s", expected, body)
		}
	}
	if strings.Contains(body, "casreg_go_goroutines") {
		t.Fatalf("runtime metrics were exported while disabled:\n%s", body)
	}
}
