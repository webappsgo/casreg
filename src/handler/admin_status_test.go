package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

type fixedHealthRuntime struct {
	snapshot HealthRuntimeSnapshot
}

func (h fixedHealthRuntime) Snapshot() HealthRuntimeSnapshot { return h.snapshot }

func TestAdminServerStatusReportsSafeComponentAndDatabaseStates(t *testing.T) {
	started := time.Now().UTC().Add(-time.Minute)
	for _, test := range []struct {
		name     string
		db       bool
		health   HealthRuntimeSnapshot
		wantJSON []string
	}{
		{name: "healthy database and runtime", db: true, health: HealthRuntimeSnapshot{Status: "ok", Checks: map[string]string{"database/cache": "unknown", "worker": "unknown"}}, wantJSON: []string{`"health": "ok"`, `"database": {`, `"status": "ok"`, `"COMPONENT_DATABASE_CACHE_DEGRADED"`}},
		{name: "nil database degrades health", health: HealthRuntimeSnapshot{Status: "degraded", Checks: map[string]string{"cache": "error"}}, wantJSON: []string{`"health": "degraded"`, `"DATABASE_ERROR"`, `"COMPONENT_CACHE_ERROR"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var db *gorm.DB
			if test.db {
				db = identityTestDB(t)
			}
			handler := AdminServerStatus("test-version", started, db, fixedHealthRuntime{snapshot: test.health})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/status", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			for _, want := range test.wantJSON {
				if !strings.Contains(response.Body.String(), want) {
					t.Errorf("response missing %q: %s", want, response.Body.String())
				}
			}
			if strings.Contains(response.Body.String(), "private") || !strings.Contains(response.Body.String(), `"version": "test-version"`) {
				t.Fatalf("status response leaked or omitted safe fields: %s", response.Body.String())
			}
		})
	}
}

func TestAdminServerStatsUsesEnabledTablesAndComputesRequestRate(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.Repository{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "stats-user", Email: "stats@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "stats-registry", OwnerType: "user", OwnerID: user.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Repository{Name: "stats-repo", RegistryID: registry.ID}).Error; err != nil {
		t.Fatal(err)
	}
	stats := metrics.NewStats()
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true}}
	handler := AdminServerStats(cfg, db, stats)
	for i := 0; i < 2; i++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/stats", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("stats status=%d body=%s", response.Code, response.Body.String())
		}
		body := response.Body.String()
		for _, want := range []string{`"database_connections": 1`, `"users": 1`, `"organizations": 0`, `"resources": 1`, `"requests_total": 0`} {
			if !strings.Contains(body, want) {
				t.Errorf("stats response missing %q: %s", want, body)
			}
		}
	}
	disabled := AdminServerStats(&config.Config{}, nil, stats)
	response := httptest.NewRecorder()
	disabled.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/stats", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"database_connections": null`) || !strings.Contains(response.Body.String(), `"users": null`) {
		t.Fatalf("disabled stats status=%d body=%s", response.Code, response.Body.String())
	}
}
