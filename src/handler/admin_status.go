package handler

import (
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

type adminStatusCheck struct {
	Status string `json:"status"`
	Code   string `json:"code"`
}

// AdminServerStatus returns a detailed status view without private diagnostic data.
func AdminServerStatus(version string, startedAt time.Time, db *gorm.DB, health HealthRuntimeProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := startedAt
		if started.IsZero() {
			started = time.Now()
		}
		checks := make(map[string]adminStatusCheck)
		databaseStatus := "ok"
		if db == nil {
			databaseStatus = "error"
		} else if sqlDB, err := db.DB(); err != nil || sqlDB.PingContext(r.Context()) != nil {
			databaseStatus = "error"
		}
		checks["database"] = adminStatusCheck{Status: databaseStatus, Code: "DATABASE_" + httpStatusWord(databaseStatus)}

		status := "ok"
		if health != nil {
			snapshot := health.Snapshot()
			if snapshot.Status == "degraded" || snapshot.Status == "error" {
				status = snapshot.Status
			}
			for name, value := range snapshot.Checks {
				word := "ok"
				if value == "degraded" || value == "error" {
					word = value
				} else if value != "ok" {
					word = "degraded"
				}
				checks[name] = adminStatusCheck{Status: word, Code: "COMPONENT_" + safeStatusCode(name) + "_" + httpStatusWord(word)}
			}
		}
		if databaseStatus != "ok" {
			status = "degraded"
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{
			"version":        version,
			"started_at":     started.UTC().Format(time.RFC3339),
			"uptime_seconds": int64(time.Since(started).Seconds()),
			"health":         status,
			"checks":         checks,
		})
	}
}

func safeStatusCode(name string) string {
	result := make([]byte, 0, len(name))
	for _, char := range name {
		if char >= 'a' && char <= 'z' {
			result = append(result, byte(char-'a'+'A'))
		} else if char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			result = append(result, byte(char))
		} else if len(result) > 0 && result[len(result)-1] != '_' {
			result = append(result, '_')
		}
	}
	if len(result) == 0 {
		return "UNKNOWN"
	}
	return string(result)
}

func httpStatusWord(value string) string {
	if value == "ok" {
		return "OK"
	}
	if value == "degraded" {
		return "DEGRADED"
	}
	return "ERROR"
}

type adminStatsSampler struct {
	mu           sync.Mutex
	lastAt       time.Time
	lastRequests uint64
}

// AdminServerStats reports aggregate process and capability-gated database metrics.
func AdminServerStats(cfg *config.Config, db *gorm.DB, stats *metrics.Stats) http.HandlerFunc {
	sampler := &adminStatsSampler{}
	return func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		snapshot := stats.Snapshot(now)
		var rate any
		sampler.mu.Lock()
		if !sampler.lastAt.IsZero() && now.After(sampler.lastAt) {
			elapsed := now.Sub(sampler.lastAt).Seconds()
			delta := uint64(0)
			if snapshot.RequestsTotal >= sampler.lastRequests {
				delta = snapshot.RequestsTotal - sampler.lastRequests
			}
			rate = float64(delta) / elapsed
		}
		sampler.lastAt = now
		sampler.lastRequests = snapshot.RequestsTotal
		sampler.mu.Unlock()

		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		var connections any
		if db != nil {
			if sqlDB, err := db.DB(); err == nil {
				connections = sqlDB.Stats().OpenConnections
			}
		}
		users, organizations, resources := any(nil), any(nil), any(nil)
		if cfg != nil && cfg.Users.Enabled && db != nil {
			var count int64
			if db.Model(&model.User{}).Count(&count).Error == nil {
				users = count
			}
		}
		if cfg != nil && cfg.Organizations.Enabled && db != nil {
			var count int64
			if db.Model(&model.Organization{}).Count(&count).Error == nil {
				organizations = count
			}
		}
		if cfg != nil && db != nil {
			var count int64
			if db.Model(&model.Repository{}).Count(&count).Error == nil {
				resources = count
			}
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{
			"interval_at":          now.Format(time.RFC3339),
			"requests_total":       snapshot.RequestsTotal,
			"requests_per_second":  rate,
			"active_requests":      snapshot.ActiveConnections,
			"goroutines":           runtime.NumGoroutine(),
			"memory_bytes":         memory.Alloc,
			"database_connections": connections,
			"users":                users,
			"organizations":        organizations,
			"resources":            resources,
		})
	}
}
