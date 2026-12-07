package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func persistedUpdateStatus(cfg *config.Config, now time.Time) string {
	if cfg == nil || cfg.Database.Type == "" {
		return "unknown"
	}
	if cfg.Database.Type == "sqlite" {
		path := cfg.Database.URL
		if path == "" {
			path = filepath.Join(cfg.DatabaseDir, "server.db")
		}
		if path == ":memory:" || path == "" {
			return "unknown"
		}
		if _, err := os.Stat(path); err != nil {
			return "unknown"
		}
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		return "unknown"
	}
	defer closeDatabase(db)
	state, err := model.LoadUpdateCheckState(db)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "unknown"
	}
	if err != nil {
		return "unknown"
	}
	result := "unknown"
	checkedAt := time.Unix(state.CheckedAt, 0).UTC()
	if state.CurrentVersion == cfg.Version && !checkedAt.After(now.UTC()) && now.Sub(checkedAt) <= 48*time.Hour {
		if state.Available {
			result = "available"
		} else {
			result = "current"
		}
	}
	fields := fmt.Sprintf("%s (last successful check: %s)", result, checkedAt.Format(time.RFC3339))
	var task model.SchedulerTask
	if db.Migrator().HasTable(&model.SchedulerTask{}) &&
		db.Select("last_status").First(&task, "id = ?", "update_check").Error == nil &&
		task.LastStatus != nil && *task.LastStatus == "failed" {
		fields += "; latest check failed"
	}
	return fields
}
