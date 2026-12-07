package handler

import (
	"embed"
	"io/fs"
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func AdminListUsers(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, limit := requestPage(r)
		var users []model.User
		if err := db.Session(&gorm.Session{NewDB: true}).Select("id", "username", "email", "first_name", "last_name", "role", "is_active", "created_at", "updated_at").Order("id ASC").Limit(limit).Offset((page - 1) * limit).Find(&users).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list users", nil)
			return
		}
		response := make([]moderationUserView, 0, len(users))
		for _, user := range users {
			response = append(response, toModerationUser(user))
		}
		writeSuccess(w, r, http.StatusOK, response)
	}
}

func AdminListOrganizations(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, limit := requestPage(r)
		var organizations []model.Organization
		if err := db.Session(&gorm.Session{NewDB: true}).Order("id ASC").Limit(limit).Offset((page - 1) * limit).Find(&organizations).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organizations", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, organizations)
	}
}

func AdminListRegistries(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, limit := requestPage(r)
		var registries []model.Registry
		if err := db.Session(&gorm.Session{NewDB: true}).Order("id ASC").Limit(limit).Offset((page - 1) * limit).Find(&registries).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list registries", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registries)
	}
}

func AdminSystemStats(cfg *config.Config, db *gorm.DB, _ any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		counts := map[string]int64{}
		for name, modelValue := range map[string]any{"users": &model.User{}, "organizations": &model.Organization{}, "registries": &model.Registry{}, "repositories": &model.Repository{}, "tickets": &model.Ticket{}} {
			var count int64
			if err := db.Model(modelValue).Count(&count).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read system statistics", nil)
				return
			}
			counts[name] = count
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		writeSuccess(w, r, http.StatusOK, map[string]any{"database": cfg.Database.Type, "storage": cfg.Storage.Backend, "counts": counts, "runtime": map[string]any{"go_version": runtime.Version(), "goroutines": runtime.NumGoroutine(), "heap_bytes": memory.HeapAlloc}})
	}
}

func AdminCleanup(db *gorm.DB, _ any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cutoff := time.Now().Add(-24 * time.Hour)
		deleted := map[string]int64{}
		for name, result := range map[string]*gorm.DB{
			"expired_tokens":   db.Where("expires_at IS NOT NULL AND expires_at < ?", time.Now()).Delete(&model.Token{}),
			"expired_sessions": db.Where("expires_at < ?", time.Now()).Delete(&model.AdminSession{}),
			"stale_uploads":    db.Where("created_at < ?", cutoff).Delete(&model.BlobUpload{}),
		} {
			if result.Error != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Cleanup could not be completed", nil)
				return
			}
			deleted[name] = result.RowsAffected
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": deleted})
	}
}

func ServeUI(ui embed.FS) http.HandlerFunc {
	assets, err := fs.Sub(ui, ".")
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			http.Error(w, "Web interface unavailable", http.StatusInternalServerError)
			return
		}
		http.FileServer(http.FS(assets)).ServeHTTP(w, r)
	}
}

func requestPage(r *http.Request) (int, int) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	return page, limit
}
