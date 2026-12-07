package handler

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

func ScanTag(cfg *config.Config, db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Repository write permission is required", nil)
			return
		}
		if !cfg.Features.ScanningEnabled || !repository.EnableScanning {
			writeError(w, r, http.StatusConflict, "SCANNING_DISABLED", "Image scanning is disabled for this repository", nil)
			return
		}
		var tag model.Tag
		if err := db.Where("repository_id = ? AND name = ?", repository.ID, chi.URLParam(r, "tag")).First(&tag).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		var result model.ScanResult
		err := db.Where("tag_id = ?", tag.ID).First(&result).Error
		if err != nil && err != gorm.ErrRecordNotFound {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to queue image scan", nil)
			return
		}
		if err == gorm.ErrRecordNotFound {
			result = model.ScanResult{TagID: tag.ID, ScannerName: "trivy", Status: model.ScanStatusPending}
			if err := db.Create(&result).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to queue image scan", nil)
				return
			}
		} else {
			if err := db.Model(&result).Updates(map[string]any{"status": model.ScanStatusPending, "started_at": nil, "completed_at": nil, "error_message": "", "critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0, "unknown_count": 0, "total_count": 0}).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to queue image scan", nil)
				return
			}
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]any{"operation_id": result.ID, "status": model.ScanStatusPending, "queued_at": time.Now().UTC()})
	}
}

func ListTags(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		if !allowed {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		var tags []model.Tag
		if err := db.Where("repository_id = ?", repository.ID).Order("name ASC").Find(&tags).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list tags", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, tags)
	}
}

func GetTag(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		if !allowed {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		var tag model.Tag
		if err := db.Where("repository_id = ? AND name = ?", repository.ID, chi.URLParam(r, "tag")).First(&tag).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, tag)
	}
}

func DeleteTag(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Repository write permission is required", nil)
			return
		}
		var tag model.Tag
		if err := db.Where("repository_id = ? AND name = ?", repository.ID, chi.URLParam(r, "tag")).First(&tag).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TAG_NOT_FOUND", "Tag does not exist", nil)
			return
		}
		if tag.IsProtected {
			writeError(w, r, http.StatusConflict, "TAG_PROTECTED", "Protected tags cannot be deleted", nil)
			return
		}
		if err := db.Delete(&tag).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete tag", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func GetScanResults(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		if !allowed {
			writeError(w, r, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan results do not exist", nil)
			return
		}
		var tag model.Tag
		if err := db.Where("repository_id = ? AND name = ?", repository.ID, chi.URLParam(r, "tag")).First(&tag).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan results do not exist", nil)
			return
		}
		var result model.ScanResult
		if err := db.Where("tag_id = ?", tag.ID).First(&result).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan results do not exist", nil)
			return
		}
		vulnerabilities, err := result.GetVulnerabilities(db)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read scan results", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"scan": result, "vulnerabilities": vulnerabilities})
	}
}

func readableRepository(db *gorm.DB, r *http.Request) (model.Registry, model.Repository, bool) {
	registry, repository, exists := findRepository(db, r)
	if !exists {
		return model.Registry{}, model.Repository{}, false
	}
	return registry, repository, repositoryReadable(db, registry, repository, middleware.GetUserFromContext(r.Context()))
}

func findRepository(db *gorm.DB, r *http.Request) (model.Registry, model.Repository, bool) {
	registry, exists := findRegistry(db, r)
	if !exists {
		return model.Registry{}, model.Repository{}, false
	}
	var repository model.Repository
	if err := db.Where("registry_id = ? AND name = ?", registry.ID, repositoryRouteName(r)).First(&repository).Error; err != nil {
		return model.Registry{}, model.Repository{}, false
	}
	return registry, repository, true
}
