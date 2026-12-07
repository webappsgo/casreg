package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type PullStatsBucket struct {
	Date      string `json:"date"`
	PullCount int64  `json:"pull_count"`
}

// ImagePullStatsAPI returns daily adoption buckets to the image maintainer.
func ImagePullStatsAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED", "Authentication is required", nil)
			return
		}
		resourceType := chi.URLParam(r, "resource_type")
		imageID, err := strconv.ParseUint(chi.URLParam(r, "image_id"), 10, 32)
		if err != nil || imageID == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_IMAGE", "Image identifier is invalid", nil)
			return
		}
		resourceID := uint(imageID)
		switch resourceType {
		case model.PullResourceOCIRepository:
			var repository model.Repository
			if err := db.Preload("Registry").First(&repository, resourceID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Image does not exist", nil)
				return
			}
			if !registryOwner(db, repository.Registry, user) {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Image maintainer access is required", nil)
				return
			}
		case model.PullResourceIncusImage:
			var image model.IncusImage
			if err := db.First(&image, resourceID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Image does not exist", nil)
				return
			}
			var registry model.Registry
			if err := db.First(&registry, image.RegistryID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Image does not exist", nil)
				return
			}
			if !registryOwner(db, registry, user) {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Image maintainer access is required", nil)
				return
			}
		default:
			writeError(w, r, http.StatusBadRequest, "INVALID_RESOURCE_TYPE", "Image resource type is invalid", nil)
			return
		}

		window := 7
		if r.URL.Query().Get("range") == "monthly" {
			window = 30
		} else if value := r.URL.Query().Get("range"); value != "" && value != "weekly" {
			writeError(w, r, http.StatusBadRequest, "INVALID_RANGE", "Range must be weekly or monthly", nil)
			return
		}
		end := utcDay(time.Now().UTC())
		start := end.AddDate(0, 0, -(window - 1))
		var stats []model.PullStat
		if err := db.Where("resource_type = ? AND resource_id = ? AND date >= ? AND date <= ?", resourceType, resourceID, start, end).Order("date ASC").Find(&stats).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Image statistics are temporarily unavailable", nil)
			return
		}
		counts := make(map[string]int64, len(stats))
		for _, stat := range stats {
			counts[stat.Date.UTC().Format("2006-01-02")] = stat.PullCount
		}
		buckets := make([]PullStatsBucket, 0, window)
		for day := start; !day.After(end); day = day.AddDate(0, 0, 1) {
			date := day.Format("2006-01-02")
			buckets = append(buckets, PullStatsBucket{Date: date, PullCount: counts[date]})
		}
		writeSuccess(w, r, http.StatusOK, buckets)
	}
}
