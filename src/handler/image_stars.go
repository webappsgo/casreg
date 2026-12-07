package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ImageStarsAPI creates or removes the authenticated user's star on a public image.
func ImageStarsAPI(db *gorm.DB, remove bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		resourceType, resourceID, ok := parseStarImage(chi.URLParam(r, "image"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "IMAGE_NOT_FOUND", "Public image does not exist", nil)
			return
		}
		if !isStarImagePublic(db, resourceType, resourceID) {
			writeError(w, r, http.StatusNotFound, "IMAGE_NOT_FOUND", "Public image does not exist", nil)
			return
		}
		star := model.Star{UserID: user.ID, ResourceType: resourceType, ResourceID: resourceID}
		status := http.StatusCreated
		if remove {
			result := db.Where("user_id = ? AND resource_type = ? AND resource_id = ?", user.ID, resourceType, resourceID).Delete(&model.Star{})
			if result.Error != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update image star", nil)
				return
			}
			status = http.StatusOK
		} else {
			result := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&star)
			if result.Error != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update image star", nil)
				return
			}
			if result.RowsAffected == 0 {
				status = http.StatusOK
			}
		}
		var count int64
		if err := db.Model(&model.Star{}).Where("resource_type = ? AND resource_id = ?", resourceType, resourceID).Count(&count).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update image star", nil)
			return
		}
		writeSuccess(w, r, status, map[string]any{"starred": !remove, "star_count": count})
	}
}

func parseStarImage(value string) (string, uint, bool) {
	resourceType, rawID, found := strings.Cut(value, ":")
	if !found || resourceType != model.PullResourceOCIRepository && resourceType != model.PullResourceIncusImage {
		return "", 0, false
	}
	id, err := strconv.ParseUint(rawID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != rawID {
		return "", 0, false
	}
	return resourceType, uint(id), true
}

func isStarImagePublic(db *gorm.DB, resourceType string, resourceID uint) bool {
	switch resourceType {
	case model.PullResourceOCIRepository:
		var repository model.Repository
		if db.First(&repository, resourceID).Error != nil || !repository.IsPublic && repository.Visibility != model.VisibilityPublic {
			return false
		}
		var registry model.Registry
		return db.First(&registry, repository.RegistryID).Error == nil && registryPublic(registry)
	case model.PullResourceIncusImage:
		var image model.IncusImage
		if db.First(&image, resourceID).Error != nil || !image.IsPublic {
			return false
		}
		var registry model.Registry
		return db.First(&registry, image.RegistryID).Error == nil && registryPublic(registry)
	default:
		return false
	}
}
