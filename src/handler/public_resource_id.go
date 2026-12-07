package handler

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// PublicRepositoryResourceID resolves only publicly readable repositories to a
// stable identifier for route-level geographic content restrictions.
func PublicRepositoryResourceID(db *gorm.DB) func(*http.Request) string {
	return func(r *http.Request) string {
		if db == nil || r == nil {
			return ""
		}
		registry, exists := findRegistry(db, r)
		if !exists {
			return ""
		}
		repositoryName := repositoryRouteName(r)
		if repositoryName == "" {
			repositoryName = strings.TrimPrefix(chi.URLParam(r, "*"), "/")
		}
		var repository model.Repository
		if repositoryName == "" || db.Where("registry_id = ? AND name = ?", registry.ID, repositoryName).First(&repository).Error != nil {
			return ""
		}
		public := repository.IsPublic || repository.Visibility == model.VisibilityPublic
		if repository.Visibility == "inherit" && registryPublic(registry) {
			public = true
		}
		if !public {
			return ""
		}
		return fmt.Sprintf("repository:%d", repository.ID)
	}
}
