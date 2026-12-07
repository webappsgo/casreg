package handler

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

var repositoryNamePattern = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

func ListRepositories(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, allowed := readableRegistry(db, r)
		if !allowed {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		var repositories []model.Repository
		if err := db.Where("registry_id = ?", registry.ID).Order("name ASC").Find(&repositories).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list repositories", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		repositories = filterRepositoriesByVisibility(db, repositories, user, registry)
		writeSuccess(w, r, http.StatusOK, repositories)
	}
}

func CreateRepository(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, exists := findRegistry(db, r)
		user := middleware.GetUserFromContext(r.Context())
		if !exists {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		if !registryOwner(db, registry, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Registry write permission is required", nil)
			return
		}
		var request struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Visibility  string `json:"visibility"`
			README      string `json:"readme"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Repository details are invalid", nil)
			return
		}
		request.Name = model.NormalizePublicName(request.Name)
		if model.IsReservedPublicName(request.Name) {
			writeError(w, r, http.StatusConflict, "REPOSITORY_EXISTS", "Repository already exists", nil)
			return
		}
		if !repositoryNamePattern.MatchString(request.Name) || len(request.Name) > 255 || len(request.Description) > 5000 || len(request.README) > 1<<20 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REPOSITORY_NAME", "Repository name or metadata is invalid", nil)
			return
		}
		if request.Visibility == "" {
			request.Visibility = "inherit"
		}
		if request.Visibility != "inherit" && request.Visibility != model.VisibilityPublic && request.Visibility != model.VisibilityPrivate {
			writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be inherit, public, or private", nil)
			return
		}
		repository := model.Repository{RegistryID: registry.ID, Name: request.Name, Description: strings.TrimSpace(request.Description), README: request.README, Visibility: request.Visibility, IsPublic: request.Visibility == model.VisibilityPublic, EnableScanning: registry.EnableScanning, EnableSigning: registry.EnableSigning}
		if err := db.Create(&repository).Error; err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				writeError(w, r, http.StatusConflict, "REPOSITORY_EXISTS", "Repository already exists", nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create repository", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, repository)
	}
}

func GetRepository(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, allowed := readableRegistry(db, r)
		if !allowed {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		var repository model.Repository
		if err := db.Where("registry_id = ? AND name = ?", registry.ID, repositoryRouteName(r)).First(&repository).Error; err != nil || !repositoryReadable(db, registry, repository, middleware.GetUserFromContext(r.Context())) {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, repository)
	}
}

func UpdateRepository(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, exists := findRegistry(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if !registryOwner(db, registry, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Repository write permission is required", nil)
			return
		}
		var repository model.Repository
		if err := db.Where("registry_id = ? AND name = ?", registry.ID, repositoryRouteName(r)).First(&repository).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		var request struct {
			Description    *string      `json:"description"`
			README         *string      `json:"readme"`
			Visibility     *string      `json:"visibility"`
			EnableScanning *config.Bool `json:"enable_scanning"`
			EnableSigning  *config.Bool `json:"enable_signing"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Repository changes are invalid", nil)
			return
		}
		updates := map[string]any{}
		if request.Description != nil && len(*request.Description) <= 5000 {
			updates["description"] = strings.TrimSpace(*request.Description)
		} else if request.Description != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_DESCRIPTION", "Repository description is too long", nil)
			return
		}
		if request.README != nil && len(*request.README) <= 1<<20 {
			updates["readme"] = *request.README
		} else if request.README != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_README", "Repository README is too long", nil)
			return
		}
		if request.Visibility != nil {
			if *request.Visibility != "inherit" && *request.Visibility != model.VisibilityPublic && *request.Visibility != model.VisibilityPrivate {
				writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be inherit, public, or private", nil)
				return
			}
			updates["visibility"] = *request.Visibility
			updates["is_public"] = *request.Visibility == model.VisibilityPublic
		}
		if request.EnableScanning != nil {
			updates["enable_scanning"] = bool(*request.EnableScanning)
		}
		if request.EnableSigning != nil {
			updates["enable_signing"] = bool(*request.EnableSigning)
		}
		if len(updates) == 0 {
			writeError(w, r, http.StatusBadRequest, "EMPTY_UPDATE", "At least one repository field must be provided", nil)
			return
		}
		if err := db.Model(&repository).Updates(updates).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update repository", nil)
			return
		}
		if err := db.First(&repository, repository.ID).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read repository", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, repository)
	}
}

func DeleteRepository(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, exists := findRegistry(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Repository write permission is required", nil)
			return
		}
		var repository model.Repository
		if err := db.Where("registry_id = ? AND name = ?", registry.ID, repositoryRouteName(r)).First(&repository).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist", nil)
			return
		}
		if err := db.Delete(&repository).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete repository", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func findRegistry(db *gorm.DB, r *http.Request) (model.Registry, bool) {
	var registry model.Registry
	if err := db.Where("name = ?", registryRouteName(r)).First(&registry).Error; err != nil {
		return model.Registry{}, false
	}
	return registry, true
}

func readableRegistry(db *gorm.DB, r *http.Request) (model.Registry, bool) {
	registry, exists := findRegistry(db, r)
	if !exists {
		return model.Registry{}, false
	}
	user := middleware.GetUserFromContext(r.Context())
	return registry, registryReadable(db, registry, user)
}

func registryOwner(db *gorm.DB, registry model.Registry, user *model.User) bool {
	if user == nil {
		return false
	}
	if user.IsAdmin() || registry.OwnerType == "user" && registry.OwnerID == user.ID {
		return true
	}
	if registry.OwnerType != "organization" {
		return false
	}
	var organization model.Organization
	return db.First(&organization, registry.OwnerID).Error == nil && organization.IsAdmin(db, user.ID)
}

func registryReadable(db *gorm.DB, registry model.Registry, user *model.User) bool {
	if registryPublic(registry) || registryPrivateAccess(db, registry, user) {
		return true
	}
	return false
}

func registryPrivateAccess(db *gorm.DB, registry model.Registry, user *model.User) bool {
	if user == nil {
		return false
	}
	if user.IsAdmin() || registry.OwnerType == "user" && registry.OwnerID == user.ID {
		return true
	}
	if registry.OwnerType != "organization" {
		return false
	}
	var organization model.Organization
	return db.First(&organization, registry.OwnerID).Error == nil && organization.IsMember(db, user.ID)
}

func repositoryReadable(db *gorm.DB, registry model.Registry, repository model.Repository, user *model.User) bool {
	if repository.IsPublic || repository.Visibility == model.VisibilityPublic {
		return true
	}
	if repository.Visibility == "inherit" {
		return registryReadable(db, registry, user)
	}
	return registryPrivateAccess(db, registry, user)
}

func filterRepositoriesByVisibility(db *gorm.DB, repositories []model.Repository, user *model.User, registry model.Registry) []model.Repository {
	visible := repositories[:0]
	for _, repository := range repositories {
		if repositoryReadable(db, registry, repository, user) {
			visible = append(visible, repository)
		}
	}
	return visible
}

func repositoryRouteName(r *http.Request) string {
	name := chi.URLParam(r, "repository")
	if name == "" {
		name = chi.URLParam(r, "repo")
	}
	return name
}
