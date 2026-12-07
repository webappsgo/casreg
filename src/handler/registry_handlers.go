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

var registryNamePattern = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

func ListPublicRegistries(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var registries []model.Registry
		if err := db.Where("is_public = ? OR visibility = ?", true, model.VisibilityPublic).Order("name ASC").Find(&registries).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list registries", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registries)
	}
}

func ListRegistries(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var registries []model.Registry
		query := db.Where("(owner_type = ? AND owner_id = ?) OR is_public = ? OR visibility = ?", "user", user.ID, true, model.VisibilityPublic)
		var organizationIDs []uint
		if err := db.Model(&model.OrganizationMember{}).Where("user_id = ?", user.ID).Pluck("organization_id", &organizationIDs).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list registries", nil)
			return
		}
		if len(organizationIDs) > 0 {
			query = query.Or("owner_type = ? AND owner_id IN ?", "organization", organizationIDs)
		}
		if err := query.Order("name ASC").Find(&registries).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list registries", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registries)
	}
}

func CreateRegistry(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			Name           string       `json:"name"`
			ImageType      string       `json:"image_type"`
			DisplayName    string       `json:"display_name"`
			Description    string       `json:"description"`
			Visibility     string       `json:"visibility"`
			EnableScanning *config.Bool `json:"enable_scanning"`
			EnableSigning  config.Bool  `json:"enable_signing"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Registry details are invalid", nil)
			return
		}
		request.Name = model.NormalizePublicName(request.Name)
		if request.ImageType == "" {
			request.ImageType = model.ImageTypeOCI
		}
		if request.ImageType != model.ImageTypeOCI && request.ImageType != model.ImageTypeIncus {
			writeError(w, r, http.StatusBadRequest, "INVALID_IMAGE_TYPE", "Image type must be oci or incus", nil)
			return
		}
		if model.IsReservedPublicName(request.Name) {
			writeError(w, r, http.StatusConflict, "REGISTRY_EXISTS", "A registry with this name already exists", nil)
			return
		}
		if !registryNamePattern.MatchString(request.Name) || len(request.Name) > 128 || len(request.Description) > 5000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REGISTRY_NAME", "Registry name or description is invalid", nil)
			return
		}
		if request.Visibility == "" {
			request.Visibility = model.VisibilityPrivate
		}
		if request.Visibility != model.VisibilityPublic && request.Visibility != model.VisibilityPrivate {
			writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be public or private", nil)
			return
		}
		enableScanning := true
		if request.EnableScanning != nil {
			enableScanning = bool(*request.EnableScanning)
		}
		ownerType, ownerID := "user", user.ID
		if organizationName := model.NormalizePublicName(chi.URLParam(r, "slug")); organizationName != "" {
			var organization model.Organization
			if err := db.Where("name = ?", organizationName).First(&organization).Error; err != nil || !organization.IsAdmin(db, user.ID) {
				writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
				return
			}
			ownerType, ownerID = "organization", organization.ID
		}
		registry := model.Registry{Name: request.Name, ImageType: request.ImageType, DisplayName: strings.TrimSpace(request.DisplayName), Description: strings.TrimSpace(request.Description), Visibility: request.Visibility, IsPublic: request.Visibility == model.VisibilityPublic, OwnerType: ownerType, OwnerID: ownerID, EnableScanning: enableScanning, EnableSigning: bool(request.EnableSigning)}
		if err := db.Create(&registry).Error; err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				writeError(w, r, http.StatusConflict, "REGISTRY_EXISTS", "A registry with this name already exists", nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create registry", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, registry)
	}
}

func GetRegistry(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var registry model.Registry
		if err := db.Where("name = ?", registryRouteName(r)).First(&registry).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if !registryReadable(db, registry, user) {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registry)
	}
}

func UpdateRegistry(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		var registry model.Registry
		if err := db.Where("name = ?", registryRouteName(r)).First(&registry).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		if !registryOwner(db, registry, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Registry management permission is required", nil)
			return
		}
		var request struct {
			DisplayName    *string      `json:"display_name"`
			Description    *string      `json:"description"`
			Visibility     *string      `json:"visibility"`
			EnableScanning *config.Bool `json:"enable_scanning"`
			EnableSigning  *config.Bool `json:"enable_signing"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Registry changes are invalid", nil)
			return
		}
		updates := map[string]any{}
		if request.DisplayName != nil {
			updates["display_name"] = strings.TrimSpace(*request.DisplayName)
		}
		if request.Description != nil && len(*request.Description) <= 5000 {
			updates["description"] = strings.TrimSpace(*request.Description)
		} else if request.Description != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_DESCRIPTION", "Registry description is too long", nil)
			return
		}
		if request.Visibility != nil {
			if *request.Visibility != model.VisibilityPublic && *request.Visibility != model.VisibilityPrivate {
				writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be public or private", nil)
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
			writeError(w, r, http.StatusBadRequest, "EMPTY_UPDATE", "At least one registry field must be provided", nil)
			return
		}
		if err := db.Model(&registry).Updates(updates).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update registry", nil)
			return
		}
		if err := db.First(&registry, registry.ID).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read registry", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registry)
	}
}

func DeleteRegistry(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		var registry model.Registry
		if err := db.Where("name = ?", registryRouteName(r)).First(&registry).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REGISTRY_NOT_FOUND", "Registry does not exist", nil)
			return
		}
		if !registryOwner(db, registry, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Registry management permission is required", nil)
			return
		}
		if err := db.Delete(&registry).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete registry", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func registryRouteName(r *http.Request) string {
	name := chi.URLParam(r, "registry")
	if name == "" {
		name = chi.URLParam(r, "name")
	}
	return name
}

func registryPublic(registry model.Registry) bool {
	return registry.IsPublic || registry.Visibility == model.VisibilityPublic
}

func ListOrganizationRegistries(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		var organization model.Organization
		if err := db.Where("name = ?", model.NormalizePublicName(chi.URLParam(r, "slug"))).First(&organization).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		member := user != nil && organization.IsMember(db, user.ID)
		if !organizationPublic(organization) && !member {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var registries []model.Registry
		query := db.Where("owner_type = ? AND owner_id = ?", "organization", organization.ID)
		if !member {
			query = query.Where("(is_public = ? OR visibility = ?)", true, model.VisibilityPublic)
		}
		if err := query.Order("name ASC").Find(&registries).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization registries", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, registries)
	}
}
