package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func ListOrganizations(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var organizations []model.Organization
		err := db.Joins("JOIN organization_members ON organization_members.organization_id = organizations.id AND organization_members.deleted_at IS NULL").Where("organization_members.user_id = ?", user.ID).Order("organizations.name ASC").Find(&organizations).Error
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organizations", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, organizations)
	}
}

func CreateOrganization(db *gorm.DB, configs ...*config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			Name         string `json:"name"`
			DisplayName  string `json:"display_name"`
			Description  string `json:"description"`
			Website      string `json:"website"`
			Location     string `json:"location"`
			Visibility   string `json:"visibility"`
			CreationCode string `json:"creation_code"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Organization details are invalid", nil)
			return
		}
		request.Name = model.NormalizePublicName(request.Name)
		if model.IsReservedPublicName(request.Name) {
			writeError(w, r, http.StatusConflict, "ORGANIZATION_EXISTS", "Organization name is already in use", nil)
			return
		}
		if !model.PublicNameSyntaxValid(request.Name) || len(request.Description) > 5000 || len([]rune(request.Location)) > 120 {
			writeError(w, r, http.StatusBadRequest, "INVALID_ORGANIZATION_NAME", "Organization name or description is invalid", nil)
			return
		}
		if request.Website != "" {
			if _, err := validateProfileURL(request.Website); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_WEBSITE", "Website must be an absolute HTTP or HTTPS URL", nil)
				return
			}
		}
		if request.Visibility == "" {
			request.Visibility = model.VisibilityPublic
		}
		if request.Visibility != model.VisibilityPublic && request.Visibility != model.VisibilityPrivate {
			writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be public or private", nil)
			return
		}
		var creationCode *model.OrganizationCreationCode
		if len(configs) > 0 && configs[0] != nil {
			mode := configs[0].Organizations.CreationMode
			switch mode {
			case "open":
			case "invite":
				if strings.TrimSpace(request.CreationCode) == "" {
					writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization creation is not permitted", nil)
					return
				}
				var code model.OrganizationCreationCode
				if db == nil || db.Where("code_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?", model.HashOrganizationCreationCode(request.CreationCode), time.Now().UTC()).First(&code).Error != nil {
					writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization creation is not permitted", nil)
					return
				}
				creationCode = &code
			case "admin_only", "disabled":
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization creation is not permitted", nil)
				return
			default:
				writeError(w, r, http.StatusServiceUnavailable, "SERVER_ERROR", "Organization creation settings are unavailable", nil)
				return
			}
		}
		var userCount int64
		if err := db.Model(&model.User{}).Where("LOWER(username) = ?", request.Name).Count(&userCount).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization", nil)
			return
		}
		if userCount > 0 {
			writeError(w, r, http.StatusConflict, "ORGANIZATION_EXISTS", "Organization name is already in use", nil)
			return
		}
		organization := model.Organization{Name: request.Name, DisplayName: strings.TrimSpace(request.DisplayName), Description: strings.TrimSpace(request.Description), Website: strings.TrimSpace(request.Website), Location: strings.TrimSpace(request.Location), Visibility: request.Visibility, IsPublic: request.Visibility == model.VisibilityPublic}
		err := db.Transaction(func(tx *gorm.DB) error {
			if creationCode != nil {
				var locked model.OrganizationCreationCode

				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?", creationCode.ID, time.Now().UTC()).First(&locked).Error; err != nil {
					return err
				}
			}
			if err := tx.Create(&organization).Error; err != nil {
				return err
			}
			if err := tx.Create(&model.OrganizationMember{OrganizationID: organization.ID, UserID: user.ID, Role: model.OrgRoleOwner}).Error; err != nil {
				return err
			}
			if creationCode != nil {
				now := time.Now().UTC()
				result := tx.Model(&model.OrganizationCreationCode{}).Where("id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?", creationCode.ID, now).Update("used_at", now)
				if result.Error != nil {
					return result.Error
				}
				if result.RowsAffected != 1 {
					return gorm.ErrRecordNotFound
				}
			}
			return model.CreateAuditLog(tx, user.ID, model.AuditActionCreate, model.AuditEntityOrganization, organization.ID, organization.Name, "org.created", middleware.ClientIP(r), model.AuditCategoryData)
		})
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) && creationCode != nil {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization creation is not permitted", nil)
				return
			}
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				writeError(w, r, http.StatusConflict, "ORGANIZATION_EXISTS", "Organization name is already in use", nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, organization)
	}
}

func GetOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if !organizationPublic(organization) && (user == nil || !organization.IsMember(db, user.ID)) {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, organization)
	}
}

func UpdateOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || (!user.IsAdmin() && !organization.IsAdmin(db, user.ID)) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var request struct {
			DisplayName *string `json:"display_name"`
			Description *string `json:"description"`
			Website     *string `json:"website"`
			Location    *string `json:"location"`
			Visibility  *string `json:"visibility"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Organization changes are invalid", nil)
			return
		}
		updates := map[string]any{}
		if request.DisplayName != nil {
			updates["display_name"] = strings.TrimSpace(*request.DisplayName)
		}
		if request.Description != nil && len(*request.Description) <= 5000 {
			updates["description"] = strings.TrimSpace(*request.Description)
		} else if request.Description != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_DESCRIPTION", "Organization description is too long", nil)
			return
		}
		if request.Website != nil {
			website := strings.TrimSpace(*request.Website)
			if website != "" {
				if _, err := validateProfileURL(website); err != nil {
					writeError(w, r, http.StatusBadRequest, "INVALID_WEBSITE", "Website must be an absolute HTTP or HTTPS URL", nil)
					return
				}
			}
			updates["website"] = website
		}
		if request.Location != nil {
			location := strings.TrimSpace(*request.Location)
			if len([]rune(location)) > 120 {
				writeError(w, r, http.StatusBadRequest, "INVALID_LOCATION", "Location must be at most 120 characters", nil)
				return
			}
			updates["location"] = location
		}
		if request.Visibility != nil {
			if *request.Visibility != model.VisibilityPublic && *request.Visibility != model.VisibilityPrivate {
				writeError(w, r, http.StatusBadRequest, "INVALID_VISIBILITY", "Visibility must be public or private", nil)
				return
			}
			updates["visibility"] = *request.Visibility
			updates["is_public"] = *request.Visibility == model.VisibilityPublic
		}
		if len(updates) == 0 {
			writeError(w, r, http.StatusBadRequest, "EMPTY_UPDATE", "At least one organization field must be provided", nil)
			return
		}
		if err := db.Model(&organization).Updates(updates).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update organization", nil)
			return
		}
		if err := db.First(&organization, organization.ID).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, organization)
	}
}

func DeleteOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || (!user.IsAdmin() && !organization.IsOwner(db, user.ID)) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization owner permission is required", nil)
			return
		}
		if err := db.Delete(&organization).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete organization", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func AddOrgMember(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		actor := middleware.GetUserFromContext(r.Context())
		if actor == nil || (!actor.IsAdmin() && !organization.IsAdmin(db, actor.ID)) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var request struct {
			UserID uint   `json:"user_id"`
			Role   string `json:"role"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.UserID == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A user identifier is required", nil)
			return
		}
		if request.Role == "" {
			request.Role = model.OrgRoleMember
		}
		if request.Role != model.OrgRoleOwner && request.Role != model.OrgRoleAdmin && request.Role != model.OrgRoleMember {
			writeError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Organization role is invalid", nil)
			return
		}
		if request.Role == model.OrgRoleOwner && !actor.IsAdmin() && !organization.IsOwner(db, actor.ID) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only an organization owner can assign ownership", nil)
			return
		}
		var member model.User
		if err := db.First(&member, request.UserID).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			return
		}
		if organization.IsMember(db, member.ID) {
			writeError(w, r, http.StatusConflict, "MEMBER_EXISTS", "User is already a member", nil)
			return
		}
		if err := organization.AddMember(db, member.ID, request.Role); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to add organization member", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"user_id": member.ID, "username": member.Username, "role": request.Role})
	}
}

func ListOrgMembers(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if !organizationPublic(organization) && (user == nil || !organization.IsMember(db, user.ID)) {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var members []model.OrganizationMember
		if err := db.Preload("User").Where("organization_id = ?", organization.ID).Order("created_at ASC, id ASC").Find(&members).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization members", nil)
			return
		}
		result := make([]map[string]any, 0, len(members))
		for _, member := range members {
			result = append(result, map[string]any{"user_id": member.UserID, "username": member.User.Username, "first_name": member.User.FirstName, "last_name": member.User.LastName, "role": member.Role, "joined_at": member.CreatedAt.UTC()})
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

func RemoveOrgMember(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, exists := findOrganization(db, r)
		if !exists {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		actor := middleware.GetUserFromContext(r.Context())
		if actor == nil || (!actor.IsAdmin() && !organization.IsAdmin(db, actor.ID)) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var member model.User
		if err := db.Where("username = ?", chi.URLParam(r, "username")).First(&member).Error; err != nil || !organization.IsMember(db, member.ID) {
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
			return
		}
		if !actor.IsAdmin() && !organization.IsOwner(db, actor.ID) && organization.IsOwner(db, member.ID) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only an owner can remove another owner", nil)
			return
		}
		if err := organization.RemoveMember(db, member.ID); err != nil {
			writeError(w, r, http.StatusConflict, "LAST_OWNER", "The last organization owner cannot be removed", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"removed": true})
	}
}

func findOrganization(db *gorm.DB, r *http.Request) (model.Organization, bool) {
	var organization model.Organization
	name := chi.URLParam(r, "name")
	if name == "" {
		name = chi.URLParam(r, "organization")
	}
	if !model.PublicNameSyntaxValid(name) || db.Where("name = ?", model.NormalizePublicName(name)).First(&organization).Error != nil || !organizationActive(db, organization.ID) {
		return model.Organization{}, false
	}
	return organization, true
}

func organizationPublic(organization model.Organization) bool {
	return organization.Visibility == model.VisibilityPublic
}
