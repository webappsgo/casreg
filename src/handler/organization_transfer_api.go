package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errOrganizationTransferForbidden = errors.New("organization ownership transfer is forbidden")
	errOrganizationTransferPassword  = errors.New("organization ownership transfer password is invalid")
	errOrganizationTransferMember    = errors.New("organization transfer target is unavailable")
	errOrganizationTransferSelf      = errors.New("organization ownership is already held by the requester")
)

// TransferOrganizationOwnership transfers an organization to one of its existing members.
func TransferOrganizationOwnership(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Organization service is unavailable", nil)
			return
		}
		var request struct {
			MemberID uint   `json:"member_id"`
			Password string `json:"password"`
			Confirm  string `json:"confirm"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.MemberID == 0 {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Transfer request is invalid", nil)
			return
		}
		slug := chi.URLParam(r, "slug")
		if request.Confirm != slug {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Organization confirmation does not match", nil)
			return
		}
		actor := middleware.GetUserFromContext(r.Context())
		if actor == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		org, found := findOrganizationSlug(db, slug)
		if !found {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var transferred struct {
			MemberID uint   `json:"member_id"`
			Username string `json:"username"`
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			var lockedOrg model.Organization
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lockedOrg, org.ID).Error; err != nil {
				return err
			}
			var currentOwner model.OrganizationMember
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("organization_id = ? AND user_id = ?", lockedOrg.ID, actor.ID).First(&currentOwner).Error; err != nil || currentOwner.Role != model.OrgRoleOwner {
				return errOrganizationTransferForbidden
			}
			if currentOwner.ID == request.MemberID {
				return errOrganizationTransferSelf
			}
			var ownerUser model.User
			if err := tx.First(&ownerUser, actor.ID).Error; err != nil {
				return err
			}
			if ownerUser.CheckPassword(request.Password) != nil {
				return errOrganizationTransferPassword
			}
			var nextOwner model.OrganizationMember
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Preload("User").Where("organization_id = ? AND id = ?", lockedOrg.ID, request.MemberID).First(&nextOwner).Error; err != nil {
				return errOrganizationTransferMember
			}
			if !nextOwner.User.IsActive || nextOwner.User.Status != "active" {
				return errOrganizationTransferMember
			}
			newOwner := tx.Model(&model.OrganizationMember{}).Where("organization_id = ? AND id = ? AND role <> ?", lockedOrg.ID, nextOwner.ID, model.OrgRoleOwner).Update("role", model.OrgRoleOwner)
			if newOwner.Error != nil {
				return newOwner.Error
			}
			if newOwner.RowsAffected != 1 {
				return errOrganizationTransferMember
			}
			oldOwner := tx.Model(&model.OrganizationMember{}).Where("organization_id = ? AND id = ? AND role = ?", lockedOrg.ID, currentOwner.ID, model.OrgRoleOwner).Update("role", model.OrgRoleAdmin)
			if oldOwner.Error != nil {
				return oldOwner.Error
			}
			if oldOwner.RowsAffected != 1 {
				return errOrganizationTransferForbidden
			}
			metadata, err := json.Marshal(map[string]uint{"old_owner_id": currentOwner.UserID, "new_owner_id": nextOwner.UserID})
			if err != nil {
				return err
			}
			audit := model.AuditLog{
				UserID: actor.ID, Action: "org.ownership_transferred", EntityType: model.AuditEntityOrganization,
				EntityID: lockedOrg.ID, EntityName: lockedOrg.Name,
				Description: fmt.Sprintf("Organization ownership transferred from user %d to user %d", currentOwner.UserID, nextOwner.UserID),
				IPAddress:   middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path,
				Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData, Metadata: string(metadata),
			}
			if err := tx.Create(&audit).Error; err != nil {
				return err
			}
			transferred.MemberID, transferred.Username = nextOwner.ID, nextOwner.User.Username
			return nil
		})
		switch {
		case errors.Is(err, errOrganizationTransferForbidden):
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization owner permission is required", nil)
		case errors.Is(err, errOrganizationTransferPassword):
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Password is incorrect", nil)
		case errors.Is(err, errOrganizationTransferMember):
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
		case errors.Is(err, errOrganizationTransferSelf):
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Select another organization member", nil)
		case err != nil:
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to transfer organization ownership", nil)
		default:
			writeSuccess(w, r, http.StatusOK, map[string]any{"owner": transferred})
		}
	}
}
