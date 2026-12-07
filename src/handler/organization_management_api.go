package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type orgMemberDetail struct {
	ID                uint      `json:"id"`
	Username          string    `json:"username"`
	DisplayName       string    `json:"display_name"`
	Role              string    `json:"role"`
	JoinedAt          time.Time `json:"joined_at"`
	Email             *string   `json:"email,omitempty"`
	ProfileVisibility string    `json:"profile_visibility,omitempty"`
}

// GetOrganizationMember resolves member_id as an organization_members row ID.
func GetOrganizationMember(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		id, err := strconv.ParseUint(chi.URLParam(r, "member_id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
			return
		}
		var member model.OrganizationMember
		if err := db.Preload("User").Where("organization_id = ? AND id = ?", org.ID, id).First(&member).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
			return
		}
		viewer := middleware.GetUserFromContext(r.Context())
		viewerMember := model.OrganizationMember{}
		isMember := viewer != nil && db.Where("organization_id = ? AND user_id = ?", org.ID, viewer.ID).First(&viewerMember).Error == nil
		privileged := isMember && (viewerMember.Role == model.OrgRoleOwner || viewerMember.Role == model.OrgRoleAdmin)
		if !privileged && member.User.Visibility == model.VisibilityHidden {
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
			return
		}
		if !isMember && (!organizationPublic(org) || member.User.Visibility != model.VisibilityPublic) {
			writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
			return
		}
		name := member.User.DisplayName
		if name == "" {
			name = strings.TrimSpace(member.User.FirstName + " " + member.User.LastName)
		}
		result := orgMemberDetail{ID: member.ID, Username: member.User.Username, DisplayName: name, Role: member.Role, JoinedAt: member.CreatedAt.UTC()}
		if member.User.Visibility != model.VisibilityPublic {
			if !isMember || !member.User.OrgVisibility {
				result.DisplayName = ""
			} else {
				result.ProfileVisibility = "org_only"
			}
		}
		if privileged {
			email := member.User.Email
			result.Email = &email
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

// UpdateOrganizationMember changes only member/admin roles; ownership transfers
// through the dedicated transfer flow.
func UpdateOrganizationMember(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, actor, member, ok := authorizedOrganizationMember(db, w, r)
		if !ok {
			return
		}
		var request struct {
			Role string `json:"role"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || (request.Role != model.OrgRoleAdmin && request.Role != model.OrgRoleMember) {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Role must be member or admin", nil)
			return
		}
		if actor.Role == model.OrgRoleAdmin && (member.Role != model.OrgRoleMember || request.Role != model.OrgRoleMember) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization admins may manage regular members only", nil)
			return
		}
		if member.Role == model.OrgRoleOwner {
			writeError(w, r, http.StatusConflict, "OWNERSHIP_TRANSFER_REQUIRED", "Transfer ownership before changing this role", nil)
			return
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.OrganizationMember{}).Where("organization_id = ? AND id = ?", org.ID, member.ID).Update("role", request.Role).Error; err != nil {
				return err
			}
			return tx.Create(&model.AuditLog{UserID: actor.UserID, Action: "org.member_role_changed", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "Organization member role changed", IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData, Metadata: `{"member_id":"` + strconv.FormatUint(uint64(member.ID), 10) + `","role":"` + request.Role + `"}`}).Error
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update organization member", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"id": member.ID, "org_id": org.ID, "user_id": member.UserID, "role": request.Role, "created_at": member.CreatedAt})
	}
}

// RemoveOrganizationMember deletes a membership by membership-row ID.
func RemoveOrganizationMember(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, actor, member, ok := authorizedOrganizationMember(db, w, r)
		if !ok {
			return
		}
		var request struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 && decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Removal details are invalid", nil)
			return
		}
		request.Reason = strings.TrimSpace(request.Reason)
		if len([]rune(request.Reason)) > 200 {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Reason must be at most 200 characters", nil)
			return
		}
		if actor.Role == model.OrgRoleAdmin && member.Role != model.OrgRoleMember {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization admins may remove regular members only", nil)
			return
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			if member.Role == model.OrgRoleOwner {
				var owners int64
				if err := tx.Model(&model.OrganizationMember{}).Where("organization_id = ? AND role = ?", org.ID, model.OrgRoleOwner).Count(&owners).Error; err != nil {
					return err
				}
				if owners <= 1 {
					return errors.New("last_owner")
				}
			}
			if err := tx.Where("organization_id = ? AND id = ?", org.ID, member.ID).Delete(&model.OrganizationMember{}).Error; err != nil {
				return err
			}
			description := "Organization member removed; reason=none"
			if request.Reason != "" {
				description = "Organization member removed; reason=" + request.Reason
			}
			return tx.Create(&model.AuditLog{UserID: actor.UserID, Action: "org.member_removed", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: description, IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}).Error
		})
		if errors.Is(err, errors.New("last_owner")) || err != nil && err.Error() == "last_owner" {
			writeError(w, r, http.StatusConflict, "LAST_OWNER", "Transfer ownership before removing the last owner", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to remove organization member", nil)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// LeaveOrganization removes the authenticated user's membership.
func LeaveOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, 401, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var member model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", org.ID, user.ID).First(&member).Error; err != nil {
			writeError(w, r, 404, "MEMBER_NOT_FOUND", "Organization membership does not exist", nil)
			return
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			if member.Role == model.OrgRoleOwner {
				var count int64
				if err := tx.Model(&model.OrganizationMember{}).Where("organization_id = ? AND role = ?", org.ID, model.OrgRoleOwner).Count(&count).Error; err != nil {
					return err
				}
				if count <= 1 {
					return errors.New("last_owner")
				}
			}
			if err := tx.Delete(&member).Error; err != nil {
				return err
			}
			return tx.Create(&model.AuditLog{UserID: user.ID, Action: "org.member_left", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "Organization member left", IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}).Error
		})
		if err != nil && err.Error() == "last_owner" {
			writeError(w, r, 409, "LAST_OWNER", "Transfer ownership before leaving", nil)
			return
		}
		if err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to leave organization", nil)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func authorizedOrganizationMember(db *gorm.DB, w http.ResponseWriter, r *http.Request) (*model.Organization, *model.OrganizationMember, *model.OrganizationMember, bool) {
	org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
	if !ok {
		writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
		return nil, nil, nil, false
	}
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		writeError(w, r, 401, "UNAUTHORIZED", "Authentication required", nil)
		return nil, nil, nil, false
	}
	var actor model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, user.ID).First(&actor).Error; err != nil || actor.Role == model.OrgRoleMember {
		writeError(w, r, 403, "FORBIDDEN", "Organization administration permission is required", nil)
		return nil, nil, nil, false
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "member_id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, r, 404, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
		return nil, nil, nil, false
	}
	var member model.OrganizationMember
	if err := db.Where("organization_id = ? AND id = ?", org.ID, id).First(&member).Error; err != nil {
		writeError(w, r, 404, "MEMBER_NOT_FOUND", "Organization member does not exist", nil)
		return nil, nil, nil, false
	}
	return &org, &actor, &member, true
}

// GetOrganizationSettings and UpdateOrganizationSettings expose only settings
// defined by PART 35 and never serialize persistence identifiers.
func GetOrganizationSettings(db *gorm.DB) http.HandlerFunc    { return organizationSettings(db, false) }
func UpdateOrganizationSettings(db *gorm.DB) http.HandlerFunc { return organizationSettings(db, true) }
func organizationSettings(db *gorm.DB, update bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, 401, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var actor model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", org.ID, user.ID).First(&actor).Error; err != nil {
			writeError(w, r, 403, "FORBIDDEN", "Organization membership is required", nil)
			return
		}
		if actor.Role != model.OrgRoleOwner && actor.Role != model.OrgRoleAdmin {
			writeError(w, r, 403, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var settings model.OrganizationPreference
		if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "organization_id"}}, DoNothing: true}).Create(&model.OrganizationPreference{OrganizationID: org.ID, DefaultMemberRole: model.OrgRoleMember, AllowInvites: true, ShowMembers: true, ShowActivity: true, NotifyNewMember: true, NotifyMemberLeave: true, NotifyRoleChange: true, NotifyTokenActivity: true, NotifyBilling: true}).Error; err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization settings", nil)
			return
		}
		if update {
			var req struct {
				Name         *string `json:"name"`
				Description  *string `json:"description"`
				Website      *string `json:"website"`
				Location     *string `json:"location"`
				Visibility   *string `json:"visibility"`
				DefaultRole  *string `json:"default_member_role"`
				Require2FA   *bool   `json:"require_2fa"`
				AllowInvites *bool   `json:"allow_invites"`
				ShowMembers  *bool   `json:"show_members"`
				ShowActivity *bool   `json:"show_activity"`
			}
			if decodeIdentityRequest(w, r, &req) != nil {
				writeError(w, r, 400, "INVALID_REQUEST", "Organization settings are invalid", nil)
				return
			}
			values := map[string]any{}
			orgValues := map[string]any{}
			if req.Name != nil {
				name := strings.TrimSpace(*req.Name)
				if name == "" || len([]rune(name)) > 100 {
					writeError(w, r, 400, "VALIDATION_FAILED", "Organization name must contain 1 to 100 characters", nil)
					return
				}
				orgValues["display_name"] = name
			}
			if req.Description != nil {
				if len([]rune(*req.Description)) > 500 {
					writeError(w, r, 400, "VALIDATION_FAILED", "Description must be at most 500 characters", nil)
					return
				}
				orgValues["description"] = strings.TrimSpace(*req.Description)
			}
			if req.Website != nil {
				website := strings.TrimSpace(*req.Website)
				if website != "" {
					if _, err := validateProfileURL(website); err != nil {
						writeError(w, r, 400, "VALIDATION_FAILED", "Website must be an absolute HTTP or HTTPS URL", nil)
						return
					}
				}
				orgValues["website"] = website
			}
			if req.Location != nil {
				location := strings.TrimSpace(*req.Location)
				if len([]rune(location)) > 120 {
					writeError(w, r, 400, "VALIDATION_FAILED", "Location must be at most 120 characters", nil)
					return
				}
				orgValues["location"] = location
			}
			if req.Visibility != nil {
				if *req.Visibility != model.VisibilityPublic && *req.Visibility != model.VisibilityPrivate {
					writeError(w, r, 400, "VALIDATION_FAILED", "Visibility must be public or private", nil)
					return
				}
				orgValues["visibility"] = *req.Visibility
				orgValues["is_public"] = *req.Visibility == model.VisibilityPublic
			}
			if req.DefaultRole != nil {
				if *req.DefaultRole != model.OrgRoleMember && *req.DefaultRole != model.OrgRoleAdmin {
					writeError(w, r, 400, "VALIDATION_FAILED", "Default role must be member or admin", nil)
					return
				}
				if actor.Role == model.OrgRoleAdmin && *req.DefaultRole != model.OrgRoleMember {
					writeError(w, r, 403, "FORBIDDEN", "Admins may set the default role to member only", nil)
					return
				}
				values["default_member_role"] = *req.DefaultRole
			}
			if req.Require2FA != nil {
				if *req.Require2FA && !settings.Require2FA {
					enabled, err := model.HasEnabledTOTP(db, "user", orgOwnerID(db, org.ID))
					if err != nil {
						writeError(w, r, 500, "SERVER_ERROR", "Unable to verify owner security factors", nil)
						return
					}
					var passkeys int64
					if db.Model(&model.Passkey{}).Where("user_type = ? AND user_id = ?", "user", orgOwnerID(db, org.ID)).Count(&passkeys).Error != nil {
						writeError(w, r, 500, "SERVER_ERROR", "Unable to verify owner security factors", nil)
						return
					}
					if !enabled && passkeys == 0 {
						writeError(w, r, 409, "OWNER_2FA_REQUIRED", "The owner must enroll a verified TOTP or passkey first", nil)
						return
					}
				}
				values["require_2fa"] = *req.Require2FA
			}
			if req.AllowInvites != nil {
				values["allow_invites"] = *req.AllowInvites
			}
			if req.ShowMembers != nil {
				values["show_members"] = *req.ShowMembers
			}
			if req.ShowActivity != nil {
				values["show_activity"] = *req.ShowActivity
			}
			if len(values) == 0 && len(orgValues) == 0 {
				writeError(w, r, 400, "EMPTY_UPDATE", "At least one setting must be provided", nil)
				return
			}
			if len(orgValues) > 0 {
				if err := db.Model(org).Updates(orgValues).Error; err != nil {
					writeError(w, r, 500, "SERVER_ERROR", "Unable to update organization profile", nil)
					return
				}
				if err := db.First(org, org.ID).Error; err != nil {
					writeError(w, r, 500, "SERVER_ERROR", "Unable to reload organization profile", nil)
					return
				}
			}
			if err := db.Model(&model.OrganizationPreference{}).Where("organization_id = ?", org.ID).Updates(values).Error; err != nil {
				writeError(w, r, 500, "SERVER_ERROR", "Unable to update organization settings", nil)
				return
			}
			if err := model.CreateAuditLog(db, user.ID, model.AuditActionUpdate, model.AuditEntityOrganization, org.ID, org.Name, "org.settings_updated", middleware.ClientIP(r), model.AuditCategoryConfiguration); err != nil {
				writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Unable to record organization settings change", nil)
				return
			}
		}
		if err := db.Where("organization_id = ?", org.ID).First(&settings).Error; err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization settings", nil)
			return
		}
		var count int64
		_ = db.Model(&model.OrganizationMember{}).Where("organization_id = ?", org.ID).Count(&count).Error
		writeSuccess(w, r, 200, map[string]any{"general": map[string]any{"name": org.DisplayName, "slug": org.Name, "description": org.Description, "website": org.Website, "location": org.Location, "visibility": org.Visibility}, "members": map[string]any{"default_role": settings.DefaultMemberRole, "require_2fa": settings.Require2FA, "member_count": count}, "your_permissions": map[string]bool{"can_edit_settings": actor.Role == model.OrgRoleOwner || actor.Role == model.OrgRoleAdmin, "can_manage_members": actor.Role == model.OrgRoleOwner || actor.Role == model.OrgRoleAdmin, "can_manage_billing": false, "can_delete_org": actor.Role == model.OrgRoleOwner}})
	}
}

type organizationEmailView struct {
	Email        *string `json:"email"`
	Verified     bool    `json:"verified"`
	PendingEmail *string `json:"pending_email"`
}

func GetOrganizationEmail(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		if !organizationAdminAccess(db, r, org.ID, false) {
			writeError(w, r, 403, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		state, err := organizationEmailState(db, org.ID)
		if err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization email", nil)
			return
		}
		writeSuccess(w, r, 200, emailView(state))
	}
}

func UpdateOrganizationEmail(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, 401, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !organizationAdminAccess(db, r, org.ID, false) {
			writeError(w, r, 403, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var req struct {
			Email json.RawMessage `json:"email"`
		}
		if decodeIdentityRequest(w, r, &req) != nil || len(req.Email) == 0 {
			writeError(w, r, 400, "INVALID_REQUEST", "Organization email is invalid", nil)
			return
		}
		if string(req.Email) == "null" {
			state, err := organizationEmailState(db, org.ID)
			if err != nil {
				writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization email", nil)
				return
			}
			state.Email = ""
			state.Verified = false
			state.PendingEmail = ""
			state.TokenHash = ""
			state.ExpiresAt = nil
			state.RequestedByID = 0
			if err := db.Save(&state).Error; err != nil {
				writeError(w, r, 500, "SERVER_ERROR", "Unable to remove organization email", nil)
				return
			}
			if err := db.Create(&model.AuditLog{UserID: user.ID, Action: "org.email_changed", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "action=removed", IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}).Error; err != nil {
				writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Unable to record organization email change", nil)
				return
			}
			writeSuccess(w, r, 200, map[string]any{"email": nil})
			return
		}
		var address string
		if json.Unmarshal(req.Email, &address) != nil {
			writeError(w, r, 400, "VALIDATION_FAILED", "Email must be a valid address or null", nil)
			return
		}
		address = strings.ToLower(strings.TrimSpace(address))
		if address == "" {
			writeError(w, r, 400, "VALIDATION_FAILED", "Email must be a valid address or null", nil)
			return
		}
		parsed, err := mail.ParseAddress(address)
		if err != nil || parsed.Address != address || len(address) > 320 {
			writeError(w, r, 400, "VALIDATION_FAILED", "Email must be a valid address", nil)
			return
		}
		if cfg == nil || !cfg.SMTP.Enabled {
			writeError(w, r, 503, "EMAIL_DELIVERY_UNAVAILABLE", "Email verification delivery is unavailable", nil)
			return
		}
		origin, configured := activationURLOrigin(cfg, r)
		if !configured {
			writeError(w, r, 503, "PUBLIC_ORIGIN_REQUIRED", "A public server address is required to send a verification link", nil)
			return
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to create email verification", nil)
			return
		}
		token := hex.EncodeToString(random[:])
		digest := sha256.Sum256([]byte(token))
		now := time.Now().UTC()
		state, err := organizationEmailState(db, org.ID)
		if err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization email", nil)
			return
		}
		previous := state
		state.PendingEmail = address
		state.TokenHash = hex.EncodeToString(digest[:])
		state.RequestedByID = user.ID
		expiry := now.Add(24 * time.Hour)
		state.ExpiresAt = &expiry
		if err := db.Save(&state).Error; err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to save organization email", nil)
			return
		}
		if err := db.Create(&model.AuditLog{UserID: user.ID, Action: "org.email_changed", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "action=set", IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}).Error; err != nil {
			writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Unable to record organization email change", nil)
			return
		}
		verifyURL := strings.TrimRight(origin, "/") + "/orgs/" + org.Name + "/email/verify/" + token
		if err := sendVerificationEmail(cfg, address, verifyURL); err != nil {
			if rollbackErr := db.Model(&model.OrganizationEmailState{}).Where("id = ?", state.ID).Updates(map[string]any{"pending_email": previous.PendingEmail, "token_hash": previous.TokenHash, "expires_at": previous.ExpiresAt}).Error; rollbackErr != nil {
				writeError(w, r, 500, "SERVER_ERROR", "Unable to restore organization email verification state", nil)
				return
			}
			writeError(w, r, 503, "EMAIL_DELIVERY_UNAVAILABLE", "Email verification delivery is unavailable", nil)
			return
		}
		writeSuccess(w, r, 202, map[string]string{"status": "pending_verification"})
	}
}

func ConfirmOrganizationEmail(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to confirm the email address", nil)
			return
		}
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Verification is invalid or expired", nil)
			return
		}
		raw := chi.URLParam(r, "token")
		digest := sha256.Sum256([]byte(raw))
		hash := hex.EncodeToString(digest[:])
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			var state model.OrganizationEmailState
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("organization_id = ? AND token_hash = ? AND expires_at > ? AND pending_email <> ''", org.ID, hash, now).First(&state).Error; err != nil {
				return err
			}
			state.Email = state.PendingEmail
			state.PendingEmail = ""
			state.Verified = true
			state.TokenHash = ""
			state.ExpiresAt = nil
			if err := tx.Save(&state).Error; err != nil {
				return err
			}
			return tx.Create(&model.AuditLog{UserID: state.RequestedByID, Action: "org.email_changed", EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name, Description: "Organization email verified", Severity: model.AuditSeverityInfo, Category: model.AuditCategoryData}).Error
		})
		if err != nil {
			writeError(w, r, 404, "INVALID_VERIFICATION", "Verification is invalid or expired", nil)
			return
		}
		writeSuccess(w, r, 200, map[string]string{"status": "verified"})
	}
}

func GetOrganizationEmailPreferences(db *gorm.DB) http.HandlerFunc {
	return organizationEmailPreferences(db, false)
}
func UpdateOrganizationEmailPreferences(db *gorm.DB) http.HandlerFunc {
	return organizationEmailPreferences(db, true)
}
func organizationEmailPreferences(db *gorm.DB, update bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, 404, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, 401, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !organizationAdminAccess(db, r, org.ID, false) {
			writeError(w, r, 403, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var prefs model.OrganizationPreference
		if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "organization_id"}}, DoNothing: true}).Create(&model.OrganizationPreference{OrganizationID: org.ID, DefaultMemberRole: model.OrgRoleMember, AllowInvites: true, ShowMembers: true, ShowActivity: true, NotifyNewMember: true, NotifyMemberLeave: true, NotifyRoleChange: true, NotifyTokenActivity: true, NotifyBilling: true}).Error; err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization preferences", nil)
			return
		}
		if update {
			var input struct {
				UseOwnerEmail         *bool `json:"use_owner_email"`
				NotifyNewMember       *bool `json:"notify_new_member"`
				NotifyMemberLeave     *bool `json:"notify_member_leave"`
				NotifyRoleChange      *bool `json:"notify_role_change"`
				NotifyTokenActivity   *bool `json:"notify_token_activity"`
				NotifyActivitySummary *bool `json:"notify_activity_summary"`
				NotifyBilling         *bool `json:"notify_billing"`
			}
			if decodeIdentityRequest(w, r, &input) != nil {
				writeError(w, r, 400, "INVALID_REQUEST", "Notification preferences are invalid", nil)
				return
			}
			values := map[string]any{}
			if input.UseOwnerEmail != nil {
				values["use_owner_email"] = *input.UseOwnerEmail
			}
			if input.NotifyNewMember != nil {
				values["notify_new_member"] = *input.NotifyNewMember
			}
			if input.NotifyMemberLeave != nil {
				values["notify_member_leave"] = *input.NotifyMemberLeave
			}
			if input.NotifyRoleChange != nil {
				values["notify_role_change"] = *input.NotifyRoleChange
			}
			if input.NotifyTokenActivity != nil {
				values["notify_token_activity"] = *input.NotifyTokenActivity
			}
			if input.NotifyActivitySummary != nil {
				values["notify_activity_summary"] = *input.NotifyActivitySummary
			}
			if input.NotifyBilling != nil {
				values["notify_billing"] = *input.NotifyBilling
			}
			if len(values) != 7 {
				writeError(w, r, 400, "VALIDATION_FAILED", "All seven notification preferences are required", nil)
				return
			}
			if err := db.Model(&prefs).Where("organization_id = ?", org.ID).Updates(values).Error; err != nil {
				writeError(w, r, 500, "SERVER_ERROR", "Unable to save organization preferences", nil)
				return
			}
			if err := model.CreateAuditLog(db, user.ID, model.AuditActionUpdate, model.AuditEntityOrganization, org.ID, org.Name, "org.email_preferences_changed", middleware.ClientIP(r), model.AuditCategoryConfiguration); err != nil {
				writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Unable to record preference change", nil)
				return
			}
		}
		if err := db.Where("organization_id = ?", org.ID).First(&prefs).Error; err != nil {
			writeError(w, r, 500, "SERVER_ERROR", "Unable to read organization preferences", nil)
			return
		}
		writeSuccess(w, r, 200, map[string]bool{"use_owner_email": prefs.UseOwnerEmail, "notify_new_member": prefs.NotifyNewMember, "notify_member_leave": prefs.NotifyMemberLeave, "notify_role_change": prefs.NotifyRoleChange, "notify_token_activity": prefs.NotifyTokenActivity, "notify_activity_summary": prefs.NotifyActivitySummary, "notify_billing": prefs.NotifyBilling})
	}
}

func organizationAdminAccess(db *gorm.DB, r *http.Request, orgID uint, ownerOnly bool) bool {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		return false
	}
	var member model.OrganizationMember
	if db.Where("organization_id = ? AND user_id = ?", orgID, user.ID).First(&member).Error != nil {
		return false
	}
	return member.Role == model.OrgRoleOwner || !ownerOnly && member.Role == model.OrgRoleAdmin
}
func orgOwnerID(db *gorm.DB, orgID uint) uint {
	var owner model.OrganizationMember
	if db.Where("organization_id = ? AND role = ?", orgID, model.OrgRoleOwner).Order("id ASC").First(&owner).Error != nil {
		return 0
	}
	return owner.UserID
}
func organizationEmailState(db *gorm.DB, orgID uint) (model.OrganizationEmailState, error) {
	var state model.OrganizationEmailState
	err := db.Where("organization_id = ?", orgID).First(&state).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		state.OrganizationID = orgID
		err = db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "organization_id"}}, DoNothing: true}).Create(&state).Error
		if err == nil {
			err = db.Where("organization_id = ?", orgID).First(&state).Error
		}
	}
	return state, err
}
func emailView(state model.OrganizationEmailState) organizationEmailView {
	result := organizationEmailView{Verified: state.Verified}
	if state.Email != "" {
		value := state.Email
		result.Email = &value
	}
	if state.PendingEmail != "" {
		value := state.PendingEmail
		result.PendingEmail = &value
	}
	return result
}
