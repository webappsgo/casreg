package handler

import (
	"crypto/rand"
	"encoding/base64"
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

type organizationInviteRequest struct {
	Email     string     `json:"email"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type organizationInviteResponse struct {
	ID        uint      `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
	Delivery  string    `json:"delivery"`
}

type organizationSessionResponse struct {
	SessionID  string    `json:"session_id"`
	UserID     uint      `json:"user_id"`
	Username   string    `json:"username"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}

// ListOrganizationInvites returns pending invitations to organization admins.
func ListOrganizationInvites(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !organization.IsAdmin(db, user.ID) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var invites []model.OrganizationInvite
		if err := db.Where("organization_id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?", organization.ID, time.Now().UTC()).Order("created_at DESC, id DESC").Find(&invites).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization invitations", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, invites)
	}
}

// CreateOrganizationInvite mails a one-time invitation before persisting it.
func CreateOrganizationInvite(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var member model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", organization.ID, user.ID).First(&member).Error; err != nil {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		if member.Role != model.OrgRoleOwner && member.Role != model.OrgRoleAdmin {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var preferences model.OrganizationPreference
		if err := db.Where("organization_id = ?", organization.ID).First(&preferences).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization preferences", nil)
			return
		}
		if preferences.DefaultMemberRole == "" {
			preferences.DefaultMemberRole = model.OrgRoleMember
			preferences.AllowInvites = true
		}
		if member.Role == model.OrgRoleAdmin && !preferences.AllowInvites {
			writeError(w, r, http.StatusForbidden, "INVITES_DISABLED", "Organization invitations are disabled", nil)
			return
		}
		var request organizationInviteRequest
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation details are invalid", nil)
			return
		}
		request.Email = strings.ToLower(strings.TrimSpace(request.Email))
		parsedEmail, emailErr := mail.ParseAddress(request.Email)
		if emailErr != nil || parsedEmail.Address != request.Email || len(request.Email) > 320 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid email address is required", nil)
			return
		}
		role := request.Role
		if role == "" {
			role = preferences.DefaultMemberRole
			if member.Role == model.OrgRoleAdmin && role != model.OrgRoleMember {
				role = model.OrgRoleMember
			}
		}
		if role != model.OrgRoleMember && role != model.OrgRoleAdmin {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation role must be member or admin", nil)
			return
		}
		if member.Role == model.OrgRoleAdmin && role != model.OrgRoleMember {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization admins may invite members only", nil)
			return
		}
		if !inviteEmailAllowed(db, organization.ID, request.Email) {
			writeError(w, r, http.StatusConflict, "DUPLICATE_INVITE", "A pending invitation already exists for this email", nil)
			return
		}
		now := time.Now().UTC()
		expirationDays := 7
		if cfg.Organizations.Invites.ExpirationDays > 0 {
			expirationDays = cfg.Organizations.Invites.ExpirationDays
		}
		expiresAt, valid := organizationInviteExpiration(request.ExpiresAt, now, expirationDays)
		if !valid {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation expiration must be 1, 7, 14, or 30 days in the future", nil)
			return
		}
		tokenBytes := make([]byte, 32)
		if _, err := rand.Read(tokenBytes); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization invitation", nil)
			return
		}
		rawToken := base64.RawURLEncoding.EncodeToString(tokenBytes)
		if cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email delivery is unavailable", nil)
			return
		}
		origin, configured := activationURLOrigin(cfg, r)
		if !configured || !cfg.SMTP.Enabled {
			writeError(w, r, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email delivery is unavailable", nil)
			return
		}
		link := origin + pagePath(r, cfg, "/orgs/invite/accept/"+rawToken)
		orgName := organization.DisplayName
		if orgName == "" {
			orgName = organization.Name
		}
		if err := sendTransactionalEmail(cfg, request.Email, "Invitation to "+orgName, "Accept the organization invitation using this one-time link:", link); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email delivery is unavailable", nil)
			return
		}
		invite := model.OrganizationInvite{
			OrganizationID: organization.ID,
			Email:          request.Email,
			Role:           role,
			TokenHash:      model.HashToken(rawToken),
			ExpiresAt:      expiresAt,
		}
		if err := db.Create(&invite).Error; err != nil {
			if !inviteEmailAllowed(db, organization.ID, request.Email) {
				writeError(w, r, http.StatusConflict, "DUPLICATE_INVITE", "A pending invitation already exists for this email", nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save organization invitation", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, organizationInviteResponse{
			ID: invite.ID, Email: invite.Email, Role: invite.Role, ExpiresAt: invite.ExpiresAt,
			Status: "pending", Delivery: "sent",
		})
	}
}

// RevokeOrganizationInvite revokes a pending invite without revealing its token.
func RevokeOrganizationInvite(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !organization.IsAdmin(db, user.ID) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		inviteID := chi.URLParam(r, "invite_id")
		now := time.Now().UTC()
		result := db.Model(&model.OrganizationInvite{}).Where("id = ? AND organization_id = ? AND accepted_at IS NULL AND revoked_at IS NULL", inviteID, organization.ID).Update("revoked_at", now)
		if result.Error != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke organization invitation", nil)
			return
		}
		if result.RowsAffected == 0 {
			writeError(w, r, http.StatusNotFound, "INVITE_NOT_FOUND", "Invitation does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"revoked": true})
	}
}

// AcceptOrganizationInvite consumes an invitation and creates membership in one transaction.
func AcceptOrganizationInvite(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		rawToken := chi.URLParam(r, "token")
		if rawToken == "" {
			writeError(w, r, http.StatusNotFound, "INVITE_NOT_FOUND", "Invitation does not exist", nil)
			return
		}
		now := time.Now().UTC()
		var invite model.OrganizationInvite
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("token_hash = ? AND expires_at > ? AND accepted_at IS NULL AND revoked_at IS NULL", model.HashToken(rawToken), now).First(&invite).Error; err != nil {
				return err
			}
			if !user.EmailVerified || strings.ToLower(strings.TrimSpace(user.Email)) != invite.Email {
				return errInviteEmailMismatch
			}
			var existing model.OrganizationMember
			err := tx.Where("organization_id = ? AND user_id = ?", invite.OrganizationID, user.ID).First(&existing).Error
			if err == nil {
				return errInviteAlreadyMember
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			if err := tx.Model(&model.OrganizationInvite{}).Where("id = ? AND accepted_at IS NULL AND revoked_at IS NULL", invite.ID).Update("accepted_at", now).Error; err != nil {
				return err
			}
			return tx.Create(&model.OrganizationMember{OrganizationID: invite.OrganizationID, UserID: user.ID, Role: invite.Role}).Error
		})
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			writeError(w, r, http.StatusNotFound, "INVITE_NOT_FOUND", "Invitation does not exist", nil)
		case errors.Is(err, errInviteEmailMismatch):
			writeError(w, r, http.StatusForbidden, "INVITE_EMAIL_MISMATCH", "The verified account email does not match the invitation", nil)
		case errors.Is(err, errInviteAlreadyMember):
			writeError(w, r, http.StatusConflict, "ALREADY_MEMBER", "You are already a member of this organization", nil)
		case err != nil:
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to accept organization invitation", nil)
		default:
			var organization model.Organization
			if err := db.First(&organization, invite.OrganizationID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization invitation", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{
				"org":  map[string]string{"slug": organization.Name, "name": organization.DisplayName},
				"role": invite.Role, "joined_at": now,
			})
		}
	}
}

// ListOrganizationSessions lists active member sessions using opaque public IDs.
func ListOrganizationSessions(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !organization.IsAdmin(db, user.ID) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		page, perPage, valid := organizationSessionPagination(r)
		if !valid {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Pagination values are invalid", nil)
			return
		}
		now := time.Now().UTC()
		query := db.Table("user_sessions").Joins("JOIN organization_members ON organization_members.user_id = user_sessions.user_id AND organization_members.deleted_at IS NULL").Joins("JOIN users ON users.id = user_sessions.user_id AND users.deleted_at IS NULL").Where("organization_members.organization_id = ? AND user_sessions.revoked_at IS NULL AND user_sessions.expires_at > ?", organization.ID, now)
		var total int64
		if err := query.Count(&total).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization sessions", nil)
			return
		}
		var rows []struct {
			ID           uint
			UserID       uint
			Username     string
			StartedAt    time.Time
			LastActiveAt time.Time
			IPAddress    string
			UserAgent    string
			ExpiresAt    time.Time
		}
		if err := query.Select("user_sessions.id, user_sessions.user_id, users.username, user_sessions.started_at, user_sessions.last_active_at, user_sessions.ip_address, user_sessions.user_agent, user_sessions.expires_at").Order("user_sessions.last_active_at DESC, user_sessions.id DESC").Offset((page - 1) * perPage).Limit(perPage).Scan(&rows).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization sessions", nil)
			return
		}
		data := make([]organizationSessionResponse, 0, len(rows))
		for _, row := range rows {
			var reference model.OrganizationSessionReference
			err := db.Where("organization_id = ? AND session_id = ? AND expires_at > ?", organization.ID, row.ID, now).First(&reference).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				opaque, genErr := newOrganizationSessionID()
				if genErr != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization sessions", nil)
					return
				}
				reference = model.OrganizationSessionReference{OpaqueID: opaque, OrganizationID: organization.ID, SessionID: row.ID, ExpiresAt: row.ExpiresAt}
				if err := db.Create(&reference).Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization sessions", nil)
					return
				}
			} else if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization sessions", nil)
				return
			}
			data = append(data, organizationSessionResponse{SessionID: reference.OpaqueID, UserID: row.UserID, Username: row.Username, CreatedAt: row.StartedAt, LastSeenAt: row.LastActiveAt, IP: row.IPAddress, UserAgent: row.UserAgent})
		}
		totalPages := int((total + int64(perPage) - 1) / int64(perPage))
		writeJSON(w, r, http.StatusOK, apiResponse{OK: true, Data: data, Pagination: map[string]int{"page": page, "per_page": perPage, "total": int(total), "total_pages": totalPages}})
	}
}

// RevokeOrganizationSession ends a member session identified by an opaque ID.
func RevokeOrganizationSession(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
		if !ok {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var actor model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", organization.ID, user.ID).First(&actor).Error; err != nil || (actor.Role != model.OrgRoleOwner && actor.Role != model.OrgRoleAdmin) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		var reference model.OrganizationSessionReference
		if err := db.Where("opaque_id = ? AND organization_id = ? AND expires_at > ?", chi.URLParam(r, "session_id"), organization.ID, time.Now().UTC()).First(&reference).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
			return
		}
		var target model.UserSession
		if err := db.Where("id = ? AND revoked_at IS NULL AND expires_at > ?", reference.SessionID, time.Now().UTC()).First(&target).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
			return
		}
		var targetMember model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", organization.ID, target.UserID).First(&targetMember).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
			return
		}
		if actor.Role == model.OrgRoleAdmin && targetMember.Role == model.OrgRoleOwner {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization admins cannot end an owner's session", nil)
			return
		}
		now := time.Now().UTC()
		if err := db.Model(&model.UserSession{}).Where("id = ? AND revoked_at IS NULL", target.ID).Update("revoked_at", now).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to end organization session", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"revoked": true})
	}
}

func organizationSessionPagination(r *http.Request) (int, int, bool) {
	page, perPage := 1, 25
	var err error
	if value := r.URL.Query().Get("page"); value != "" {
		page, err = strconv.Atoi(value)
		if err != nil || page < 1 {
			return 0, 0, false
		}
	}
	if value := r.URL.Query().Get("per_page"); value != "" {
		perPage, err = strconv.Atoi(value)
		if err != nil || perPage < 1 || perPage > 100 {
			return 0, 0, false
		}
	}
	return page, perPage, true
}

func newOrganizationSessionID() (string, error) {
	bytes := make([]byte, 18)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

var (
	errInviteEmailMismatch = errors.New("invitation email mismatch")
	errInviteAlreadyMember = errors.New("already an organization member")
)

func inviteEmailAllowed(db *gorm.DB, organizationID uint, email string) bool {
	var count int64
	return db.Model(&model.OrganizationInvite{}).Where("organization_id = ? AND lower(email) = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?", organizationID, email, time.Now().UTC()).Count(&count).Error == nil && count == 0
}

func findOrganizationSlug(db *gorm.DB, slug string) (model.Organization, bool) {
	var organization model.Organization
	if !model.PublicNameSyntaxValid(slug) || db.Where("name = ?", model.NormalizePublicName(slug)).First(&organization).Error != nil || !organizationActive(db, organization.ID) {
		return model.Organization{}, false
	}
	return organization, true
}

func organizationActive(db *gorm.DB, organizationID uint) bool {
	var organization model.Organization
	if err := db.First(&organization, organizationID).Error; err != nil {
		return false
	}
	if organization.Status != "" && organization.Status != "active" {
		return false
	}
	var state model.OrganizationModerationState
	err := db.Where("organization_id = ?", organizationID).First(&state).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return true
	}
	return err == nil && state.Status == "active"
}

func organizationInviteExpiration(requested *time.Time, now time.Time, defaultDays int) (time.Time, bool) {
	if requested == nil {
		return now.Add(time.Duration(defaultDays) * 24 * time.Hour), true
	}
	value := requested.UTC()
	if !value.After(now) || value.After(now.Add(30*24*time.Hour)) {
		return time.Time{}, false
	}
	return value, true
}
