package handler

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type moderatedOrganization struct {
	ID          uint      `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Visibility  string    `json:"visibility"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	MemberCount int64     `json:"member_count"`
	Description string    `json:"description,omitempty"`
	OwnerID     uint      `json:"owner_id,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// AdminCreateOrganization creates an organization with an active regular-user
// owner and records the moderation event in the same transaction.
func AdminCreateOrganization(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Organizations.Enabled || cfg.Organizations.CreationMode == "disabled" {
			writeError(w, r, http.StatusForbidden, "ORGANIZATION_CREATION_DISABLED", "Organization creation is disabled", nil)
			return
		}
		var input struct {
			Slug  string `json:"slug"`
			Name  string `json:"name"`
			Owner string `json:"owner"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Organization details are invalid", nil)
			return
		}
		input.Slug = model.NormalizePublicName(strings.TrimSpace(input.Slug))
		input.Name = strings.TrimSpace(input.Name)
		input.Owner = strings.TrimSpace(input.Owner)
		if !model.PublicNameSyntaxValid(input.Slug) || input.Name == "" || utf8.RuneCountInString(input.Name) > 100 || input.Owner == "" {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Slug, name, and owner are required and must be valid", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Organization storage is unavailable", nil)
			return
		}
		var owner model.User
		if err := db.Where("LOWER(username) = ? AND is_active = ? AND status = ?", strings.ToLower(input.Owner), true, "active").First(&owner).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				writeError(w, r, http.StatusNotFound, "OWNER_NOT_FOUND", "Active regular user does not exist", nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify organization owner", nil)
			}
			return
		}
		var existing int64
		if err := db.Model(&model.Organization{}).Where("name = ?", input.Slug).Count(&existing).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization", nil)
			return
		}
		if existing > 0 {
			writeError(w, r, http.StatusConflict, "ORGANIZATION_EXISTS", "Organization slug is already in use", nil)
			return
		}
		organization := model.Organization{Name: input.Slug, DisplayName: input.Name, Visibility: model.VisibilityPublic, IsPublic: true}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&organization).Error; err != nil {
				return err
			}
			if err := tx.Create(&model.OrganizationMember{OrganizationID: organization.ID, UserID: owner.ID, Role: model.OrgRoleOwner}).Error; err != nil {
				return err
			}
			if err := tx.Create(&model.OrganizationModerationState{OrganizationID: organization.ID, Status: "active"}).Error; err != nil {
				return err
			}
			return createOrganizationModerationAudit(tx, r, admin, "org.created", organization.ID, organization.Name, map[string]any{"owner_id": owner.ID, "slug": organization.Name})
		}); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				writeError(w, r, http.StatusConflict, "ORGANIZATION_EXISTS", "Organization slug is already in use", nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization", nil)
			}
			return
		}
		item, err := organizationModerationView(db, organization, true)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read the created organization", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, item)
	}
}

// AdminDeleteOrganization soft-deletes an organization and records its purge
// deadline; the scheduled purge must preserve audit records by slug snapshot.
func AdminDeleteOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Confirm bool   `json:"confirm"`
			Slug    string `json:"slug"`
			Reason  string `json:"reason"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || !input.Confirm {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Deletion confirmation is required", nil)
			return
		}
		slug := chi.URLParam(r, "slug")
		if input.Slug != slug || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) < 10 || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) > 500 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "The exact slug and a 10 to 500 character reason are required", nil)
			return
		}
		var organization model.Organization
		if db == nil || db.Unscoped().Where("name = ?", model.NormalizePublicName(slug)).First(&organization).Error != nil {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var state model.OrganizationModerationState
		if err := db.Where("organization_id = ?", organization.ID).First(&state).Error; err != nil && err != gorm.ErrRecordNotFound {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization status", nil)
			return
		}
		if state.Status == "deleted" {
			writeError(w, r, http.StatusConflict, "ORGANIZATION_DELETED", "Organization is already deleted", nil)
			return
		}
		now := time.Now().UTC()
		purgeAfter := now.Add(30 * 24 * time.Hour)
		admin := middleware.GetServerAdminFromContext(r.Context())
		if err := db.Transaction(func(tx *gorm.DB) error {
			state = model.OrganizationModerationState{OrganizationID: organization.ID, Status: "deleted", DeletedAt: &now, PurgeAfter: &purgeAfter}
			if err := tx.Where("organization_id = ?", organization.ID).Assign(state).FirstOrCreate(&state).Error; err != nil {
				return err
			}
			if err := tx.Unscoped().Model(&organization).Updates(map[string]any{"status": "deleted", "deleted_at": now, "purge_after": purgeAfter}).Error; err != nil {
				return err
			}
			return createOrganizationModerationAudit(tx, r, admin, "org.deleted", organization.ID, organization.Name, map[string]any{"slug": organization.Name, "reason": strings.TrimSpace(input.Reason), "purge_after": purgeAfter})
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete organization", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]any{"slug": organization.Name, "status": "deleted", "purge_after": purgeAfter.Format(time.RFC3339)})
	}
}

// AdminModeratedOrganizations lists organization metadata without member PII.
func AdminModeratedOrganizations(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Organization storage is unavailable", nil)
			return
		}
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 || parsed > 100 {
				writeError(w, r, http.StatusBadRequest, "INVALID_LIMIT", "Limit must be between 1 and 100", nil)
				return
			}
			limit = parsed
		}
		cursor, err := decodeOrganizationCursor(r.URL.Query().Get("cursor"))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Cursor is invalid", nil)
			return
		}
		status := strings.TrimSpace(r.URL.Query().Get("status"))
		if status != "" && status != "active" && status != "disabled" && status != "deleted" {
			writeError(w, r, http.StatusBadRequest, "INVALID_STATUS", "Status must be active, disabled, or deleted", nil)
			return
		}
		query := db.Unscoped().Model(&model.Organization{}).Joins("LEFT JOIN organization_moderation_states AS moderation ON moderation.organization_id = organizations.id")
		if cursor > 0 {
			query = query.Where("organizations.id > ?", cursor)
		}
		if status != "" {
			query = query.Where("COALESCE(moderation.status, 'active') = ?", status)
		}
		if search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))); search != "" {
			query = query.Where("LOWER(organizations.name) LIKE ? OR LOWER(organizations.display_name) LIKE ?", search+"%", search+"%")
		}
		var organizations []model.Organization
		if err := query.Order("organizations.id ASC").Limit(limit + 1).Find(&organizations).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organizations", nil)
			return
		}
		hasMore := len(organizations) > limit
		if hasMore {
			organizations = organizations[:limit]
		}
		items := make([]moderatedOrganization, 0, len(organizations))
		for _, organization := range organizations {
			item, err := organizationModerationView(db, organization, false)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization details", nil)
				return
			}
			items = append(items, item)
		}
		var nextCursor *string
		if hasMore && len(organizations) > 0 {
			value := encodeOrganizationCursor(organizations[len(organizations)-1].ID)
			nextCursor = &value
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"items": items, "next_cursor": nextCursor})
	}
}

// AdminModeratedOrganization returns one organization's safe moderation view.
func AdminModeratedOrganization(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var organization model.Organization
		if db == nil || db.Unscoped().Where("name = ?", model.NormalizePublicName(chi.URLParam(r, "slug"))).First(&organization).Error != nil {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		item, err := organizationModerationView(db, organization, true)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization details", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, item)
	}
}

// AdminSetOrganizationStatus idempotently disables or enables an organization.
func AdminSetOrganizationStatus(db *gorm.DB, enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var organization model.Organization
		if db == nil || db.Where("name = ?", model.NormalizePublicName(chi.URLParam(r, "slug"))).First(&organization).Error != nil {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var state model.OrganizationModerationState
		if err := db.Where("organization_id = ?", organization.ID).First(&state).Error; err != nil && err != gorm.ErrRecordNotFound {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization status", nil)
			return
		}
		if state.Status == "deleted" {
			writeError(w, r, http.StatusConflict, "ORGANIZATION_DELETED", "Deleted organizations cannot be changed", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		status := "disabled"
		var disabledAt *time.Time
		var disabledBy uint
		if !enabled {
			now := time.Now().UTC()
			disabledAt = &now
			if admin != nil {
				disabledBy = admin.ID
			}
		} else {
			status = "active"
		}
		oldStatus := state.Status
		if oldStatus == "" {
			oldStatus = "active"
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			state = model.OrganizationModerationState{OrganizationID: organization.ID, Status: status, DisabledAt: disabledAt, DisabledBy: disabledBy}
			if err := tx.Where("organization_id = ?", organization.ID).Assign(state).FirstOrCreate(&state).Error; err != nil {
				return err
			}
			if err := tx.Model(&organization).Updates(map[string]any{"status": status, "disabled_at": disabledAt, "disabled_by": disabledBy}).Error; err != nil {
				return err
			}
			if oldStatus != status {
				return createOrganizationModerationAudit(tx, r, admin, "org."+status, organization.ID, organization.Name, map[string]any{"from": oldStatus, "to": status})
			}
			return nil
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update organization status", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"slug": organization.Name, "status": status})
	}
}

// AdminOrganizationCreationCodes lists creation-code metadata, never secrets.
func AdminOrganizationCreationCodes(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || cfg.Organizations.CreationMode != "invite" {
			writeError(w, r, http.StatusConflict, "INVITE_MODE_DISABLED", "Organization creation codes are available only in invite mode", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Organization storage is unavailable", nil)
			return
		}
		var codes []model.OrganizationCreationCode
		if err := db.Order("id DESC").Find(&codes).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization creation codes", nil)
			return
		}
		now := time.Now().UTC()
		items := make([]map[string]any, 0, len(codes))
		for _, code := range codes {
			items = append(items, map[string]any{"id": code.ID, "label": code.Label, "created_at": code.CreatedAt, "expires_at": code.ExpiresAt, "status": code.Status(now)})
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"items": items})
	}
}

// AdminIssueOrganizationCreationCode creates a code that is returned only once.
func AdminIssueOrganizationCreationCode(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || cfg.Organizations.CreationMode != "invite" {
			writeError(w, r, http.StatusConflict, "INVITE_MODE_DISABLED", "Organization creation codes are available only in invite mode", nil)
			return
		}
		var input struct {
			Label         string `json:"label"`
			ExpiresInDays int    `json:"expires_in_days"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Creation-code request is invalid", nil)
			return
		}
		input.Label = strings.TrimSpace(input.Label)
		labelLength := utf8.RuneCountInString(input.Label)
		if labelLength > 80 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Label must be optional or no more than 80 characters", nil)
			return
		}
		if input.ExpiresInDays == 0 {
			input.ExpiresInDays = 7
		}
		if input.ExpiresInDays < 1 || input.ExpiresInDays > 30 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Expiry must be between 1 and 30 days", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil || db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Organization storage is unavailable", nil)
			return
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to issue a creation code", nil)
			return
		}
		plain := "ocr_" + base64.RawURLEncoding.EncodeToString(secret)
		now := time.Now().UTC()
		code := model.OrganizationCreationCode{Label: input.Label, CodeHash: model.HashOrganizationCreationCode(plain), ExpiresAt: now.Add(time.Duration(input.ExpiresInDays) * 24 * time.Hour), CreatedBy: admin.ID}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&code).Error; err != nil {
				return err
			}
			return createOrganizationModerationAudit(tx, r, admin, "org.creation_code_issued", code.ID, "organization creation code", map[string]any{"label": code.Label, "expires_at": code.ExpiresAt})
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to issue a creation code", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"id": code.ID, "code": plain, "label": code.Label, "expires_at": code.ExpiresAt})
	}
}

// AdminRevokeOrganizationCreationCode revokes an unused creation code.
func AdminRevokeOrganizationCreationCode(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(chi.URLParam(r, "invite_id"), 10, 64)
		if err != nil || db == nil {
			writeError(w, r, http.StatusNotFound, "INVITE_NOT_FOUND", "Creation code does not exist", nil)
			return
		}
		var code model.OrganizationCreationCode
		if err := db.First(&code, uint(id)).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "INVITE_NOT_FOUND", "Creation code does not exist", nil)
			return
		}
		if code.RevokedAt != nil {
			writeError(w, r, http.StatusConflict, "INVITE_REVOKED", "Creation code is already revoked", nil)
			return
		}
		if code.UsedAt != nil {
			writeError(w, r, http.StatusConflict, "INVITE_USED", "Used creation codes cannot be revoked", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		now := time.Now().UTC()
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&code).Update("revoked_at", now).Error; err != nil {
				return err
			}
			return createOrganizationModerationAudit(tx, r, admin, "org.creation_code_revoked", code.ID, "organization creation code", map[string]any{"revoked_by": adminID(admin)})
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke creation code", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"id": code.ID, "status": "revoked"})
	}
}

func organizationModerationView(db *gorm.DB, organization model.Organization, detail bool) (moderatedOrganization, error) {
	item := moderatedOrganization{ID: organization.ID, Slug: organization.Name, Name: organization.DisplayName, Visibility: organization.Visibility, Status: "active", CreatedAt: organization.CreatedAt}
	if item.Name == "" {
		item.Name = organization.Name
	}
	if detail {
		item.Description = organization.Description
		item.UpdatedAt = organization.UpdatedAt
		var owner model.OrganizationMember
		if err := db.Where("organization_id = ? AND role = ?", organization.ID, model.OrgRoleOwner).Order("id ASC").First(&owner).Error; err == nil {
			item.OwnerID = owner.UserID
		} else if err != gorm.ErrRecordNotFound {
			return item, err
		}
	}
	if err := db.Model(&model.OrganizationMember{}).Where("organization_id = ?", organization.ID).Count(&item.MemberCount).Error; err != nil {
		return item, err
	}
	var state model.OrganizationModerationState
	if err := db.Where("organization_id = ?", organization.ID).First(&state).Error; err == nil {
		item.Status = state.Status
	} else if err != gorm.ErrRecordNotFound {
		return item, err
	}
	return item, nil
}

func createOrganizationModerationAudit(db *gorm.DB, r *http.Request, admin *model.ServerAdmin, action string, entityID uint, entityName string, metadata map[string]any) error {
	actorID := adminID(admin)
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return db.Create(&model.AuditLog{ActorKind: "server_admin", ActorID: actorID, Action: action, EntityType: model.AuditEntityOrganization, EntityID: entityID, EntityName: entityName, Description: action, IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path, StatusCode: http.StatusOK, Source: "admin_api", Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration, Metadata: string(encoded)}).Error
}

func adminID(admin *model.ServerAdmin) uint {
	if admin == nil {
		return 0
	}
	return admin.ID
}

func encodeOrganizationCursor(id uint) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatUint(uint64(id), 10)))
}

func decodeOrganizationCursor(value string) (uint, error) {
	if value == "" {
		return 0, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return 0, err
	}
	id, err := strconv.ParseUint(string(decoded), 10, 32)
	if err != nil || id == 0 {
		return 0, fmt.Errorf("invalid organization cursor")
	}
	return uint(id), nil
}
