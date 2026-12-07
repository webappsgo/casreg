package handler

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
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

type inviteInput struct {
	Username  string     `json:"username"`
	ExpiresAt *time.Time `json:"expires_at"`
	MaxUses   *int       `json:"max_uses"`
}

// AdminUserInvitesAPI manages username-bound, one-use user invitation tokens.
func AdminUserInvitesAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !inviteAdminRequired(w, r) {
			return
		}
		if cfg == nil || !cfg.Users.Enabled {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if id == "" {
				var invites []model.Invite
				if err := db.Where("kind = ?", model.InviteKindUser).Order("created_at DESC, id DESC").Find(&invites).Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list invitations", nil)
					return
				}
				writeSuccess(w, r, http.StatusOK, map[string]any{"items": inviteSummaries(invites, time.Now().UTC())})
				return
			}
			invite, ok := loadInvite(db, id, model.InviteKindUser)
			if !ok {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation does not exist", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, inviteSummary(invite, time.Now().UTC()))
		case http.MethodPost:
			if id != "" {
				http.NotFound(w, r)
				return
			}
			var input inviteInput
			if decodeIdentityRequest(w, r, &input) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation details are invalid", nil)
				return
			}
			username := model.NormalizePublicName(input.Username)
			if !model.ValidPublicName(username) || model.IsReservedPublicName(username) {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid, available username is required", nil)
				return
			}
			var userCount int64
			if err := db.Model(&model.User{}).Where("LOWER(username) = ?", strings.ToLower(username)).Count(&userCount).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify username availability", nil)
				return
			}
			if userCount != 0 {
				writeError(w, r, http.StatusConflict, "ACCOUNT_EXISTS", "Username is unavailable", nil)
				return
			}
			expires := time.Now().UTC().Add(7 * 24 * time.Hour)
			if input.ExpiresAt != nil {
				expires = input.ExpiresAt.UTC()
			}
			if !expires.After(time.Now().UTC()) || expires.After(time.Now().UTC().Add(7*24*time.Hour)) {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Expiration must be within seven days", nil)
				return
			}
			raw, err := newInviteToken()
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create invitation", nil)
				return
			}
			admin := middleware.GetServerAdminFromContext(r.Context())
			invite := model.Invite{Kind: model.InviteKindUser, Username: username, TokenHash: model.HashToken(raw), MaxUses: 1, ExpiresAt: &expires, CreatedBy: admin.ID}
			if err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Create(&invite).Error; err != nil {
					return err
				}
				return tx.Create(inviteAudit(admin.ID, "user.invite_issued", invite.ID, "Username-bound user invitation issued")).Error
			}); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create invitation", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, map[string]any{"id": invite.ID, "code": raw, "username": username, "expires_at": expires, "max_uses": 1})
		case http.MethodDelete:
			if id == "" {
				http.NotFound(w, r)
				return
			}
			invite, ok := loadInvite(db, id, model.InviteKindUser)
			if !ok {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation does not exist", nil)
				return
			}
			admin := middleware.GetServerAdminFromContext(r.Context())
			now := time.Now().UTC()
			if invite.RevokedAt == nil && invite.UsedAt == nil {
				if err := db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Model(&invite).Update("revoked_at", now).Error; err != nil {
						return err
					}
					return tx.Create(inviteAudit(admin.ID, "user.invite_revoked", invite.ID, "User invitation revoked")).Error
				}); err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke invitation", nil)
					return
				}
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"id": invite.ID, "status": "revoked"})
		default:
			allowMethods(w, r, "GET, HEAD, POST, DELETE")
		}
	}
}

// AdminServerInviteAPI creates generic server-admin invitations with an optional use limit.
func AdminServerInviteAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			allowMethods(w, r, http.MethodPost)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var input inviteInput
		if r.ContentLength > 0 && decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation details are invalid", nil)
			return
		}
		maxUses := 1
		if input.MaxUses != nil {
			maxUses = *input.MaxUses
		}
		if maxUses < 0 || maxUses > 100 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Maximum uses must be between zero and one hundred", nil)
			return
		}
		if input.ExpiresAt != nil && !input.ExpiresAt.After(time.Now().UTC()) {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Expiration must be in the future", nil)
			return
		}
		raw, err := newInviteToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create invitation", nil)
			return
		}
		invite := model.Invite{Kind: model.InviteKindServer, TokenHash: model.HashToken(raw), MaxUses: maxUses, ExpiresAt: input.ExpiresAt, CreatedBy: admin.ID}
		if cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_UNAVAILABLE", "Invitation URL is unavailable", nil)
			return
		}
		inviteURL := NewPublicPages(cfg, db, nil).BuildURL(r, "/server/auth/invite/server/"+url.PathEscape(raw))
		if inviteURL == "" {
			writeError(w, r, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_UNAVAILABLE", "Invitation URL is unavailable", nil)
			return
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&invite).Error; err != nil {
				return err
			}
			return tx.Create(inviteAudit(admin.ID, "server.invite_issued", invite.ID, "Server administrator invitation issued")).Error
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create invitation", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"id": invite.ID, "url": inviteURL, "expires_at": invite.ExpiresAt, "max_uses": invite.MaxUses})
	}
}

// AdminServerInvitesAPI lists and revokes invitations created by the caller.
func AdminServerInvitesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Invitation information is unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var invites []model.Invite
			if err := db.Where("kind = ? AND created_by = ?", model.InviteKindServer, admin.ID).Order("created_at DESC, id DESC").Find(&invites).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list invitations", nil)
				return
			}
			now := time.Now().UTC()
			items := make([]map[string]any, 0, len(invites))
			for _, invite := range invites {
				status := inviteSummary(invite, now)["status"]
				items = append(items, map[string]any{"id": invite.ID, "status": status, "use_count": invite.UseCount, "max_uses": invite.MaxUses, "expires_at": invite.ExpiresAt, "created_at": invite.CreatedAt})
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"items": items})
		case http.MethodDelete:
			id, err := strconv.ParseUint(strings.TrimSpace(chi.URLParam(r, "id")), 10, 64)
			if err != nil || id == 0 {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation does not exist", nil)
				return
			}
			var invite model.Invite
			if err := db.Where("id = ? AND kind = ? AND created_by = ?", id, model.InviteKindServer, admin.ID).First(&invite).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation does not exist", nil)
				return
			}
			now := time.Now().UTC()
			if err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Model(&model.Invite{}).Where("id = ? AND kind = ? AND created_by = ?", invite.ID, model.InviteKindServer, admin.ID).Update("revoked_at", now).Error; err != nil {
					return err
				}
				return tx.Create(inviteAudit(admin.ID, "server.invite_revoked", invite.ID, "Server administrator invitation revoked")).Error
			}); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke invitation", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"id": invite.ID, "status": "revoked"})
		default:
			allowMethods(w, r, "GET, HEAD, DELETE")
		}
	}
}

// UserInviteAPI validates or consumes a fixed-username user invitation.
func UserInviteAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := chi.URLParam(r, "token")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			invite, ok := validInviteByToken(db, model.InviteKindUser, token, time.Now().UTC())
			if !ok {
				writeInvalidInvite(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt})
			return
		}
		if r.Method != http.MethodPost {
			allowMethods(w, r, "GET, HEAD, POST")
			return
		}
		var input struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation details are invalid", nil)
			return
		}
		input.Email = strings.ToLower(strings.TrimSpace(input.Email))
		parsed, emailErr := mail.ParseAddress(input.Email)
		if emailErr != nil || parsed.Address != input.Email || len(input.Email) > 320 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid email address is required", nil)
			return
		}
		if cfg == nil || model.ValidatePasswordPolicy(input.Password, model.PasswordPolicyFromConfig(cfg)) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", "Password does not satisfy the configured policy", nil)
			return
		}
		verificationRequired := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
		status := "active"
		if verificationRequired {
			status = "pending_verification"
		}
		var invite model.Invite
		var user model.User
		var verifyToken string
		if verificationRequired {
			var tokenErr error
			verifyToken, tokenErr = newInviteToken()
			if tokenErr != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create email verification", nil)
				return
			}
		}
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			var err error
			invite, err = consumeInvite(tx, model.InviteKindUser, token, now)
			if err != nil {
				return err
			}
			user = model.User{Username: invite.Username, Email: input.Email, Role: model.RoleUser, IsActive: !verificationRequired, EmailVerified: !verificationRequired, Status: status, Theme: "dark"}
			if err := user.SetPassword(input.Password); err != nil {
				return err
			}
			if err := tx.Create(&user).Error; err != nil {
				return err
			}
			if verificationRequired {
				ttl := cfg.Auth.EmailVerifyTTL
				if ttl <= 0 {
					ttl = 48 * time.Hour
				}
				return tx.Create(&model.EmailVerification{TokenHash: model.HashToken(verifyToken), UserType: "user", UserID: user.ID, Email: user.Email, CreatedAt: now, ExpiresAt: now.Add(ttl)}).Error
			}
			return nil
		})
		if err != nil {
			if errors.Is(err, gorm.ErrDuplicatedKey) {
				writeError(w, r, http.StatusConflict, "ACCOUNT_EXISTS", "Username or email address is already registered", nil)
			} else if errors.Is(err, gorm.ErrRecordNotFound) {
				writeInvalidInvite(w, r)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to accept invitation", nil)
			}
			return
		}
		if verificationRequired {
			verifyURL := NewPublicPages(cfg, db, nil).BuildURL(r, "/server/auth/verify/"+url.PathEscape(verifyToken))
			if verifyURL == "" || sendVerificationEmail(cfg, user.Email, verifyURL) != nil {
				if err := db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Model(&user).Updates(map[string]any{"email_verified": true, "is_active": true, "status": "active"}).Error; err != nil {
						return err
					}
					return tx.Model(&model.EmailVerification{}).Where("user_type = ? AND user_id = ? AND email = ? AND verified_at IS NULL", "user", user.ID, user.Email).Update("verified_at", now).Error
				}); err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to activate account", nil)
					return
				}
				user.Status = "active"
			}
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"id": user.ID, "username": user.Username, "email": maskEmail(user.Email), "status": user.Status})
	}
}

// ServerInviteAPI validates and consumes a generic server-administrator invite.
func ServerInviteAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := chi.URLParam(r, "token")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			invite, ok := validInviteByToken(db, model.InviteKindServer, token, time.Now().UTC())
			if !ok {
				writeInvalidInvite(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"valid": true, "expires_at": invite.ExpiresAt})
			return
		}
		if r.Method != http.MethodPost {
			allowMethods(w, r, "GET, HEAD, POST")
			return
		}
		var input struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invitation details are invalid", nil)
			return
		}
		input.Username = model.NormalizePublicName(input.Username)
		input.Email = strings.ToLower(strings.TrimSpace(input.Email))
		parsed, emailErr := mail.ParseAddress(input.Email)
		if !model.ValidPublicName(input.Username) || model.IsReservedPublicName(input.Username) || emailErr != nil || parsed.Address != input.Email {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Account details are invalid", nil)
			return
		}
		if cfg == nil || model.ValidatePasswordPolicy(input.Password, model.PasswordPolicyFromConfig(cfg)) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", "Password does not satisfy the configured policy", nil)
			return
		}
		var admin model.ServerAdmin
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			if _, err := consumeInvite(tx, model.InviteKindServer, token, now); err != nil {
				return err
			}
			admin = model.ServerAdmin{Username: input.Username, Email: input.Email, EmailVerified: true, IsActive: true}
			if err := admin.SetPassword(input.Password); err != nil {
				return err
			}
			return tx.Create(&admin).Error
		})
		if err != nil {
			if errors.Is(err, gorm.ErrDuplicatedKey) {
				writeError(w, r, http.StatusConflict, "ACCOUNT_EXISTS", "Username or email address is already registered", nil)
			} else if errors.Is(err, gorm.ErrRecordNotFound) {
				writeInvalidInvite(w, r)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to accept invitation", nil)
			}
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"admin": map[string]any{"username": admin.Username, "email": maskEmail(admin.Email)}, "status": "active"})
	}
}

func inviteAdminRequired(w http.ResponseWriter, r *http.Request) bool {
	if middleware.GetServerAdminFromContext(r.Context()) != nil {
		return true
	}
	writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
	return false
}

func newInviteToken() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func loadInvite(db *gorm.DB, id, kind string) (model.Invite, bool) {
	parsed, err := strconv.ParseUint(id, 10, 64)
	if err != nil || parsed == 0 {
		return model.Invite{}, false
	}
	var invite model.Invite
	err = db.Where("id = ? AND kind = ?", parsed, kind).First(&invite).Error
	return invite, err == nil
}

func inviteSummaries(invites []model.Invite, now time.Time) []map[string]any {
	items := make([]map[string]any, 0, len(invites))
	for _, invite := range invites {
		items = append(items, inviteSummary(invite, now))
	}
	return items
}

func inviteSummary(invite model.Invite, now time.Time) map[string]any {
	status := "active"
	if invite.RevokedAt != nil {
		status = "revoked"
	} else if invite.UsedAt != nil || invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses {
		status = "used"
	} else if invite.ExpiresAt != nil && !invite.ExpiresAt.After(now) {
		status = "expired"
	}
	return map[string]any{"id": invite.ID, "username": invite.Username, "max_uses": invite.MaxUses, "use_count": invite.UseCount, "expires_at": invite.ExpiresAt, "status": status, "created_at": invite.CreatedAt}
}

func validInviteByToken(db *gorm.DB, kind, raw string, now time.Time) (model.Invite, bool) {
	var invite model.Invite
	err := db.Where("kind = ? AND token_hash = ? AND revoked_at IS NULL AND used_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)", kind, model.HashToken(raw), now).First(&invite).Error
	return invite, err == nil
}

func consumeInvite(tx *gorm.DB, kind, raw string, now time.Time) (model.Invite, error) {
	var invite model.Invite
	query := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("kind = ? AND token_hash = ? AND revoked_at IS NULL AND used_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)", kind, model.HashToken(raw), now)
	if err := query.First(&invite).Error; err != nil {
		return model.Invite{}, gorm.ErrRecordNotFound
	}
	result := tx.Model(&model.Invite{}).Where("id = ? AND revoked_at IS NULL AND used_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)", invite.ID, now).UpdateColumn("use_count", gorm.Expr("use_count + 1"))
	if result.Error != nil {
		return model.Invite{}, result.Error
	}
	if result.RowsAffected != 1 {
		return model.Invite{}, gorm.ErrRecordNotFound
	}
	invite.UseCount++
	if invite.MaxUses == 1 {
		if err := tx.Model(&invite).Update("used_at", now).Error; err != nil {
			return model.Invite{}, err
		}
		invite.UsedAt = &now
	}
	return invite, nil
}

func writeInvalidInvite(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, "INVALID_INVITE", "Invitation is invalid", nil)
}

func allowMethods(w http.ResponseWriter, r *http.Request, methods string) {
	w.Header().Set("Allow", methods)
	writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
}

func inviteAudit(actorID uint, action string, entityID uint, description string) *model.AuditLog {
	return &model.AuditLog{ActorKind: "admin", ActorID: actorID, Action: action, EntityType: "invite", EntityID: entityID, Description: description, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
}
