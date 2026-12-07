package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type organizationTokenRequest struct {
	Name      string     `json:"name"`
	Scope     string     `json:"scope"`
	ExpiresIn string     `json:"expires_in"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type organizationTokenResponse struct {
	ID        uint       `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Scope     string     `json:"scope"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	Status    string     `json:"status"`
	Token     string     `json:"token,omitempty"`
}

func ListOrganizationTokens(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, actor, ok := authorizeOrganizationTokenAction(db, w, r)
		if !ok {
			return
		}
		_ = actor
		var tokens []model.OrganizationToken
		if err := db.Where("organization_id = ?", organization.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization tokens", nil)
			return
		}
		result := make([]organizationTokenResponse, 0, len(tokens))
		for _, token := range tokens {
			result = append(result, organizationTokenView(token, time.Now().UTC(), ""))
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

func CreateOrganizationToken(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, _, ok := authorizeOrganizationTokenAction(db, w, r)
		if !ok {
			return
		}
		var request organizationTokenRequest
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Token details are invalid", nil)
			return
		}
		request.Name = strings.TrimSpace(request.Name)
		if request.Name == "" || len([]rune(request.Name)) > 80 || !model.ValidOrganizationTokenScope(request.Scope) {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Token name or scope is invalid", nil)
			return
		}
		expiresAt, valid := organizationTokenExpiration(cfg, request, time.Now().UTC())
		if !valid {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_EXPIRATION", "Token expiration is invalid", nil)
			return
		}
		plain, err := model.GenerateOrganizationToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization token", nil)
			return
		}
		token := model.OrganizationToken{OrganizationID: organization.ID, Name: request.Name, TokenHash: model.HashToken(plain), Prefix: plain[:8], Scope: request.Scope, ExpiresAt: expiresAt}
		if err := db.Create(&token).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create organization token", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, organizationTokenView(token, time.Now().UTC(), plain))
	}
}

func GetOrganizationToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, _, ok := authorizeOrganizationTokenAction(db, w, r)
		if !ok {
			return
		}
		var token model.OrganizationToken
		if err := db.Where("organization_id = ? AND id = ?", organization.ID, chi.URLParam(r, "token_id")).First(&token).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Organization token does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, organizationTokenView(token, time.Now().UTC(), ""))
	}
}

func RevokeOrganizationToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, _, ok := authorizeOrganizationTokenAction(db, w, r)
		if !ok {
			return
		}
		now := time.Now().UTC()
		result := db.Model(&model.OrganizationToken{}).Where("organization_id = ? AND id = ? AND revoked_at IS NULL", organization.ID, chi.URLParam(r, "token_id")).Update("revoked_at", now)
		if result.Error != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke organization token", nil)
			return
		}
		if result.RowsAffected == 0 {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Organization token does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"revoked": true})
	}
}

func RotateOrganizationToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		organization, _, ok := authorizeOrganizationTokenAction(db, w, r)
		if !ok {
			return
		}
		var token model.OrganizationToken
		if err := db.Where("organization_id = ? AND id = ?", organization.ID, chi.URLParam(r, "token_id")).First(&token).Error; err != nil || !token.IsActiveAt(time.Now().UTC()) {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Active organization token does not exist", nil)
			return
		}
		plain, err := model.GenerateOrganizationToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to rotate organization token", nil)
			return
		}
		result := db.Model(&model.OrganizationToken{}).Where("id = ? AND organization_id = ? AND revoked_at IS NULL", token.ID, organization.ID).Updates(map[string]any{"token_hash": model.HashToken(plain), "prefix": plain[:8], "last_used_at": nil})
		if result.Error != nil || result.RowsAffected != 1 {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to rotate organization token", nil)
			return
		}
		token.TokenHash, token.Prefix, token.LastUsedAt = model.HashToken(plain), plain[:8], nil
		writeSuccess(w, r, http.StatusOK, organizationTokenView(token, time.Now().UTC(), plain))
	}
}

func authorizeOrganizationTokenAction(db *gorm.DB, w http.ResponseWriter, r *http.Request) (model.Organization, *model.User, bool) {
	organization, ok := findOrganizationSlug(db, chi.URLParam(r, "slug"))
	if !ok {
		writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
		return model.Organization{}, nil, false
	}
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
		return model.Organization{}, nil, false
	}
	if !organization.IsAdmin(db, user.ID) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
		return model.Organization{}, nil, false
	}
	return organization, user, true
}

func organizationTokenView(token model.OrganizationToken, now time.Time, plaintext string) organizationTokenResponse {
	status := "active"
	if token.RevokedAt != nil {
		status = "revoked"
	} else if !token.IsActiveAt(now) {
		status = "expired"
	}
	return organizationTokenResponse{ID: token.ID, Name: token.Name, Prefix: token.Prefix, Scope: token.Scope, CreatedAt: token.CreatedAt, ExpiresAt: token.ExpiresAt, Status: status, Token: plaintext}
}

func organizationTokenExpiration(cfg *config.Config, request organizationTokenRequest, now time.Time) (*time.Time, bool) {
	defaultDays, maxDays := 90, 365
	if cfg != nil {
		if cfg.Organizations.Tokens.ExpirationDays > 0 {
			defaultDays = cfg.Organizations.Tokens.ExpirationDays
		}
		if cfg.Organizations.Tokens.MaxExpiryDays > 0 {
			maxDays = cfg.Organizations.Tokens.MaxExpiryDays
		}
	}
	var expiresAt *time.Time
	switch request.ExpiresIn {
	case "":
		value := now.AddDate(0, 0, defaultDays)
		expiresAt = &value
	case "90d":
		value := now.AddDate(0, 0, 90)
		expiresAt = &value
	case "never":
		return nil, false
	case "7d":
		value := now.AddDate(0, 0, 7)
		expiresAt = &value
	case "1m":
		value := now.AddDate(0, 1, 0)
		expiresAt = &value
	case "6m":
		value := now.AddDate(0, 6, 0)
		expiresAt = &value
	case "1y":
		value := now.AddDate(1, 0, 0)
		expiresAt = &value
	case "custom":
		if request.ExpiresAt == nil || !request.ExpiresAt.After(now) || request.ExpiresAt.After(now.AddDate(0, 0, maxDays)) {
			return nil, false
		}
		value := request.ExpiresAt.UTC()
		expiresAt = &value
	default:
		return nil, false
	}
	if expiresAt != nil && expiresAt.After(now.AddDate(0, 0, maxDays)) {
		return nil, false
	}
	if request.ExpiresIn != "custom" && request.ExpiresAt != nil {
		return nil, false
	}
	return expiresAt, true
}
