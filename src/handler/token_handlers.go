package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type createdToken struct {
	ID        uint       `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	Status    string     `json:"status"`
	Token     string     `json:"token"`
}

type tokenMetadata struct {
	ID        uint       `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func tokenMetadataFor(token model.Token) tokenMetadata {
	return tokenMetadata{ID: token.ID, Name: token.Name, Prefix: token.Prefix, Scopes: token.GetScopesArray(), CreatedAt: token.CreatedAt.UTC(), LastUsed: token.LastUsed, ExpiresAt: token.ExpiresAt, RevokedAt: token.RevokedAt}
}

func ListTokens(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var tokens []model.Token
		if err := db.Where("user_id = ?", user.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list tokens", nil)
			return
		}
		metadata := make([]tokenMetadata, 0, len(tokens))
		for _, token := range tokens {
			if token.Prefix == "" {
				token.Prefix = "unknown_"
			}
			metadata = append(metadata, tokenMetadataFor(token))
		}
		writeSuccess(w, r, http.StatusOK, metadata)
	}
}

func GetToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		id, err := strconv.ParseUint(chi.URLParam(r, "token_id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		var token model.Token
		if err := db.Where("id = ? AND user_id = ?", id, user.ID).First(&token).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, tokenMetadataFor(token))
	}
}

func CreateToken(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			Name        string     `json:"name"`
			Scopes      []string   `json:"scopes"`
			Description string     `json:"description"`
			ExpiresAt   *time.Time `json:"expires_at"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.Name == "" || len(request.Name) > 80 || len(request.Description) > 500 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Token details are invalid", nil)
			return
		}
		if len(request.Scopes) == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_SCOPES", "At least one token scope is required", nil)
			return
		}
		if len(request.Scopes) != 1 || request.Scopes[0] == model.ScopeAgent || model.ValidateTokenScopes(request.Scopes) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_SCOPES", "One or more token scopes are invalid", nil)
			return
		}
		var activeTokens int64
		if err := db.Model(&model.Token{}).Where("user_id = ? AND is_active = ? AND (expires_at IS NULL OR expires_at > ?)", user.ID, true, time.Now().UTC()).Count(&activeTokens).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to check active token limit", nil)
			return
		}
		if activeTokens >= maxUserAPITokens {
			writeError(w, r, http.StatusConflict, "TOKEN_LIMIT_REACHED", "The active API token limit has been reached", nil)
			return
		}
		if request.ExpiresAt != nil && (!request.ExpiresAt.After(time.Now()) || request.ExpiresAt.After(time.Now().Add(365*24*time.Hour))) {
			writeError(w, r, http.StatusBadRequest, "INVALID_EXPIRY", "Token expiry must be within the next year", nil)
			return
		}
		plaintext, err := model.GenerateUserToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create token", nil)
			return
		}
		token := model.Token{UserID: user.ID, Name: request.Name, Description: request.Description, ExpiresAt: request.ExpiresAt, IsActive: true, TokenHash: model.HashToken(plaintext), Prefix: plaintext[:8]}
		token.SetScopes(request.Scopes)
		if err := db.Create(&token).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create token", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, createdToken{ID: token.ID, Name: token.Name, Prefix: token.Prefix, Scopes: token.GetScopesArray(), CreatedAt: token.CreatedAt.UTC(), ExpiresAt: token.ExpiresAt, Status: "active", Token: plaintext})
		_ = cfg
	}
}

func DeleteToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		id, err := strconv.ParseUint(chi.URLParam(r, "token_id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var token model.Token
		if err := db.Where("id = ? AND user_id = ?", id, user.ID).First(&token).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		if err := token.Revoke(db); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke token", nil)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func RotateToken(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		id, err := strconv.ParseUint(chi.URLParam(r, "token_id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_TOKEN_ID", "Token identifier is invalid", nil)
			return
		}
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var token model.Token
		if err := db.Where("id = ? AND user_id = ?", id, user.ID).First(&token).Error; err != nil || !token.IsValid() {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Active token does not exist", nil)
			return
		}
		plaintext, err := model.GenerateUserToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to rotate token", nil)
			return
		}
		if err := db.Model(&token).Updates(map[string]any{"token_hash": model.HashToken(plaintext), "prefix": plaintext[:8], "usage_count": 0}).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to rotate token", nil)
			return
		}
		token.TokenHash = model.HashToken(plaintext)
		token.Prefix = plaintext[:8]
		token.UsageCount = 0
		writeSuccess(w, r, http.StatusOK, createdToken{ID: token.ID, Name: token.Name, Prefix: token.Prefix, Scopes: token.GetScopesArray(), CreatedAt: token.CreatedAt.UTC(), ExpiresAt: token.ExpiresAt, Status: "active", Token: plaintext})
		_ = cfg
	}
}
