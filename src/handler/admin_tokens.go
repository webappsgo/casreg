package handler

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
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

type adminTokenMetadata struct {
	ID        uint       `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type rotatedAdminToken struct {
	adminTokenMetadata
	Token string `json:"token"`
}

type adminTokenPageRow struct {
	ID        uint
	Name      string
	Prefix    string
	Scopes    []string
	CreatedAt string
	LastUsed  string
	ExpiresAt string
	Status    string
}

// AdminTokensPage renders safe metadata for tokens owned by the signed-in admin.
func AdminTokensPage(db *gorm.DB, assets fs.FS, branding ...string) http.HandlerFunc {
	return AdminTokensPageWithConfig(nil, db, assets, branding...)
}

func AdminTokensPageWithConfig(cfg *config.Config, db *gorm.DB, assets fs.FS, branding ...string) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(assets, "server/template/page/admin_tokens.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "Token page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		view := newAdminPageView(cfg, r, admin, "API tokens")
		if status := r.URL.Query().Get("status"); status == "revoked" {
			view.Notice = "The API token was revoked."
		} else if status == "rotated" {
			view.Notice = "The API token was rotated. Copy the replacement token below."
		}
		if cfg != nil {
			if sessionCookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
				view.RevealedToken = consumeAdminTokenReveal(db, admin.ID, sessionCookie.Value, cfg)
			}
		}
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "tokens"
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		var tokens []model.ServerAdminAPIToken
		if err := db.Where("admin_id = ?", admin.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			http.Error(w, "API token records are unavailable", http.StatusInternalServerError)
			return
		}
		rows := make([]adminTokenPageRow, 0, len(tokens))
		for _, token := range tokens {
			status := "Active"
			if token.RevokedAt != nil || !token.IsActive {
				status = "Revoked"
			} else if token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now()) {
				status = "Expired"
			}
			prefix := token.Prefix
			if prefix == "" {
				prefix = "unknown_"
			}
			scopes := strings.Split(token.Scopes, ",")
			for index, scope := range scopes {
				scopes[index] = strings.TrimSpace(scope)
			}
			if len(scopes) == 1 && scopes[0] == "" {
				scopes = []string{model.ScopeGlobal}
			}
			serverTimezone := ""
			if cfg != nil {
				serverTimezone = cfg.Server.Timezone
			}
			row := adminTokenPageRow{ID: token.ID, Name: token.Name, Prefix: prefix + "…", Scopes: scopes, CreatedAt: formatTimeForRequest(r, token.CreatedAt, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), serverTimezone), Status: status}
			if token.LastUsed != nil {
				row.LastUsed = formatTimeForRequest(r, *token.LastUsed, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			}
			if token.ExpiresAt != nil {
				row.ExpiresAt = formatTimeForRequest(r, *token.ExpiresAt, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			}
			rows = append(rows, row)
		}
		view.Tokens = rows
		w.Header().Set("Cache-Control", "private, no-store")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminTokenWebAction handles the no-JavaScript token revoke and rotate forms.
func AdminTokenWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			http.Error(w, "Token actions are unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		cookie, err := r.Cookie(middleware.AdminSessionCookie)
		if admin == nil || err != nil || cookie.Value == "" {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		id, ok := adminTokenID(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		status := ""
		switch action {
		case "revoke":
			token, err := ownedAdminToken(db, admin.ID, id)
			if err == nil {
				now := time.Now().UTC()
				err = db.Model(&token).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error
			}
			if err == nil {
				status = "revoked"
			}
		case "rotate":
			if cfg.Security.JWTSecret == "" {
				http.Error(w, "Unable to securely display the replacement token", http.StatusInternalServerError)
				return
			}
			_, err := rotateOwnedAdminTokenForSession(db, admin.ID, id, cookie.Value, cfg)
			if err == nil {
				status = "rotated"
			}
		default:
			http.NotFound(w, r)
			return
		}
		if status == "" {
			http.NotFound(w, r)
			return
		}
		path := "/server/" + cfg.Server.AdminPath + "/security/tokens?status=" + status
		http.Redirect(w, r, pagePath(r, cfg, path), http.StatusSeeOther)
	}
}

// AdminProfileTokenWebAction creates or regenerates the dedicated profile token,
// or adopts an existing token without revealing its value.
func AdminProfileTokenWebAction(cfg *config.Config, db *gorm.DB, adopt bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		cookie, cookieErr := r.Cookie(middleware.AdminSessionCookie)
		if cfg == nil || db == nil || admin == nil || cookieErr != nil || cookie.Value == "" {
			if cfg != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			} else {
				http.Error(w, "Token action is unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		username := chi.URLParam(r, "username")
		if username != admin.Username {
			http.NotFound(w, r)
			return
		}
		profilePath := "/server/" + cfg.Server.AdminPath + "/" + username + "/profile"
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if r.ParseForm() != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		var current model.ServerAdmin
		if err := db.First(&current, admin.ID).Error; err != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
			_ = incrementAdminLoginFailure(db, admin)
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		enabled, err := model.HasEnabledTOTP(db, "server_admin", current.ID)
		if err != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		if enabled && !model.VerifyTOTPSecret(db, "server_admin", current.ID, strings.TrimSpace(r.FormValue("totp_code"))) && !model.ConsumeTOTPRecoveryKey(db, "server_admin", current.ID, r.FormValue("totp_code")) {
			_ = incrementAdminLoginFailure(db, admin)
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		var session model.AdminSession
		if err := db.Where("admin_id = ? AND token_hash = ? AND expires_at > ?", current.ID, model.HashSessionToken(cookie.Value), time.Now().UTC()).First(&session).Error; err != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		if adopt {
			if !adoptAdminProfileToken(db, cfg, current.ID, strings.TrimSpace(r.FormValue("existing_token"))) {
				_ = incrementAdminLoginFailure(db, admin)
				adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
				return
			}
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-adopted")
			return
		}
		if cfg.Security.JWTSecret == "" {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		var profile model.ServerAdminAPIToken
		err = db.Where("admin_id = ? AND name = ?", current.ID, "profile").Order("id DESC").First(&profile).Error
		if err == nil {
			if _, err := rotateOwnedAdminTokenForSession(db, current.ID, uint64(profile.ID), cookie.Value, cfg); err != nil {
				adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
				return
			}
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-rotated")
			return
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		plaintext, err := model.GenerateTokenForRole(model.RoleAdmin)
		if err != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		sealed, err := sealAdminTokenReveal(cfg, plaintext)
		if err != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		profile = model.ServerAdminAPIToken{AdminID: current.ID, Name: "profile", TokenHash: model.HashToken(plaintext), Prefix: plaintext[:8], Scopes: model.ScopeGlobal, IsActive: true}
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&profile).Error; err != nil {
				return err
			}
			result := tx.Model(&model.AdminSession{}).Where("id = ? AND admin_id = ? AND token_hash = ? AND expires_at > ?", session.ID, current.ID, model.HashSessionToken(cookie.Value), time.Now().UTC()).Update("token_reveal_ciphertext", sealed)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return gorm.ErrRecordNotFound
			}
			return nil
		})
		if err != nil {
			adminProfileTokenRedirect(w, r, cfg, profilePath, "token-error")
			return
		}
		adminProfileTokenRedirect(w, r, cfg, profilePath, "token-created")
	}
}

func adoptAdminProfileToken(db *gorm.DB, cfg *config.Config, adminID uint, plaintext string) bool {
	if len(plaintext) != 36 || !strings.HasPrefix(plaintext, "adm_") || subtle.ConstantTimeCompare([]byte(plaintext), []byte(cfg.Security.OperatorToken)) == 1 {
		return false
	}
	for _, character := range plaintext[4:] {
		if (character < '0' || character > '9') && (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
			return false
		}
	}
	var tokens []model.ServerAdminAPIToken
	if db.Where("admin_id = ?", adminID).Find(&tokens).Error != nil {
		return false
	}
	hash := model.HashToken(plaintext)
	now := time.Now().UTC()
	var selected *model.ServerAdminAPIToken
	for index := range tokens {
		equal := subtle.ConstantTimeCompare([]byte(tokens[index].TokenHash), []byte(hash))
		scopes := "," + tokens[index].Scopes + ","
		valid := tokens[index].IsActive && tokens[index].RevokedAt == nil && (tokens[index].ExpiresAt == nil || tokens[index].ExpiresAt.After(now)) && !strings.Contains(scopes, ","+model.ScopeAgent+",")
		if equal == 1 && valid {
			selected = &tokens[index]
		}
	}
	if selected == nil {
		return false
	}
	if selected.Name == "profile" {
		return true
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var current model.ServerAdminAPIToken
		if err := tx.Where("admin_id = ? AND name = ? AND id <> ?", adminID, "profile", selected.ID).Order("id DESC").First(&current).Error; err == nil {
			now := time.Now().UTC()
			if err := tx.Model(&current).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
				return err
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return tx.Model(selected).Update("name", "profile").Error
	}) == nil
}

func adminProfileTokenRedirect(w http.ResponseWriter, r *http.Request, cfg *config.Config, profilePath, notice string) {
	http.Redirect(w, r, pagePath(r, cfg, profilePath+"?notice="+url.QueryEscape(notice)), http.StatusSeeOther)
}

func adminTokenRevealAEAD(cfg *config.Config) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte(cfg.Security.JWTSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealAdminTokenReveal(cfg *config.Config, plaintext string) (string, error) {
	aead, err := adminTokenRevealAEAD(cfg)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte("admin-token-reveal-v1"))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openAdminTokenReveal(cfg *config.Config, value string) (string, error) {
	aead, err := adminTokenRevealAEAD(cfg)
	if err != nil {
		return "", err
	}
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", http.ErrNoCookie
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte("admin-token-reveal-v1"))
	return string(plaintext), err
}

func consumeAdminTokenReveal(db *gorm.DB, adminID uint, sessionValue string, cfg *config.Config) string {
	var plaintext string
	err := db.Transaction(func(tx *gorm.DB) error {
		var session model.AdminSession
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("admin_id = ? AND token_hash = ? AND expires_at > ?", adminID, model.HashSessionToken(sessionValue), time.Now()).First(&session).Error; err != nil {
			return err
		}
		if session.TokenRevealCiphertext == "" {
			return nil
		}
		decrypted, err := openAdminTokenReveal(cfg, session.TokenRevealCiphertext)
		if err != nil {
			return err
		}
		result := tx.Model(&model.AdminSession{}).Where("id = ? AND token_reveal_ciphertext = ?", session.ID, session.TokenRevealCiphertext).Update("token_reveal_ciphertext", "")
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return nil
		}
		plaintext = decrypted
		return nil
	})
	if err != nil {
		return ""
	}
	return plaintext
}

func rotateOwnedAdminToken(db *gorm.DB, adminID uint, tokenID uint64) (rotatedAdminToken, error) {
	token, err := ownedAdminToken(db, adminID, tokenID)
	if err != nil || !token.IsActive || token.RevokedAt != nil || token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now()) {
		return rotatedAdminToken{}, gorm.ErrRecordNotFound
	}
	plaintext, err := model.GenerateTokenForRole(model.RoleAdmin)
	if err != nil {
		return rotatedAdminToken{}, err
	}
	if err := db.Model(&token).Updates(map[string]any{"token_hash": model.HashToken(plaintext), "prefix": plaintext[:8], "last_used": nil}).Error; err != nil {
		return rotatedAdminToken{}, err
	}
	token.TokenHash = model.HashToken(plaintext)
	token.Prefix = plaintext[:8]
	token.LastUsed = nil
	return rotatedAdminToken{adminTokenMetadata: adminTokenMetadataFor(token), Token: plaintext}, nil
}

func rotateOwnedAdminTokenForSession(db *gorm.DB, adminID uint, tokenID uint64, sessionValue string, cfg *config.Config) (rotatedAdminToken, error) {
	token, err := ownedAdminToken(db, adminID, tokenID)
	if err != nil || !token.IsActive || token.RevokedAt != nil || token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now()) {
		return rotatedAdminToken{}, gorm.ErrRecordNotFound
	}
	plaintext, err := model.GenerateTokenForRole(model.RoleAdmin)
	if err != nil {
		return rotatedAdminToken{}, err
	}
	sealed, err := sealAdminTokenReveal(cfg, plaintext)
	if err != nil {
		return rotatedAdminToken{}, err
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.ServerAdminAPIToken{}).Where("id = ? AND admin_id = ? AND is_active = ? AND revoked_at IS NULL", tokenID, adminID, true).Updates(map[string]any{"token_hash": model.HashToken(plaintext), "prefix": plaintext[:8], "last_used": nil})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		session := tx.Model(&model.AdminSession{}).Where("admin_id = ? AND token_hash = ? AND expires_at > ?", adminID, model.HashSessionToken(sessionValue), time.Now()).Update("token_reveal_ciphertext", sealed)
		if session.Error != nil {
			return session.Error
		}
		if session.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
	if err != nil {
		return rotatedAdminToken{}, err
	}
	token.TokenHash = model.HashToken(plaintext)
	token.Prefix = plaintext[:8]
	token.LastUsed = nil
	return rotatedAdminToken{adminTokenMetadata: adminTokenMetadataFor(token), Token: plaintext}, nil
}

func adminTokenMetadataFor(token model.ServerAdminAPIToken) adminTokenMetadata {
	prefix := token.Prefix
	if prefix == "" {
		prefix = "unknown_"
	}
	scopes := strings.Split(token.Scopes, ",")
	for index, scope := range scopes {
		scopes[index] = strings.TrimSpace(scope)
	}
	if len(scopes) == 1 && scopes[0] == "" {
		scopes = []string{model.ScopeGlobal}
	}
	return adminTokenMetadata{ID: token.ID, Name: token.Name, Prefix: prefix, Scopes: scopes, CreatedAt: token.CreatedAt.UTC(), LastUsed: token.LastUsed, ExpiresAt: token.ExpiresAt, RevokedAt: token.RevokedAt}
}

func ListAdminTokens(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var tokens []model.ServerAdminAPIToken
		if err := db.Where("admin_id = ?", admin.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list tokens", nil)
			return
		}
		metadata := make([]adminTokenMetadata, 0, len(tokens))
		for _, token := range tokens {
			metadata = append(metadata, adminTokenMetadataFor(token))
		}
		writeSuccess(w, r, http.StatusOK, metadata)
	}
}

// AdminProfileToken returns or rotates the dedicated profile token. A different
// Bearer token may authenticate the request and is never changed by this action.
func AdminProfileToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if username := chi.URLParam(r, "username"); username != "" && username != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator not found", nil)
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Bearer authentication required", nil)
			return
		}
		var caller model.ServerAdminAPIToken
		if err := db.Where("admin_id = ? AND token_hash = ? AND is_active = ? AND revoked_at IS NULL", admin.ID, model.HashToken(parts[1]), true).First(&caller).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Current token not found", nil)
			return
		}
		var profile model.ServerAdminAPIToken
		err := db.Where("admin_id = ? AND name = ? AND is_active = ? AND revoked_at IS NULL", admin.ID, "profile", true).First(&profile).Error
		switch r.Method {
		case http.MethodGet:
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Profile token not found", nil)
				return
			}
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read profile token", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, adminTokenMetadataFor(profile))
		case http.MethodPost:
			plaintext, err := model.GenerateTokenForRole(model.RoleAdmin)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create profile token", nil)
				return
			}
			status := http.StatusCreated
			err = db.Transaction(func(tx *gorm.DB) error {
				var current model.ServerAdminAPIToken
				lookupErr := tx.Where("admin_id = ? AND name = ?", admin.ID, "profile").Order("id DESC").First(&current).Error
				if lookupErr != nil && !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					return lookupErr
				}
				if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					current = model.ServerAdminAPIToken{AdminID: admin.ID, Name: "profile", Scopes: model.ScopeGlobal, IsActive: true}
					if err := tx.Create(&current).Error; err != nil {
						return err
					}
				} else {
					status = http.StatusOK
					if current.ExpiresAt != nil && !current.ExpiresAt.After(time.Now().UTC()) {
						return gorm.ErrRecordNotFound
					}
				}
				if err := tx.Model(&current).Updates(map[string]any{
					"name": "profile", "token_hash": model.HashToken(plaintext), "prefix": plaintext[:8],
					"last_used": nil, "is_active": true, "revoked_at": nil,
				}).Error; err != nil {
					return err
				}
				current.Name, current.TokenHash, current.Prefix, current.LastUsed = "profile", model.HashToken(plaintext), plaintext[:8], nil
				current.IsActive, current.RevokedAt = true, nil
				profile = current
				return nil
			})
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create profile token", nil)
				return
			}
			writeSuccess(w, r, status, rotatedAdminToken{adminTokenMetadata: adminTokenMetadataFor(profile), Token: plaintext})
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

func adminTokenID(r *http.Request) (uint64, bool) {
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	return id, err == nil && id > 0
}

func ownedAdminToken(db *gorm.DB, adminID uint, tokenID uint64) (model.ServerAdminAPIToken, error) {
	var token model.ServerAdminAPIToken
	err := db.Where("id = ? AND admin_id = ?", tokenID, adminID).First(&token).Error
	return token, err
}

func DeleteAdminToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		id, ok := adminTokenID(r)
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !ok {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		token, err := ownedAdminToken(db, admin.ID, id)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		now := time.Now().UTC()
		if err := db.Model(&token).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke token", nil)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func RotateAdminToken(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		id, ok := adminTokenID(r)
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !ok {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		rotated, err := rotateOwnedAdminToken(db, admin.ID, id)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusNotFound, "TOKEN_NOT_FOUND", "Token does not exist", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to rotate token", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, rotated)
	}
}
