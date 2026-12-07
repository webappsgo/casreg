package handler

import (
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const maxUserAPITokens = 5

type userTokenPageRow struct {
	ID           uint
	Name         string
	Prefix       string
	Scopes       []string
	CreatedAt    string
	CreatedAtISO string
	LastUsed     string
	LastUsedISO  string
	ExpiresAt    string
	ExpiresAtISO string
	Status       string
	CanRotate    bool
	CanRevoke    bool
}

type userTokenPageData struct {
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	ApplicationName string
	CSRF            string
	Notice          string
	Error           string
	RevealedToken   string
	Tokens          []userTokenPageRow
	AvailableScopes []struct{ Value, Label string }
}

// UserTokensPage renders the current user's API tokens and one-time actions.
func UserTokensPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_tokens.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		language := accountLanguage(cfg, r)
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		data := userTokenPageData{
			Language:        language,
			Theme:           accountTheme(r, user),
			ApplicationName: cfg.Application.Name,
			CSRF:            userTokenCSRFToken(r),
			AvailableScopes: []struct{ Value, Label string }{
				{Value: model.ScopeGlobal, Label: i18n.Translate(language, "user_tokens.scope.global")},
				{Value: model.ScopeReadWrite, Label: i18n.Translate(language, "user_tokens.scope.read_write")},
				{Value: model.ScopeRead, Label: i18n.Translate(language, "user_tokens.scope.read")},
			},
		}
		data.Dir = languageDirection(data.Language)
		data.NextTheme = nextPublicTheme(data.Theme)
		if templateErr != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPost {
			action := chi.URLParam(r, "action")
			if action == "" && chi.URLParam(r, "token_id") != "" {
				segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
				action = segments[len(segments)-1]
			}
			switch action {
			case "rotate":
				rotateUserToken(db, user.ID, chi.URLParam(r, "token_id"), &data)
			case "delete":
				if revokeUserToken(db, user.ID, chi.URLParam(r, "token_id")) {
					http.Redirect(w, r, pagePath(r, cfg, "/users/tokens?notice=revoked"), http.StatusSeeOther)
					return
				}
				data.Error = i18n.Translate(language, "user_tokens.error.revoke")
			default:
				createUserToken(db, user, r, &data)
			}
		}
		var tokens []model.Token
		if err := db.Where("user_id = ?", user.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		data.Tokens = make([]userTokenPageRow, 0, len(tokens))
		for _, token := range tokens {
			statusKey := "active"
			canRevoke := token.IsActive && token.RevokedAt == nil
			canRotate := canRevoke && !token.IsExpired()
			if token.RevokedAt != nil || !token.IsActive {
				statusKey = "revoked"
			} else if token.IsExpired() {
				statusKey = "expired"
			}
			prefix := token.Prefix
			if prefix == "" {
				prefix = "unknown_"
			}
			scopes := token.GetScopesArray()
			for index, scope := range scopes {
				scopes[index] = userTokenScopeLabel(language, scope)
			}
			row := userTokenPageRow{
				ID: token.ID, Name: token.Name, Prefix: prefix + "…", Scopes: scopes,
				CreatedAt:    formatTimeForRequest(r, token.CreatedAt, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone),
				CreatedAtISO: token.CreatedAt.UTC().Format(time.RFC3339),
				Status:       i18n.Translate(language, "user_tokens.status."+statusKey), CanRotate: canRotate, CanRevoke: canRevoke,
			}
			if token.LastUsed != nil {
				row.LastUsed = formatTimeForRequest(r, *token.LastUsed, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone)
				row.LastUsedISO = token.LastUsed.UTC().Format(time.RFC3339)
			}
			if token.ExpiresAt != nil {
				row.ExpiresAt = formatDateForRequest(r, *token.ExpiresAt, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone)
				row.ExpiresAtISO = token.ExpiresAt.UTC().Format(time.RFC3339)
			}
			data.Tokens = append(data.Tokens, row)
		}
		if r.URL.Query().Get("notice") == "revoked" {
			data.Notice = i18n.Translate(language, "user_tokens.notice.revoked")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if data.RevealedToken != "" {
			w.Header().Set("Cache-Control", "no-store")
		}
		title := i18n.Translate(language, "user_tokens.title")
		description := i18n.Translate(language, "user_tokens.description")
		if err := executePageTemplate(w, page, publicShellTemplateData(data, cfg, r, title, description)); err != nil {
			return
		}
	}
}

func userTokenCSRFToken(r *http.Request) string {
	if token := middleware.CSRFTokenFromContext(r); token != "" {
		return token
	}
	if cookie, err := r.Cookie("csrf_token"); err == nil {
		return cookie.Value
	}
	return ""
}

func userTokenScopeLabel(language, scope string) string {
	key := map[string]string{
		model.ScopeGlobal:    "user_tokens.scope.global",
		model.ScopeReadWrite: "user_tokens.scope.read_write",
		model.ScopeRead:      "user_tokens.scope.read",
	}[scope]
	if key == "" {
		return scope
	}
	return i18n.Translate(language, key)
}

func userTokenError(data *userTokenPageData, key string) {
	data.Error = i18n.Translate(data.Language, "user_tokens.error."+key)
}

func createUserToken(db *gorm.DB, user *model.User, r *http.Request, data *userTokenPageData) {
	if err := r.ParseForm(); err != nil {
		userTokenError(data, "invalid_form")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	scopes := r.Form["scopes"]
	if name == "" || len(name) > 80 || len(scopes) != 1 || model.ValidateTokenScopes(scopes) != nil || scopes[0] == model.ScopeAgent {
		userTokenError(data, "name_scope")
		return
	}
	var count int64
	if err := db.Model(&model.Token{}).Where("user_id = ? AND is_active = ? AND (expires_at IS NULL OR expires_at > ?)", user.ID, true, time.Now().UTC()).Count(&count).Error; err != nil {
		userTokenError(data, "limit_check")
		return
	}
	if count >= maxUserAPITokens {
		userTokenError(data, "limit_reached")
		return
	}
	var expiresAt *time.Time
	now := time.Now().UTC()
	switch r.FormValue("expiration") {
	case "", "never":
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
		parsed, err := time.Parse("2006-01-02", r.FormValue("expires_at"))
		if err != nil || !parsed.After(now) || parsed.After(now.Add(365*24*time.Hour)) {
			userTokenError(data, "custom_expiration")
			return
		}
		endOfDay := parsed.Add(24*time.Hour - time.Nanosecond).UTC()
		expiresAt = &endOfDay
	default:
		userTokenError(data, "expiration")
		return
	}
	plaintext, err := model.GenerateUserToken()
	if err != nil {
		userTokenError(data, "create")
		return
	}
	token := model.Token{UserID: user.ID, Name: name, TokenHash: model.HashToken(plaintext), Prefix: plaintext[:8], ExpiresAt: expiresAt, IsActive: true}
	token.SetScopes(scopes)
	if err := db.Create(&token).Error; err != nil {
		userTokenError(data, "save")
		return
	}
	data.RevealedToken = plaintext
	data.Notice = i18n.Translate(data.Language, "user_tokens.notice.created")
}

func rotateUserToken(db *gorm.DB, userID uint, rawID string, data *userTokenPageData) {
	id, err := strconv.ParseUint(rawID, 10, 64)
	if err != nil || id == 0 {
		userTokenError(data, "rotate")
		return
	}
	var token model.Token
	if err := db.Where("id = ? AND user_id = ? AND is_active = ?", id, userID, true).First(&token).Error; err != nil || !token.IsValid() {
		userTokenError(data, "rotate")
		return
	}
	plaintext, err := token.Rotate(db)
	if err != nil {
		userTokenError(data, "rotate_failed")
		return
	}
	data.RevealedToken = plaintext
	data.Notice = i18n.Translate(data.Language, "user_tokens.notice.rotated")
}

func revokeUserToken(db *gorm.DB, userID uint, rawID string) bool {
	id, err := strconv.ParseUint(rawID, 10, 64)
	if err != nil || id == 0 {
		return false
	}
	var token model.Token
	if err := db.Where("id = ? AND user_id = ? AND is_active = ?", id, userID, true).First(&token).Error; err != nil {
		return false
	}
	return token.Revoke(db) == nil
}
