package handler

import (
	"bytes"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

const partialSessionCookie = "partial_session"

type secondFactorPageData struct {
	CSRF            string
	Error           string
	Language        string
	Direction       string
	PasskeysEnabled bool
}

// ServerAuth2FA continues a password-verified browser login with TOTP.
func ServerAuth2FA(cfg *config.Config, db *gorm.DB, _ fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if _, err := r.Cookie(partialSessionCookie); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
				return
			}
			renderSecondFactorPage(w, r, cfg, secondFactorPageData{CSRF: middleware.CSRFTokenFromContext(r)}, http.StatusOK)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			renderSecondFactorPage(w, r, cfg, secondFactorPageData{Error: "Enter a valid authenticator code."}, http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie(partialSessionCookie)
		if err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		ownerType, ownerID, authMethod, err := model.ConsumePartialSession(db, cookie.Value, "totp", strings.TrimSpace(r.FormValue("code")))
		if err != nil {
			_ = model.RecordPartialSessionFailure(db, cookie.Value)
			renderSecondFactorPage(w, r, cfg, secondFactorPageData{CSRF: r.FormValue("csrf_token"), Error: "The code is invalid or expired."}, http.StatusUnauthorized)
			return
		}
		if err := issueBrowserSession(w, r, cfg, db, ownerType, ownerID, authMethod); err != nil {
			http.Error(w, "Unable to complete sign-in", http.StatusInternalServerError)
			return
		}
		expirePartialCookie(w, r)
		if passwordChangeRequiredForAccount(db, ownerType, ownerID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/password/change-required"), http.StatusSeeOther)
			return
		}
		target := "/users"
		if ownerType == "server_admin" {
			target = "/server/" + cfg.Server.AdminPath
		}
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
	}
}

// ServerAuthRecovery completes a partial login with a one-time recovery key.
func ServerAuthRecovery(cfg *config.Config, db *gorm.DB, api bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && !api {
			if _, err := r.Cookie(partialSessionCookie); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
				return
			}
			renderSecondFactorPage(w, r, cfg, secondFactorPageData{CSRF: middleware.CSRFTokenFromContext(r)}, http.StatusOK)
			return
		}
		db = db.Session(&gorm.Session{NewDB: true, Context: r.Context()})
		if r.Method != http.MethodPost {
			if api {
				w.Header().Set("Allow", http.MethodPost)
			} else {
				w.Header().Set("Allow", "GET, POST")
			}
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		var partialToken, recoveryKey string
		if api {
			var request struct {
				PartialToken string `json:"partial_token"`
				RecoveryKey  string `json:"recovery_key"`
			}
			if err := decodeIdentityRequest(w, r, &request); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A partial token and recovery key are required", nil)
				return
			}
			partialToken, recoveryKey = request.PartialToken, request.RecoveryKey
		} else {
			if err := r.ParseForm(); err != nil {
				renderSecondFactorPage(w, r, cfg, secondFactorPageData{Error: "Enter a valid recovery key."}, http.StatusBadRequest)
				return
			}
			cookie, err := r.Cookie(partialSessionCookie)
			if err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
				return
			}
			partialToken, recoveryKey = cookie.Value, r.FormValue("recovery_key")
		}
		ownerType, ownerID, authMethod, err := model.ConsumePartialSession(db, partialToken, "recovery_key", strings.TrimSpace(recoveryKey))
		if err != nil {
			_ = model.RecordPartialSessionFailure(db, partialToken)
			if api {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			} else {
				renderSecondFactorPage(w, r, cfg, secondFactorPageData{CSRF: r.FormValue("csrf_token"), Error: "The recovery key is invalid or expired."}, http.StatusUnauthorized)
			}
			return
		}
		if api {
			if strings.HasPrefix(authMethod, "oidc:") || strings.HasPrefix(authMethod, "ldap:") || strings.HasPrefix(authMethod, "saml:") {
				writeAPIAuthenticationFromSource(w, r, cfg, db, ownerType, ownerID, true, authMethod)
			} else {
				writeAPIAuthentication(w, r, cfg, db, ownerType, ownerID, true)
			}
			return
		}
		if err := issueBrowserSession(w, r, cfg, db, ownerType, ownerID, authMethod); err != nil {
			http.Error(w, "Unable to complete sign-in", http.StatusInternalServerError)
			return
		}
		expirePartialCookie(w, r)
		if passwordChangeRequiredForAccount(db, ownerType, ownerID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/password/change-required"), http.StatusSeeOther)
			return
		}
		target := "/users"
		if ownerType == "server_admin" {
			target = "/server/" + cfg.Server.AdminPath
		}
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
	}
}

func passwordChangeRequiredForAccount(db *gorm.DB, ownerType string, ownerID uint) bool {
	if ownerType == "server_admin" {
		var admin model.ServerAdmin
		return db.Select("must_change_password").First(&admin, ownerID).Error == nil && admin.MustChangePassword
	}
	var user model.User
	return db.Select("must_change_password").First(&user, ownerID).Error == nil && user.MustChangePassword
}

// ServerAuth2FAAPI completes an API login that returned a partial session.
func ServerAuth2FAAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		var request struct {
			PartialToken string `json:"partial_token"`
			Code         string `json:"code"`
		}
		if err := decodeIdentityRequest(w, r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A partial token and authenticator code are required", nil)
			return
		}
		ownerType, ownerID, authMethod, err := model.ConsumePartialSession(db, request.PartialToken, "totp", strings.TrimSpace(request.Code))
		if err != nil {
			_ = model.RecordPartialSessionFailure(db, request.PartialToken)
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		if strings.HasPrefix(authMethod, "oidc:") || strings.HasPrefix(authMethod, "ldap:") || strings.HasPrefix(authMethod, "saml:") {
			writeAPIAuthenticationFromSource(w, r, cfg, db, ownerType, ownerID, false, authMethod)
		} else {
			writeAPIAuthentication(w, r, cfg, db, ownerType, ownerID, false)
		}
	}
}

func writeAPIAuthentication(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint, recovery bool) {
	writeAPIAuthenticationFromSource(w, r, cfg, db, ownerType, ownerID, recovery, "local")
}

func writeAPIAuthenticationFromSource(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint, recovery bool, source string) {
	if ownerType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, ownerID).Error; err != nil || !admin.IsActive {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		if err := markAdminPasswordChangeRequired(cfg, db, &admin); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
			return
		}
		if admin.MustChangePassword {
			writeRestrictedAPIAuthentication(w, r, cfg, db, ownerType, ownerID)
			return
		}
		token, err := model.GenerateTokenForRole(model.RoleAdmin)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create an API token", nil)
			return
		}
		expires := time.Now().UTC().Add(24 * time.Hour)
		apiToken := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "Login", Source: source, TokenHash: model.HashToken(token), Prefix: token[:8], Scopes: model.ScopeGlobal, IsActive: true, ExpiresAt: &expires}
		now := time.Now().UTC()
		admin.FailedLogins, admin.LockedUntil, admin.LastLogin = 0, nil, &now
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&apiToken).Error; err != nil {
				return err
			}
			return tx.Save(&admin).Error
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create an API token", nil)
			return
		}
		data := map[string]any{"token": token, "expires_at": expires}
		if recovery {
			remaining, err := model.CountTOTPRecoveryKeys(db, ownerType, ownerID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read recovery status", nil)
				return
			}
			data["remaining_keys"] = remaining
		}
		writeSuccess(w, r, http.StatusOK, data)
		return
	}
	var user model.User
	if err := db.First(&user, ownerID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
		return
	}
	if err := markUserPasswordChangeRequired(cfg, db, &user); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
		return
	}
	if user.MustChangePassword {
		writeRestrictedAPIAuthentication(w, r, cfg, db, ownerType, ownerID)
		return
	}
	token, err := model.GenerateUserToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create an API token", nil)
		return
	}
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	apiToken := model.Token{UserID: user.ID, Name: "login", Source: source, TokenHash: model.HashToken(token), Prefix: token[:8], Scopes: model.ScopeGlobal, IsActive: true, ExpiresAt: &expires}
	if err := db.Create(&apiToken).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create an API token", nil)
		return
	}
	if err := user.ResetFailedLogins(db); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
		return
	}
	_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: now, Result: "success"}).Error
	data := any(identityTokenResponse{Token: token, ExpiresAt: expires, User: user})
	if recovery {
		remaining, err := model.CountTOTPRecoveryKeys(db, ownerType, ownerID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read recovery status", nil)
			return
		}
		data = map[string]any{"token": token, "expires_at": expires, "user": user, "remaining_keys": remaining}
	}
	writeSuccess(w, r, http.StatusOK, data)
}

func issueBrowserSession(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint, authMethod string) error {
	source := "local"
	if strings.HasPrefix(authMethod, "oidc:") || strings.HasPrefix(authMethod, "ldap:") || strings.HasPrefix(authMethod, "saml:") {
		source, authMethod = authMethod, strings.SplitN(authMethod, ":", 2)[0]
	}
	return issueBrowserSessionFromSource(w, r, cfg, db, ownerType, ownerID, authMethod, source)
}

func issueBrowserSessionFromSource(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint, authMethod, source string, samlIdentity ...string) error {
	samlNameID, samlSessionIndex := "", ""
	if len(samlIdentity) > 0 {
		samlNameID = samlIdentity[0]
	}
	if len(samlIdentity) > 1 {
		samlSessionIndex = samlIdentity[1]
	}
	if ownerType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, ownerID).Error; err != nil || !admin.IsActive {
			return model.ErrPartialSession
		}
		if err := markAdminPasswordChangeRequired(cfg, db, &admin); err != nil {
			return err
		}
		token, err := model.GenerateTokenForRole(model.RoleAdmin)
		if err != nil {
			return err
		}
		expires := time.Now().UTC().Add(30 * 24 * time.Hour)
		if authMethod == "" {
			authMethod = "totp"
		}
		now := time.Now().UTC()
		session := model.AdminSession{AdminID: ownerID, TokenHash: model.HashSessionToken(token), Source: source, AuthMethod: authMethod, SAMLNameID: samlNameID, SAMLSessionIndex: samlSessionIndex, IPAddress: middleware.OriginalPeerIP(r), UserAgent: r.UserAgent(), LastActive: now, ExpiresAt: expires, MustChangePassword: admin.MustChangePassword}
		admin.FailedLogins, admin.LockedUntil, admin.LastLogin = 0, nil, &now
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&session).Error; err != nil {
				return err
			}
			return tx.Save(&admin).Error
		}); err != nil {
			return err
		}
		http.SetCookie(w, &http.Cookie{Name: middleware.AdminSessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: expires, MaxAge: int((30 * 24 * time.Hour).Seconds())})
		return nil
	}
	var user model.User
	if err := db.First(&user, ownerID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		return model.ErrPartialSession
	}
	if err := markUserPasswordChangeRequired(cfg, db, &user); err != nil {
		return err
	}
	token, err := middleware.GenerateJWT(&user, cfg, "session", 0)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	expires := now.Add(cfg.Security.JWTExpiration)
	session := newUserSessionRecord(r, user.ID, token, now, expires, user.MustChangePassword)
	session.Source, session.AuthMethod = source, authMethod
	session.SAMLNameID, session.SAMLSessionIndex = samlNameID, samlSessionIndex
	if err := db.Create(&session).Error; err != nil {
		return err
	}
	if err := user.ResetFailedLogins(db); err != nil {
		return err
	}
	user.LastLogin = &now
	if err := db.Model(&user).Update("last_login", now).Error; err != nil {
		return err
	}
	_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: now, Result: "success"}).Error
	http.SetCookie(w, &http.Cookie{Name: middleware.UserSessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode, Expires: expires})
	return nil
}

func renderSecondFactorPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, data secondFactorPageData, status int) {
	data.Language = accountLanguage(cfg, r)
	data.Direction = languageDirection(data.Language)
	page, err := parsePublicShellPage(server.Assets, "second_factor.tmpl")
	if err != nil {
		http.Error(w, "Verification page unavailable", http.StatusInternalServerError)
		return
	}
	var output bytes.Buffer
	data.PasskeysEnabled = cfg.Security.PasskeysEnabled
	view := publicShellTemplateData(data, cfg, r, i18n.Translate(data.Language, "auth.verify_sign_in"), i18n.Translate(data.Language, "auth.verify_sign_in"))
	view["Mode"] = "login"
	if err := executePageTemplate(&output, page, view); err != nil {
		http.Error(w, "Verification page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}

func expirePartialCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/server/auth", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
}
