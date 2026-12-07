package handler

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const passwordChangeRequestLimit = 1 << 20

type requiredPasswordChangeView struct {
	ApplicationName string
	CSRF            string
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	Error           string
}

type requiredPasswordSession struct {
	user       *model.User
	admin      *model.ServerAdmin
	userRow    *model.UserSession
	adminRow   *model.AdminSession
	credential string
}

func markUserPasswordChangeRequired(cfg *config.Config, db *gorm.DB, user *model.User) error {
	if !model.PasswordChangeRequired(user.PasswordChangedAt, user.MustChangePassword, model.PasswordPolicyFromConfig(cfg), time.Now().UTC()) || user.MustChangePassword {
		return nil
	}
	if err := db.Model(user).Update("must_change_password", true).Error; err != nil {
		return err
	}
	user.MustChangePassword = true
	return nil
}

func markAdminPasswordChangeRequired(cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin) error {
	if !model.PasswordChangeRequired(admin.PasswordChangedAt, admin.MustChangePassword, model.PasswordPolicyFromConfig(cfg), time.Now().UTC()) || admin.MustChangePassword {
		return nil
	}
	if err := db.Model(admin).Update("must_change_password", true).Error; err != nil {
		return err
	}
	admin.MustChangePassword = true
	return nil
}

func writeRestrictedAPIAuthentication(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint) {
	now := time.Now().UTC()
	if ownerType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, ownerID).Error; err != nil || !admin.IsActive {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		if err := markAdminPasswordChangeRequired(cfg, db, &admin); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
			return
		}
		token, err := model.GenerateTokenForRole(model.RoleAdmin)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a restricted session", nil)
			return
		}
		expires := now.Add(30 * 24 * time.Hour)
		session := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: expires, MustChangePassword: true}
		admin.FailedLogins, admin.LockedUntil, admin.LastLogin = 0, nil, &now
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&session).Error; err != nil {
				return err
			}
			return tx.Save(&admin).Error
		}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a restricted session", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"token": token, "expires_at": expires, "must_change_password": true})
		return
	}
	var user model.User
	if err := db.First(&user, ownerID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
		return
	}
	if err := markUserPasswordChangeRequired(cfg, db, &user); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
		return
	}
	token, err := middleware.GenerateJWT(&user, cfg, "session", 0)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a restricted session", nil)
		return
	}
	expires := now.Add(cfg.Security.JWTExpiration)
	if cfg.Security.JWTExpiration <= 0 {
		expires = now.Add(24 * time.Hour)
	}
	session := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(token), StartedAt: now, LastActiveAt: now, ExpiresAt: expires, MustChangePassword: true}
	if err := db.Create(&session).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a restricted session", nil)
		return
	}
	if err := user.ResetFailedLogins(db); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"token": token, "expires_at": expires, "must_change_password": true})
}

// PasswordChangeRequired limits expired or temporary password sessions to the
// required password-change form.
func PasswordChangeRequired(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "password_change_required.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := findRequiredPasswordSession(r, cfg, db)
		if err != nil {
			if r.Method == http.MethodPost && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "A restricted password-change session is required", nil)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		language := accountLanguage(cfg, r)
		view := requiredPasswordChangeView{ApplicationName: cfg.Application.Name, CSRF: middleware.CSRFTokenFromContext(r), Language: language, Dir: languageDirection(language), Theme: validThemeCookie(r)}
		view.NextTheme = nextPublicTheme(view.Theme)
		if r.Method == http.MethodPost {
			newPassword, confirmation, jsonRequest, parseErr := requiredPasswordForm(r)
			apiStatus := http.StatusBadRequest
			if parseErr != nil {
				view.Error = "user_account.messages.password_required"
			} else if !jsonRequest && newPassword != confirmation {
				view.Error = "user_account.messages.password_mismatch"
			} else {
				policy := model.PasswordPolicyFromConfig(cfg)
				var changeErr error
				rotateSessionID := false
				if _, err := r.Cookie(middleware.UserSessionCookie); err == nil {
					rotateSessionID = true
				}
				if _, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
					rotateSessionID = true
				}
				if session.user != nil {
					if rotateSessionID {
						changeErr = model.ChangeUserPasswordForSession(db, session.user.ID, newPassword, policy, session.userRow.ID)
					} else {
						changeErr = model.ChangeUserPasswordForToken(db, session.user.ID, newPassword, policy, session.userRow.ID)
					}
				} else {
					if rotateSessionID {
						changeErr = model.ChangeAdminPasswordForSession(db, session.admin.ID, newPassword, policy, session.adminRow.ID)
					} else {
						changeErr = model.ChangeAdminPasswordForToken(db, session.admin.ID, newPassword, policy, session.adminRow.ID)
					}
				}
				if changeErr != nil {
					if errors.Is(changeErr, model.ErrInvalidNewPassword) || errors.Is(changeErr, model.ErrPasswordRecentlyUsed) {
						apiStatus = http.StatusUnprocessableEntity
						view.Error = "user_account.messages.password_policy"
					} else {
						apiStatus = http.StatusInternalServerError
						view.Error = "user_account.messages.password_change_failed"
					}
				} else if err := rotateRequiredPasswordSession(w, r, cfg, db, session); err != nil {
					view.Error = "user_account.messages.session_rotation_failed"
				} else if jsonRequest {
					writeSuccess(w, r, http.StatusOK, map[string]bool{"changed": true})
					return
				} else {
					destination := "/users"
					if session.admin != nil {
						destination = "/server/" + cfg.Server.AdminPath
					}
					http.Redirect(w, r, pagePath(r, cfg, destination), http.StatusSeeOther)
					return
				}
			}
			if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				writeError(w, r, apiStatus, "VALIDATION_FAILED", accountPageTranslate(language, view.Error), nil)
				return
			}
		}
		if templateErr != nil {
			http.Error(w, "Password change page is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		data := publicShellTemplateData(view, cfg, r, accountPageTranslate(language, "user_account.required.title"), accountPageTranslate(language, "user_account.required.description"))
		data["Canonical"] = ""
		data["Robots"] = "noindex, nofollow"
		if err := executePageTemplate(w, page, data); err != nil {
			http.Error(w, "Password change page is unavailable", http.StatusInternalServerError)
		}
	}
}

func findRequiredPasswordSession(r *http.Request, cfg *config.Config, db *gorm.DB) (*requiredPasswordSession, error) {
	credential := ""
	userCookie, userErr := r.Cookie(middleware.UserSessionCookie)
	adminCookie, adminErr := r.Cookie(middleware.AdminSessionCookie)
	if userErr == nil && userCookie.Value != "" {
		credential = userCookie.Value
	} else if adminErr == nil && adminCookie.Value != "" {
		credential = adminCookie.Value
	} else {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			credential = parts[1]
		}
	}
	if credential == "" {
		return nil, errors.New("missing session")
	}
	hash := model.HashSessionToken(credential)
	now := time.Now().UTC()
	var userSession model.UserSession
	if db.Where("token_hash = ? AND revoked_at IS NULL AND expires_at > ?", hash, now).First(&userSession).Error == nil {
		var user model.User
		if db.First(&user, userSession.UserID).Error == nil && model.PasswordChangeRequired(user.PasswordChangedAt, user.MustChangePassword || userSession.MustChangePassword, model.PasswordPolicyFromConfig(cfg), now) {
			if !userSession.MustChangePassword {
				if err := db.Model(&userSession).Update("must_change_password", true).Error; err != nil {
					return nil, err
				}
				userSession.MustChangePassword = true
			}
			return &requiredPasswordSession{user: &user, userRow: &userSession, credential: credential}, nil
		}
	}
	var adminSession model.AdminSession
	if db.Where("token_hash = ? AND expires_at > ?", hash, now).First(&adminSession).Error == nil {
		var admin model.ServerAdmin
		if db.First(&admin, adminSession.AdminID).Error == nil && model.PasswordChangeRequired(admin.PasswordChangedAt, admin.MustChangePassword || adminSession.MustChangePassword, model.PasswordPolicyFromConfig(cfg), now) {
			if !adminSession.MustChangePassword {
				if err := db.Model(&adminSession).Update("must_change_password", true).Error; err != nil {
					return nil, err
				}
				adminSession.MustChangePassword = true
			}
			return &requiredPasswordSession{admin: &admin, adminRow: &adminSession, credential: credential}, nil
		}
	}
	return nil, errors.New("session does not require a password change")
}

func requiredPasswordForm(r *http.Request) (string, string, bool, error) {
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var request struct {
			NewPassword string `json:"new_password"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(nil, r.Body, passwordChangeRequestLimit))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			return "", "", true, err
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return "", "", true, errors.New("unexpected trailing JSON")
		}
		return request.NewPassword, "", true, nil
	}
	if err := r.ParseForm(); err != nil {
		return "", "", false, err
	}
	return r.FormValue("new_password"), r.FormValue("confirm_password"), false, nil
}

func rotateRequiredPasswordSession(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, session *requiredPasswordSession) error {
	if session.user != nil {
		if _, err := r.Cookie(middleware.UserSessionCookie); err == nil {
			http.SetCookie(w, &http.Cookie{Name: middleware.UserSessionCookie, Value: session.credential, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode, Expires: session.userRow.ExpiresAt, MaxAge: int(time.Until(session.userRow.ExpiresAt).Seconds())})
		}
		return nil
	}
	if _, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
		expires := session.adminRow.ExpiresAt
		http.SetCookie(w, &http.Cookie{Name: middleware.AdminSessionCookie, Value: session.credential, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: expires, MaxAge: int(time.Until(expires).Seconds())})
	}
	return nil
}
