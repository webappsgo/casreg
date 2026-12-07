package handler

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

type serverLoginPageData struct {
	CSRF                 string
	Error                string
	ApplicationName      string
	Version              string
	Language             string
	Dir                  string
	Theme                string
	NextTheme            string
	RegistrationEnabled  bool
	OperatorTokenEnabled bool
	ShowRecoveryLink     bool
	PasskeysEnabled      bool
}

// ServerLogin authenticates users, server admins, and the configured operator token.
func ServerLogin(cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authMethod, authStatus := "password", "failed"
		defer func() {
			if r.Method == http.MethodPost && len(exporters) > 0 {
				exporters[0].RecordAuthAttempt(authMethod, authStatus)
			}
		}()
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			renderServerLogin(w, r, cfg, middleware.CSRFTokenFromContext(r), "", http.StatusOK)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		username, password, operatorToken, err := serverLoginCredentials(w, r)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Credentials are invalid", nil)
			return
		}
		if operatorToken != "" {
			authMethod = "server_token"
			if username != "" || password != "" || !operatorTokenValid(cfg, operatorToken) {
				renderLoginError(w, r, cfg)
				return
			}
			admin, err := primaryAdmin(db)
			if err != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
				renderLoginError(w, r, cfg)
				return
			}
			needsFactor, factorErr := beginAdminSecondFactor(w, r, cfg, db, admin.ID, "server_token")
			if factorErr != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
			if needsFactor {
				authStatus = "success"
				return
			}
			if err := issueServerAdminSession(w, r, cfg, db, &admin, "server_token"); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a session", nil)
				return
			}
			authStatus = "success"
			finishBrowserLogin(w, r, cfg, admin.Username, true)
			return
		}
		if username == "" || password == "" {
			renderLoginError(w, r, cfg)
			return
		}
		if cfg.Users.Enabled {
			var user model.User
			lookupErr := db.Where("username = ? OR email = ?", strings.TrimSpace(username), strings.TrimSpace(username)).First(&user).Error
			if lookupErr == nil {
				oldPasswordHash := user.PasswordHash
				if !user.IsActive || user.IsLocked() || user.Status != "" && user.Status != "active" || user.CheckPassword(password) != nil {
					if err := user.IncrementFailedLogins(db); err != nil {
						logrus.WithError(err).WithField("user_id", user.ID).Error("Unable to persist user login failure")
						writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
						return
					}
					renderLoginError(w, r, cfg)
					return
				}
				if user.PasswordHash != oldPasswordHash {
					if err := db.Model(&user).Update("password_hash", user.PasswordHash).Error; err != nil {
						writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
						return
					}
				}
				if model.PasswordChangeRequired(user.PasswordChangedAt, user.MustChangePassword, model.PasswordPolicyFromConfig(cfg), time.Now().UTC()) && !user.MustChangePassword {
					user.MustChangePassword = true
					if err := db.Model(&user).Update("must_change_password", true).Error; err != nil {
						writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
						return
					}
				}
				enabledTOTP, factorErr := model.HasEnabledTOTP(db, "user", user.ID)
				if factorErr != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
					return
				}
				enabledPasskey, factorErr := model.HasPasskeys(db, "user", user.ID)
				if factorErr != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
					return
				}
				if enabledTOTP || enabledPasskey {
					if err := issuePartialLogin(w, r, cfg, db, "user", user.ID, "password"); err != nil {
						writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
						return
					}
					authStatus = "success"
					return
				}
				if err := issueBrowserSession(w, r, cfg, db, "user", user.ID, "password"); err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a session", nil)
					return
				}
				authStatus = "success"
				if user.MustChangePassword {
					finishRequiredPasswordChangeLogin(cfg, w, r, "/users")
					return
				}
				finishBrowserLogin(w, r, cfg, user.Username, false)
				return
			}
			if !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
		}
		var admin model.ServerAdmin
		if db.Where("username = ?", strings.TrimSpace(username)).First(&admin).Error != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) || admin.CheckPassword(password) != nil {
			if admin.ID != 0 {
				if err := incrementAdminLoginFailure(db, &admin); err != nil {
					logrus.WithError(err).WithField("admin_id", admin.ID).Error("Unable to persist administrator login failure")
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
					return
				}
			}
			renderLoginError(w, r, cfg)
			return
		}
		if model.PasswordChangeRequired(admin.PasswordChangedAt, admin.MustChangePassword, model.PasswordPolicyFromConfig(cfg), time.Now().UTC()) && !admin.MustChangePassword {
			admin.MustChangePassword = true
			if err := db.Model(&admin).Update("must_change_password", true).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
		}
		needsFactor, factorErr := beginAdminSecondFactor(w, r, cfg, db, admin.ID, "password")
		if factorErr != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
			return
		}
		if needsFactor {
			authStatus = "success"
			return
		}
		if err := issueServerAdminSession(w, r, cfg, db, &admin, "password"); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a session", nil)
			return
		}
		authStatus = "success"
		if admin.MustChangePassword {
			finishRequiredPasswordChangeLogin(cfg, w, r, "/server/"+cfg.Server.AdminPath)
			return
		}
		finishBrowserLogin(w, r, cfg, admin.Username, true)
	}
}

func finishRequiredPasswordChangeLogin(cfg *config.Config, w http.ResponseWriter, r *http.Request, dashboard string) {
	if isBrowserForm(r) {
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/password/change-required"), http.StatusSeeOther)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"must_change_password": true, "change_url": pagePath(r, cfg, "/server/auth/password/change-required"), "dashboard": pagePath(r, cfg, dashboard)})
}

func serverLoginCredentials(w http.ResponseWriter, r *http.Request) (string, string, string, error) {
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var request struct {
			Username    string `json:"username"`
			Email       string `json:"email"`
			Password    string `json:"password"`
			ServerToken string `json:"server_token"`
		}
		if err := decodeIdentityRequest(w, r, &request); err != nil {
			return "", "", "", err
		}
		if request.Username == "" {
			request.Username = request.Email
		}
		if (request.ServerToken != "") == (request.Username != "" || request.Password != "") {
			return "", "", "", errors.New("submit either account credentials or an operator token")
		}
		return request.Username, request.Password, request.ServerToken, nil
	}
	if err := r.ParseForm(); err != nil {
		return "", "", "", err
	}
	username, password, token := r.FormValue("username"), r.FormValue("password"), r.FormValue("server_token")
	if (token != "") == (username != "" || password != "") {
		return "", "", "", errors.New("submit either account credentials or an operator token")
	}
	return username, password, token, nil
}

func operatorTokenValid(cfg *config.Config, token string) bool {
	if cfg.Security.OperatorToken == "" || token == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "setup_token.txt")); err == nil || !errors.Is(err, os.ErrNotExist) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cfg.Security.OperatorToken), []byte(token)) == 1
}

func primaryAdmin(db *gorm.DB) (model.ServerAdmin, error) {
	var admin model.ServerAdmin
	if err := db.Where("is_primary = ?", true).First(&admin).Error; err == nil {
		return admin, nil
	}
	if err := db.Order("id ASC").First(&admin).Error; err != nil {
		return admin, err
	}
	return admin, nil
}

func beginAdminSecondFactor(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, adminID uint, authMethod string) (bool, error) {
	enabledTOTP, err := model.HasEnabledTOTP(db, "server_admin", adminID)
	if err != nil {
		return false, err
	}
	enabledPasskey, err := model.HasPasskeys(db, "server_admin", adminID)
	if err != nil || !enabledTOTP && !enabledPasskey {
		return false, err
	}
	partialToken, err := model.CreatePartialSessionWithMethod(db, "server_admin", adminID, authMethod)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
		return true, nil
	}
	if isBrowserForm(r) {
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: partialToken, Path: "/server/auth", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.PartialSessionTTL), MaxAge: int(model.PartialSessionTTL.Seconds())})
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/2fa"), http.StatusSeeOther)
	} else {
		writeSuccess(w, r, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken})
	}
	return true, nil
}

func issuePartialLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint, authMethod string) error {
	partialToken, err := model.CreatePartialSessionWithMethod(db, ownerType, ownerID, authMethod)
	if err != nil {
		return err
	}
	if isBrowserForm(r) {
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: partialToken, Path: "/server/auth", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.PartialSessionTTL), MaxAge: int(model.PartialSessionTTL.Seconds())})
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/2fa"), http.StatusSeeOther)
	} else {
		writeSuccess(w, r, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken})
	}
	return nil
}

func issueServerAdminSession(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin, authMethod string) error {
	if err := markAdminPasswordChangeRequired(cfg, db, admin); err != nil {
		return err
	}
	oldPasswordHash := admin.PasswordHash
	token, err := model.GenerateTokenForRole(model.RoleAdmin)
	if err != nil {
		return err
	}
	expires := time.Now().UTC().Add(30 * 24 * time.Hour)
	now := time.Now().UTC()
	session := model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), Source: "local", AuthMethod: authMethod, IPAddress: middleware.OriginalPeerIP(r), UserAgent: r.UserAgent(), LastActive: now, ExpiresAt: expires, MustChangePassword: admin.MustChangePassword}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&session).Error; err != nil {
			return err
		}
		updates := map[string]any{"failed_logins": 0, "locked_until": nil, "last_login": now}
		if admin.PasswordHash != oldPasswordHash {
			updates["password_hash"] = admin.PasswordHash
		}
		return tx.Model(admin).Updates(updates).Error
	}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: middleware.AdminSessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: expires, MaxAge: int((30 * 24 * time.Hour).Seconds())})
	return nil
}

func incrementAdminLoginFailure(db *gorm.DB, admin *model.ServerAdmin) error {
	return db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.ServerAdmin{}).Where("id = ?", admin.ID).UpdateColumn("failed_logins", gorm.Expr("failed_logins + 1"))
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		if err := tx.Select("failed_logins").First(admin, admin.ID).Error; err != nil {
			return err
		}
		if admin.FailedLogins >= 5 {
			lockedUntil := time.Now().UTC().Add(15 * time.Minute)
			if err := tx.Model(&model.ServerAdmin{}).Where("id = ?", admin.ID).Update("locked_until", lockedUntil).Error; err != nil {
				return err
			}
			admin.LockedUntil = &lockedUntil
		}
		return nil
	})
}

func renderLoginError(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	if isBrowserForm(r) {
		renderServerLogin(w, r, cfg, r.FormValue("csrf_token"), "auth.pages.login_failed", http.StatusUnauthorized)
		return
	}
	writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid identity or password", nil)
}

func renderServerLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, csrf, message string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	language := accountLanguage(cfg, r)
	if message != "" {
		message = i18n.Translate(language, message)
	}
	data := publicShellTemplateData(serverLoginPageData{
		CSRF: csrf, Error: message, ApplicationName: cfg.Application.Name, Version: cfg.Version,
		Language: language, Dir: languageDirection(language), Theme: validThemeCookie(r),
		RegistrationEnabled:  cfg.Users.Enabled && cfg.Users.RegistrationMode != "private",
		OperatorTokenEnabled: operatorTokenValid(cfg, cfg.Security.OperatorToken),
		ShowRecoveryLink:     cfg.Users.Enabled && message != "",
		PasskeysEnabled:      cfg.Security.PasskeysEnabled,
	}, cfg, r, i18n.TranslateFormat(language, "auth.pages.login_title", map[string]string{"app_name": cfg.Application.Name}), i18n.Translate(language, "auth.pages.login_description"))
	data["LoginEnabled"] = true
	data["Mode"] = "login"
	data["CSRF"] = csrf
	data["Version"] = cfg.Version
	_ = executePageTemplate(w, adminLoginPage, data)
}

func isBrowserForm(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || strings.Contains(r.Header.Get("Accept"), "text/html")
}

func finishBrowserLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, identity string, admin bool) {
	if isBrowserForm(r) {
		target := "/users"
		if admin {
			target = "/server/" + cfg.Server.AdminPath
		}
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]string{"username": identity})
}
