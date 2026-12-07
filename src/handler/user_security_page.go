package handler

import (
	"encoding/json"
	"errors"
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
	"gorm.io/gorm/clause"
)

type userSecurityView struct {
	ApplicationName string
	Tagline         string
	Username        string
	CSRF            string
	Theme           string
	NextTheme       string
	Language        string
	Dir             string
	TOTPEnabled     bool
	RecoveryCount   int64
	Secret          string
	QRCode          string
	Keys            []string
	Notice          string
	Error           string
}

type adminSecurityPageData struct {
	*adminPageView
	AdminSessions []adminSecuritySessionView
}

type adminSecuritySessionView struct {
	ID         uint
	CreatedAt  time.Time
	LastSeenAt time.Time
	IP         string
	UserAgent  string
	Current    bool
}

// UserSecurityPage serves the authenticated user's browser-based TOTP controls.
func UserSecurityPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_security.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if templateErr != nil {
			http.Error(w, "Account security page unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := userSecurityView{ApplicationName: cfg.Application.Name, Tagline: cfg.Application.Tagline, Username: user.Username, CSRF: middleware.CSRFTokenFromContext(r), Theme: accountTheme(r, user), Language: language, Dir: languageDirection(language)}
		view.NextTheme = nextPublicTheme(view.Theme)
		if r.Method == http.MethodPost {
			switch action {
			case "start":
				var current model.User
				if db.First(&current, user.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "user_account.messages.current_password_invalid"
				} else {
					if current.PasswordHash != user.PasswordHash {
						if err := db.Model(&current).Update("password_hash", current.PasswordHash).Error; err != nil {
							view.Error = "user_account.messages.password_verify_failed"
						}
					}
					if view.Error != "" {
						break
					}
					secret, qrCode, err := model.StartTOTPEnrollment(db, "user", user.ID, cfg.Application.Name, user.Username)
					if err != nil {
						view.Error = "user_account.messages.two_factor_setup_failed"
					} else {
						view.Secret, view.QRCode = secret, qrCode
					}
				}
			case "verify":
				keys, acknowledgement, err := model.VerifyTOTPEnrollment(db, "user", user.ID, r.FormValue("code"))
				if err != nil {
					view.Error = "user_account.messages.two_factor_code_invalid"
				} else {
					view.Keys, view.Notice = keys, "user_account.security.save_keys_notice"
					view.Secret = acknowledgement
				}
			case "ack":
				acknowledged, err := parseFormBool(r, "acknowledged", false)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					view.Error = "user_account.messages.recovery_ack_invalid"
					break
				}
				if err := model.AcknowledgeTOTPRecoveryKeys(db, "user", user.ID, r.FormValue("acknowledgement_id"), acknowledged); err == nil {
					http.Redirect(w, r, pagePath(r, cfg, "/users/security/2fa?notice=enabled"), http.StatusSeeOther)
					return
				} else if err := model.AcknowledgePendingPasskey(db, "user", user.ID, r.FormValue("acknowledgement_id"), acknowledged); err == nil {
					http.Redirect(w, r, pagePath(r, cfg, "/users/security/passkeys?notice=enabled"), http.StatusSeeOther)
					return
				} else {
					view.Error = "user_account.messages.recovery_ack_invalid"
				}
			case "disable":
				var current model.User
				proof := r.FormValue("totp_code")
				if proof == "" {
					proof = r.FormValue("recovery_key")
				}
				if r.FormValue("current_password") == "" || (r.FormValue("totp_code") == "") == (r.FormValue("recovery_key") == "") || db.First(&current, user.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "user_account.messages.current_password_invalid"
				} else if err := model.DisableTOTP(db, "user", user.ID, proof); err != nil {
					view.Error = "user_account.messages.totp_recovery_invalid"
				} else {
					http.Redirect(w, r, pagePath(r, cfg, "/users/security/2fa?notice=disabled"), http.StatusSeeOther)
					return
				}
			case "regenerate":
				var current model.User
				if r.FormValue("current_password") == "" || db.First(&current, user.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "user_account.messages.current_password_invalid"
					break
				}
				keys, err := model.RegenerateTOTPRecoveryKeys(db, "user", user.ID, r.FormValue("totp_code"))
				if err != nil {
					view.Error = "user_account.messages.totp_recovery_invalid"
				} else {
					view.Keys, view.Notice = keys, "user_account.security.replacement_keys_notice"
				}
			}
		}
		var err error
		view.TOTPEnabled, err = model.HasEnabledTOTP(db, "user", user.ID)
		if err != nil {
			http.Error(w, "Account security data unavailable", http.StatusInternalServerError)
			return
		}
		if view.RecoveryCount, err = model.CountTOTPRecoveryKeys(db, "user", user.ID); err != nil {
			http.Error(w, "Recovery-key status unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "enabled" {
			view.Notice = "user_account.messages.two_factor_enabled"
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "disabled" {
			view.Notice = "user_account.messages.two_factor_disabled"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, accountPageTranslate(language, "user_account.security.title"), accountPageTranslate(language, "user_account.security.description"))); err != nil {
			http.Error(w, "Account security page unavailable", http.StatusInternalServerError)
		}
	}
}

func accountTheme(r *http.Request, user *model.User) string {
	if guestPrivacyOptOut(r) {
		return "dark"
	}
	if user != nil && (user.Theme == "dark" || user.Theme == "light" || user.Theme == "auto") {
		return user.Theme
	}
	return validThemeCookie(r)
}

func accountLanguage(cfg *config.Config, r *http.Request) string {
	defaultLanguage := "en"
	if cfg != nil && cfg.I18n.DefaultLanguage != "" {
		defaultLanguage = cfg.I18n.DefaultLanguage
	}
	if guestPrivacyOptOut(r) {
		return defaultLanguage
	}
	return i18n.LangFromRequestWithDefault(r, defaultLanguage)
}

func languageDirection(language string) string {
	return i18n.Direction(language)
}

// AdminSecurityPage serves the current server administrator's MFA controls.
func AdminSecurityPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_security.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if chi.URLParam(r, "username") != "" && chi.URLParam(r, "username") != admin.Username {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if templateErr != nil {
			http.Error(w, "Administrator security page unavailable", http.StatusInternalServerError)
			return
		}
		pageView := newAdminPageView(cfg, r, admin, "Account security")
		view := adminSecurityPageData{adminPageView: &pageView}
		view.Language = accountLanguage(cfg, r)
		view.Dir = languageDirection(view.Language)
		applyPageBranding(&view.ApplicationName, &view.Tagline, []string{cfg.Application.Name, cfg.Application.Tagline})
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		base := "/server/" + cfg.Server.AdminPath + "/" + admin.Username + "/profile/security"
		if r.Method == http.MethodPost {
			switch action {
			case "session_revoke":
				if err := revokeAdminBrowserSession(db, r, admin); err != nil {
					switch {
					case errors.Is(err, errAdminCurrentSession):
						view.Error = "The current session cannot be ended."
					case errors.Is(err, gorm.ErrRecordNotFound):
						view.Error = "The session does not exist or has expired."
					default:
						view.Error = "Unable to end the session."
					}
				} else {
					http.Redirect(w, r, pagePath(r, cfg, base+"?notice=session-revoked"), http.StatusSeeOther)
					return
				}
			case "start":
				var current model.ServerAdmin
				if db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "Current password is invalid."
				} else {
					if current.PasswordHash != admin.PasswordHash {
						if err := db.Model(&current).Update("password_hash", current.PasswordHash).Error; err != nil {
							view.Error = "Unable to verify the current password."
						}
					}
					if view.Error != "" {
						break
					}
					secret, uri, err := model.StartTOTPEnrollment(db, "server_admin", admin.ID, cfg.Application.Name, admin.Username)
					if err != nil {
						view.Error = "Unable to start two-factor setup."
					} else {
						view.Secret, view.QRCode = secret, uri
					}
				}
			case "verify":
				keys, acknowledgement, err := model.VerifyTOTPEnrollment(db, "server_admin", admin.ID, r.FormValue("code"))
				if err != nil {
					view.Error = "The code is invalid or the setup expired. Start enrollment again."
				} else {
					view.Keys, view.Notice, view.Secret = keys, "Save these recovery keys before continuing. They are shown only once.", acknowledgement
				}
			case "ack":
				acknowledged, err := parseFormBool(r, "acknowledged", false)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					view.Error = "Recovery-key acknowledgment is invalid or expired."
					break
				}
				acknowledgement := r.FormValue("acknowledgement_id")
				if err := model.AcknowledgeTOTPRecoveryKeys(db, "server_admin", admin.ID, acknowledgement, acknowledged); err == nil {
					http.Redirect(w, r, pagePath(r, cfg, base+"?notice=enabled"), http.StatusSeeOther)
					return
				} else if err := model.AcknowledgePendingPasskey(db, "server_admin", admin.ID, acknowledgement, acknowledged); err == nil {
					http.Redirect(w, r, pagePath(r, cfg, base+"?notice=passkey-enabled"), http.StatusSeeOther)
					return
				} else {
					view.Error = "Recovery-key acknowledgment is invalid or expired."
				}
			case "passkey_start":
				var current model.ServerAdmin
				if db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "Current password is invalid."
					break
				}
				creation, challengeID, err := beginAdminPasskey(r, cfg, db, &current)
				if err != nil {
					view.Error = "Unable to start passkey setup."
					break
				}
				encoded, err := json.Marshal(creation.Response)
				if err != nil {
					view.Error = "Unable to start passkey setup."
					break
				}
				view.PasskeyOptions, view.PasskeyChallengeID = string(encoded), challengeID
			case "passkey_register":
				credential, err := validPasskeyCredential(r.FormValue("credential"))
				if err != nil {
					view.Error = "Passkey registration is invalid or expired. Start again."
					break
				}
				keys, acknowledgement, err := completeAdminPasskey(r, cfg, db, admin, r.FormValue("challenge_id"), credential, r.FormValue("name"))
				if err != nil {
					view.Error = "Passkey registration is invalid or expired. Start again."
					break
				}
				view.PasskeyRecoveryKeys, view.PasskeyAcknowledgement = keys, acknowledgement
			case "passkey_rename":
				id := passkeyIDFromRequest(r)
				previous, err := model.RenamePasskey(db, "server_admin", admin.ID, id, r.FormValue("name"))
				if err != nil {
					view.Error = "Passkey name is invalid or the passkey does not exist."
					break
				}
				audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "admin.passkey_renamed", EntityType: "passkey", EntityName: id, Description: "Passkey renamed from " + previous + " to " + strings.TrimSpace(r.FormValue("name")), IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
				if err := db.Create(&audit).Error; err != nil {
					view.Error = "Unable to record passkey change."
					break
				}
				http.Redirect(w, r, pagePath(r, cfg, base+"?notice=passkey-renamed"), http.StatusSeeOther)
				return
			case "passkey_revoke":
				var current model.ServerAdmin
				if db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "Current password is invalid."
					break
				}
				if err := model.RevokePasskey(db, "server_admin", admin.ID, passkeyIDFromRequest(r)); err != nil {
					view.Error = "Passkey does not exist."
					break
				}
				http.Redirect(w, r, pagePath(r, cfg, base+"?notice=passkey-revoked"), http.StatusSeeOther)
				return
			case "disable":
				var current model.ServerAdmin
				proof := r.FormValue("totp_code")
				if proof == "" {
					proof = r.FormValue("recovery_key")
				}
				if r.FormValue("current_password") == "" || (r.FormValue("totp_code") == "") == (r.FormValue("recovery_key") == "") || db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "Current password is invalid."
				} else if err := model.DisableTOTP(db, "server_admin", admin.ID, proof); err != nil {
					view.Error = "The TOTP code or recovery key is invalid."
				} else {
					http.Redirect(w, r, pagePath(r, cfg, base+"?notice=disabled"), http.StatusSeeOther)
					return
				}
			case "regenerate":
				var current model.ServerAdmin
				if r.FormValue("current_password") == "" || db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
					view.Error = "Current password is invalid."
					break
				}
				keys, err := model.RegenerateTOTPRecoveryKeys(db, "server_admin", admin.ID, r.FormValue("totp_code"))
				if err != nil {
					view.Error = "The TOTP code or recovery key is invalid."
				} else {
					view.Keys, view.Notice = keys, "Save these replacement recovery keys. The previous keys no longer work."
				}
			}
		}
		var err error
		view.TOTPEnabled, err = model.HasEnabledTOTP(db, "server_admin", admin.ID)
		if err != nil {
			http.Error(w, "Administrator security data unavailable", http.StatusInternalServerError)
			return
		}
		if view.RecoveryCount, err = model.CountTOTPRecoveryKeys(db, "server_admin", admin.ID); err != nil {
			http.Error(w, "Recovery-key status unavailable", http.StatusInternalServerError)
			return
		}
		view.Passkeys, err = model.ListPasskeys(db, "server_admin", admin.ID)
		if err != nil {
			http.Error(w, "Passkey status unavailable", http.StatusInternalServerError)
			return
		}
		var sessions []model.AdminSession
		if err := db.Where("admin_id = ? AND expires_at > ?", admin.ID, time.Now().UTC()).Order("last_active DESC").Find(&sessions).Error; err != nil {
			http.Error(w, "Session status unavailable", http.StatusInternalServerError)
			return
		}
		currentHash := ""
		if cookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil && cookie.Value != "" {
			currentHash = model.HashSessionToken(cookie.Value)
		}
		view.AdminSessions = make([]adminSecuritySessionView, 0, len(sessions))
		for _, session := range sessions {
			view.AdminSessions = append(view.AdminSessions, adminSecuritySessionView{
				ID: session.ID, CreatedAt: session.CreatedAt, LastSeenAt: session.LastActive,
				IP: session.IPAddress, UserAgent: session.UserAgent,
				Current: currentHash != "" && sameSessionHash(session.TokenHash, currentHash),
			})
		}
		view.PasskeysEnabled = cfg.Security.PasskeysEnabled
		if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "enabled" {
			view.Notice = "Two-factor authentication is enabled."
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "passkey-enabled" {
			view.Notice = "Passkey registered."
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "passkey-renamed" {
			view.Notice = "Passkey renamed."
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "passkey-revoked" {
			view.Notice = "Passkey revoked."
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "session-revoked" {
			view.Notice = "Session ended."
		} else if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "disabled" {
			view.Notice = "Two-factor authentication is disabled."
		}
		view.CSRF = middleware.CSRFTokenFromContext(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, pageTemplateData(view, resolvedBaseURL(r, cfg), cfg)); err != nil {
			http.Error(w, "Administrator security page unavailable", http.StatusInternalServerError)
		}
	}
}

func revokeAdminBrowserSession(db *gorm.DB, r *http.Request, admin *model.ServerAdmin) error {
	idValue := chi.URLParam(r, "id")
	if idValue == "" {
		idValue = chi.URLParam(r, "session_id")
	}
	id, err := strconv.ParseUint(idValue, 10, 64)
	if err != nil || id == 0 {
		return gorm.ErrRecordNotFound
	}
	cookie, err := r.Cookie(middleware.AdminSessionCookie)
	if err != nil || cookie.Value == "" {
		return errAdminBrowserSessionMissing
	}
	currentHash := model.HashSessionToken(cookie.Value)
	now := time.Now().UTC()
	var current model.AdminSession
	if err := db.Where("admin_id = ? AND token_hash = ? AND expires_at > ?", admin.ID, currentHash, now).First(&current).Error; err != nil {
		return errAdminBrowserSessionMissing
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var session model.AdminSession
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND admin_id = ? AND expires_at > ?", id, admin.ID, now).First(&session).Error; err != nil {
			return gorm.ErrRecordNotFound
		}
		if session.ID == current.ID || sameSessionHash(session.TokenHash, currentHash) {
			return errAdminCurrentSession
		}
		result := tx.Where("id = ? AND admin_id = ? AND expires_at > ?", session.ID, admin.ID, now).Delete(&model.AdminSession{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return tx.Create(&model.AuditLog{
			ActorKind: "admin", ActorID: admin.ID, Action: "admin.session_revoked",
			EntityType: "admin_session", EntityID: session.ID,
			Description: "Administrator session revoked by admin " + admin.Username,
			IPAddress:   middleware.OriginalPeerIP(r), UserAgent: r.UserAgent(),
			Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo,
			Category: model.AuditCategorySecurity,
		}).Error
	})
}

var errAdminBrowserSessionMissing = errors.New("current administrator browser session is unavailable")
