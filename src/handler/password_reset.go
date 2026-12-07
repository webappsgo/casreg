package handler

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const passwordResetMessage = "If an active account uses that email address, a message with next steps will arrive shortly."
const recoveryMinimumDuration = 500 * time.Millisecond

func padRecoveryResponse(started time.Time) {
	if remaining := recoveryMinimumDuration - time.Since(started); remaining > 0 {
		time.Sleep(remaining)
	}
}

// PasswordResetRequestAPI sends reset instructions without revealing account existence.
func PasswordResetRequestAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		var request struct {
			Email string `json:"email"`
		}
		var delivery func()
		if decodeIdentityRequest(w, r, &request) == nil {
			delivery = requestPasswordReset(cfg, db, r, request.Email)
		}
		padRecoveryResponse(started)
		writeSuccess(w, r, http.StatusAccepted, map[string]string{"message": passwordResetMessage})
		if delivery != nil {
			go delivery()
		}
	}
}

// PasswordResetAPI atomically changes a user's password and invalidates existing sessions and API tokens.
func PasswordResetAPI(db *gorm.DB, configs ...*config.Config) http.HandlerFunc {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		defer padRecoveryResponse(started)
		var request struct {
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.Token == "" || request.Password == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A reset token and new password are required", nil)
			return
		}
		if err := model.ConsumePasswordResetWithPolicy(db, request.Token, request.Password, model.PasswordPolicyFromConfig(cfg)); errors.Is(err, model.ErrInvalidNewPassword) {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", model.PasswordPolicyErrorMessage(err), nil)
			return
		} else if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_RESET_TOKEN", "The password reset link is invalid or expired", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"message": "Password changed. Sign in with your new password."})
	}
}

// PasswordResetPage handles browser password-reset requests and one-time links.
func PasswordResetPage(cfg *config.Config, db *gorm.DB, assets fs.FS, reset bool) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "password_reset.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		defer padRecoveryResponse(started)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if templateErr != nil {
			http.Error(w, "Password recovery page unavailable", http.StatusInternalServerError)
			return
		}
		submitted, err := config.ParseBool(r.URL.Query().Get("sent"), false)
		if err != nil {
			http.Error(w, "Invalid recovery status parameter", http.StatusBadRequest)
			return
		}
		titleKey, descriptionKey := "auth.pages.forgot_title", "auth.pages.forgot_description"
		if reset {
			titleKey, descriptionKey = "auth.pages.reset_title", "auth.pages.reset_description"
		}
		view := newAuthPageView(cfg, r, titleKey, descriptionKey)
		view.Reset = reset
		if reset {
			view.Token = chi.URLParam(r, "token")
			view.Valid = model.PasswordResetValid(db, view.Token)
			if !view.Valid {
				serveOneShotNotFound(w, r, cfg, db, assets, "/server/auth/password/reset")
				return
			}
		} else if r.Method == http.MethodGet && submitted {
			view.Submitted = true
			if view.UsernameReminder {
				view.Title = i18n.Translate(view.Language, "auth.pages.username_reminder_sent_title")
			} else {
				view.Title = i18n.Translate(view.Language, "auth.pages.reset_sent_title")
			}
		}
		if r.Method == http.MethodPost {
			if reset {
				view.Token = chi.URLParam(r, "token")
				if r.FormValue("password") != r.FormValue("confirm_password") {
					view.Error = i18n.Translate(view.Language, "auth.pages.password_mismatch")
				} else if err := model.ConsumePasswordResetWithPolicy(db, view.Token, r.FormValue("password"), model.PasswordPolicyFromConfig(cfg)); err != nil {
					view.Valid = model.PasswordResetValid(db, view.Token)
					if view.Valid && errors.Is(err, model.ErrInvalidNewPassword) {
						view.Error = i18n.Translate(view.Language, "auth.pages.password_policy_error")
					} else {
						serveOneShotNotFound(w, r, cfg, db, assets, "/server/auth/password/reset")
						return
					}
				} else {
					http.Redirect(w, r, resolvedBaseURL(r, cfg)+"/server/auth/login?notice=password-reset", http.StatusSeeOther)
					return
				}
			} else {
				delivery := requestPasswordReset(cfg, db, r, r.FormValue("email"))
				padRecoveryResponse(started)
				http.Redirect(w, r, resolvedBaseURL(r, cfg)+"/server/auth/password/forgot?sent=1", http.StatusSeeOther)
				if delivery != nil {
					go delivery()
				}
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description)); err != nil {
			http.Error(w, "Password recovery page unavailable", http.StatusInternalServerError)
		}
	}
}

func serveOneShotNotFound(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, safePath string) {
	safeRequest := r.Clone(r.Context())
	safeRequest.URL.Path = safePath
	safeRequest.URL.RawPath = ""
	NewPublicPages(cfg, db, assets).ErrorPage(http.StatusNotFound).ServeHTTP(w, safeRequest)
}

// UsernameReminderPage handles browser requests without confirming account existence.
func UsernameReminderPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "password_reset.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		defer padRecoveryResponse(started)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if templateErr != nil {
			http.Error(w, "Account recovery page unavailable", http.StatusInternalServerError)
			return
		}
		submitted, err := config.ParseBool(r.URL.Query().Get("sent"), false)
		if err != nil {
			http.Error(w, "Invalid recovery status parameter", http.StatusBadRequest)
			return
		}
		view := newAuthPageView(cfg, r, "auth.pages.username_reminder_title", "auth.pages.username_reminder_description")
		view.UsernameReminder = true
		if r.Method == http.MethodGet && submitted {
			view.Submitted = true
			view.Title = i18n.Translate(view.Language, "auth.pages.username_reminder_sent_title")
		}
		if r.Method == http.MethodPost {
			var user model.User
			if cfg.SMTP.Enabled && verifiedRecoveryUser(db, r.FormValue("email"), &user) {
				if err := sendTransactionalEmail(cfg, user.Email, "Account username reminder - "+cfg.Application.Name, "Your account username is:", user.Username); err != nil {
					logrus.WithError(err).Warn("Unable to send username reminder")
				}
			}
			http.Redirect(w, r, resolvedBaseURL(r, cfg)+"/server/auth/username/forgot?sent=1", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description)); err != nil {
			http.Error(w, "Account recovery page unavailable", http.StatusInternalServerError)
		}
	}
}

func requestPasswordReset(cfg *config.Config, db *gorm.DB, r *http.Request, email string) func() {
	dummyToken := make([]byte, 32)
	if _, err := rand.Read(dummyToken); err != nil {
		logrus.WithError(err).Warn("Unable to generate password recovery token")
		return nil
	}
	address, err := mail.ParseAddress(strings.TrimSpace(email))
	if !cfg.SMTP.Enabled || err != nil || address.Address != strings.TrimSpace(email) {
		return nil
	}
	var user model.User
	if db.Where("LOWER(email) = LOWER(?) AND email_verified = ? AND is_active = ?", address.Address, true, true).First(&user).Error != nil {
		return nil
	}
	_, ok := activationURLOrigin(cfg, r)
	if !ok {
		return nil
	}
	token, err := model.CreatePasswordReset(db, user.ID, cfg.Auth.PasswordResetTTL)
	if err != nil {
		logrus.WithError(err).Warn("Unable to create password reset")
		return nil
	}
	resetURL := (&PublicPages{cfg: cfg}).buildURL(r, "/server/auth/password/reset/"+token)
	message := "We received a request to reset your password. The link expires in " + cfg.Auth.PasswordResetTTL.String() + ". Request IP: " + remoteRequestIP(r) + ". If you did not request this, you can ignore this message."
	return func() {
		if err := sendTransactionalEmail(cfg, user.Email, "Password Reset Request - "+cfg.Application.Name, message, resetURL); err != nil {
			logrus.WithError(err).Warn("Unable to send password reset email")
			if invalidateErr := model.InvalidatePasswordReset(db, token); invalidateErr != nil {
				logrus.WithError(invalidateErr).Error("Unable to invalidate undelivered password reset")
			}
		}
	}
}

// UsernameReminderAPI emails a username only to a verified address and always responds generically.
func UsernameReminderAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		var request struct {
			Email string `json:"email"`
		}
		if decodeIdentityRequest(w, r, &request) == nil && cfg.SMTP.Enabled {
			var user model.User
			if verifiedRecoveryUser(db, request.Email, &user) {
				if err := sendTransactionalEmail(cfg, user.Email, "Account username reminder - "+cfg.Application.Name, "Your account username is:", user.Username); err != nil {
					logrus.WithError(err).Warn("Unable to send username reminder")
				}
			}
		}
		padRecoveryResponse(started)
		writeSuccess(w, r, http.StatusAccepted, map[string]string{"message": "If a verified account uses that email address, a username reminder will arrive shortly."})
	}
}

func verifiedRecoveryUser(db *gorm.DB, email string, user *model.User) bool {
	address, err := mail.ParseAddress(strings.TrimSpace(email))
	return err == nil && address.Address == strings.TrimSpace(email) && db.Where("LOWER(email) = LOWER(?) AND email_verified = ? AND is_active = ?", address.Address, true, true).First(user).Error == nil
}

func remoteRequestIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
