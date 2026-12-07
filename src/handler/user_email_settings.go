package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type userEmailSettingsView struct {
	ApplicationName      string
	Language             string
	Dir                  string
	Theme                string
	NextTheme            string
	CSRF                 string
	AccountEmail         string
	AccountVerified      bool
	NotificationEmail    string
	NotificationVerified bool
	UseAccountEmail      bool
	VerificationRequired bool
	TOTPEnabled          bool
	Notice               string
	Error                string
}

// UserEmailSettingsPage displays the account and notification email addresses.
func UserEmailSettingsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "user_settings_email.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Email settings unavailable", http.StatusInternalServerError)
			return
		}
		var current model.User
		if err := db.Select("id", "email", "email_verified", "notification_email", "notification_email_verified").First(&current, user.ID).Error; err != nil {
			http.Error(w, "Email settings unavailable", http.StatusInternalServerError)
			return
		}
		preference, err := model.GetOrCreateUserPreference(db, &current)
		if err != nil {
			http.Error(w, "Email settings unavailable", http.StatusInternalServerError)
			return
		}
		totpEnabled, err := model.HasEnabledTOTP(db, "user", current.ID)
		if err != nil {
			http.Error(w, "Email settings unavailable", http.StatusInternalServerError)
			return
		}
		view := userEmailSettingsView{
			ApplicationName:      cfg.Application.Name,
			Language:             accountLanguage(cfg, r),
			Theme:                preference.Theme,
			CSRF:                 middleware.CSRFTokenFromContext(r),
			AccountEmail:         current.Email,
			AccountVerified:      current.EmailVerified,
			NotificationEmail:    current.NotificationEmail,
			NotificationVerified: current.NotificationEmailVerified,
			UseAccountEmail:      current.NotificationEmail == "",
			VerificationRequired: cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled,
			TOTPEnabled:          totpEnabled,
		}
		view.Dir = languageDirection(view.Language)
		view.NextTheme = nextPublicTheme(view.Theme)
		switch r.URL.Query().Get("notice") {
		case "account-verification-sent":
			view.Notice = "user_account.messages.account_verification_sent"
		case "notification-verification-sent":
			view.Notice = "user_account.messages.notification_verification_sent"
		case "updated":
			view.Notice = "user_account.messages.email_settings_updated"
		case "invalid":
			view.Error = "user_account.messages.email_settings_invalid"
		case "delivery-unavailable":
			view.Error = "user_account.messages.email_delivery_unavailable"
		case "origin-unavailable":
			view.Error = "user_account.messages.email_origin_unavailable"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, accountPageTranslate(view.Language, "user_account.email_settings.title"), accountPageTranslate(view.Language, "user_account.email_settings.description"))); err != nil {
				http.Error(w, "Email settings unavailable", http.StatusInternalServerError)
			}
		}
	}
}

// UserEmailSettingsAction performs one email-settings change through a CSRF-protected form.
func UserEmailSettingsAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		const page = "/users/settings/email"
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, page+"?notice=invalid"), http.StatusSeeOther)
			return
		}
		notice, err := changeUserEmail(cfg, db, user.ID, r, action)
		if err != nil {
			var emailError emailSettingsError
			if errors.As(err, &emailError) {
				notice = emailError.notice
			} else {
				notice = "invalid"
			}
		}
		http.Redirect(w, r, pagePath(r, cfg, page+"?notice="+notice), http.StatusSeeOther)
	}
}

type emailSettingsError struct{ notice string }

func (e emailSettingsError) Error() string { return e.notice }

func changeUserEmail(cfg *config.Config, db *gorm.DB, userID uint, r *http.Request, action string) (string, error) {
	switch action {
	case "account":
		return changeUserAccountEmail(cfg, db, userID, r)
	case "notification":
		return changeUserNotificationEmail(cfg, db, userID, r)
	case "notification/remove", "use-account":
		if action == "use-account" && r.FormValue("use_account_email") != "" {
			useAccountEmail, err := config.ParseBool(r.FormValue("use_account_email"), false)
			if err != nil || !useAccountEmail {
				return "invalid", emailSettingsError{notice: "invalid"}
			}
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("user_type = ? AND user_id = ? AND verified_at IS NULL", "user_notification_email", userID).Delete(&model.EmailVerification{}).Error; err != nil {
				return err
			}
			return tx.Model(&model.User{}).Where("id = ?", userID).Updates(map[string]any{"notification_email": "", "notification_email_verified": false}).Error
		}); err != nil {
			return "", err
		}
		return "updated", nil
	default:
		return "invalid", emailSettingsError{notice: "invalid"}
	}
}

func changeUserAccountEmail(cfg *config.Config, db *gorm.DB, userID uint, r *http.Request) (string, error) {
	address, err := normalizedAccountEmail(r.FormValue("email"))
	if err != nil {
		return "invalid", emailSettingsError{notice: "invalid"}
	}
	var current model.User
	if err := db.First(&current, userID).Error; err != nil {
		return "", err
	}
	if err := current.CheckPassword(r.FormValue("current_password")); err != nil {
		return "invalid", emailSettingsError{notice: "invalid"}
	}
	if strings.EqualFold(address, current.Email) {
		return "updated", nil
	}
	proof := strings.TrimSpace(r.FormValue("totp_code"))
	needVerification := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
	var rawToken, verificationURL string
	if needVerification {
		verificationURL, rawToken = prepareUserEmailVerificationURL(cfg, r)
		if verificationURL == "" {
			return "origin-unavailable", emailSettingsError{notice: "origin-unavailable"}
		}
	}
	now := time.Now().UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		var latest model.User
		if err := tx.First(&latest, userID).Error; err != nil {
			return err
		}
		if err := latest.CheckPassword(r.FormValue("current_password")); err != nil {
			return emailSettingsError{notice: "invalid"}
		}
		if err := verifyUserEmailChangeProof(tx, userID, proof); err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&model.User{}).Where("LOWER(email) = ? AND id <> ?", address, userID).Count(&count).Error; err != nil {
			return err
		}
		if count != 0 {
			return emailSettingsError{notice: "invalid"}
		}
		if err := tx.Where("user_type = ? AND user_id = ? AND verified_at IS NULL", "user_email_change", userID).Delete(&model.EmailVerification{}).Error; err != nil {
			return err
		}
		if needVerification {
			return createUserEmailVerification(tx, userID, "user_email_change", address, rawToken, cfg.Auth.EmailVerifyTTL, now)
		}
		return tx.Model(&model.User{}).Where("id = ?", userID).Updates(map[string]any{"email": address, "email_verified": true, "password_hash": latest.PasswordHash}).Error
	})
	if err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return "invalid", emailSettingsError{notice: "invalid"}
		}
		return "", err
	}
	if needVerification {
		if err := sendVerificationEmail(cfg, address, verificationURL); err != nil {
			if deleteErr := deleteUserEmailVerification(db, userID, "user_email_change", rawToken); deleteErr != nil {
				return "", deleteErr
			}
			return "delivery-unavailable", emailSettingsError{notice: "delivery-unavailable"}
		}
		return "account-verification-sent", nil
	}
	return "updated", nil
}

func changeUserNotificationEmail(cfg *config.Config, db *gorm.DB, userID uint, r *http.Request) (string, error) {
	address, err := normalizedAccountEmail(r.FormValue("email"))
	if err != nil {
		return "invalid", emailSettingsError{notice: "invalid"}
	}
	var current model.User
	if err := db.First(&current, userID).Error; err != nil {
		return "", err
	}
	if strings.EqualFold(address, current.NotificationEmail) {
		return "updated", nil
	}
	needVerification := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
	var rawToken, verificationURL string
	if needVerification {
		verificationURL, rawToken = prepareUserEmailVerificationURL(cfg, r)
		if verificationURL == "" {
			return "origin-unavailable", emailSettingsError{notice: "origin-unavailable"}
		}
	}
	now := time.Now().UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&current, userID).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ? AND verified_at IS NULL", "user_notification_email", userID).Delete(&model.EmailVerification{}).Error; err != nil {
			return err
		}
		if needVerification {
			return createUserEmailVerification(tx, userID, "user_notification_email", address, rawToken, cfg.Auth.EmailVerifyTTL, now)
		}
		return tx.Model(&model.User{}).Where("id = ?", userID).Updates(map[string]any{"notification_email": address, "notification_email_verified": true}).Error
	})
	if err != nil {
		return "", err
	}
	if needVerification {
		if err := sendVerificationEmail(cfg, address, verificationURL); err != nil {
			if deleteErr := deleteUserEmailVerification(db, userID, "user_notification_email", rawToken); deleteErr != nil {
				return "", deleteErr
			}
			return "delivery-unavailable", emailSettingsError{notice: "delivery-unavailable"}
		}
		return "notification-verification-sent", nil
	}
	return "updated", nil
}

func verifyUserEmailChangeProof(db *gorm.DB, userID uint, proof string) error {
	enabled, err := model.HasEnabledTOTP(db, "user", userID)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	if model.VerifyTOTPSecret(db, "user", userID, proof) || model.ConsumeTOTPRecoveryKey(db, "user", userID, proof) {
		return nil
	}
	return emailSettingsError{notice: "invalid"}
}

func normalizedAccountEmail(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || len(value) > 320 {
		return "", fmt.Errorf("invalid email address")
	}
	return value, nil
}

func prepareUserEmailVerificationURL(cfg *config.Config, r *http.Request) (string, string) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", ""
	}
	raw := hex.EncodeToString(token[:])
	verificationURL := (&PublicPages{cfg: cfg}).buildURL(r, "/server/auth/verify/"+raw)
	return verificationURL, raw
}

func createUserEmailVerification(tx *gorm.DB, userID uint, userType, address, rawToken string, ttl time.Duration, now time.Time) error {
	digest := sha256.Sum256([]byte(rawToken))
	return tx.Create(&model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: userType, UserID: userID, Email: address, CreatedAt: now, ExpiresAt: now.Add(ttl)}).Error
}

func deleteUserEmailVerification(db *gorm.DB, userID uint, userType, rawToken string) error {
	digest := sha256.Sum256([]byte(rawToken))
	return db.Where("user_type = ? AND user_id = ? AND token_hash = ? AND verified_at IS NULL", userType, userID, hex.EncodeToString(digest[:])).Delete(&model.EmailVerification{}).Error
}
