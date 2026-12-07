package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminProfileMutation struct {
	Username          *string `json:"username"`
	Email             *string `json:"email"`
	NotificationEmail *string `json:"notification_email"`
	CurrentPassword   string  `json:"current_password"`
	TOTPCode          string  `json:"totp_code"`
}

type adminEmailChange struct {
	purpose string
	address string
	token   string
	url     string
}

type adminProfileChangeError string

func (e adminProfileChangeError) Error() string { return string(e) }

const (
	errAdminProfileInvalid     adminProfileChangeError = "invalid profile fields"
	errAdminProfileConflict    adminProfileChangeError = "profile value conflicts with another account"
	errAdminProfileCredentials adminProfileChangeError = "current credentials are invalid"
	errAdminProfileOrigin      adminProfileChangeError = "public origin unavailable"
	errAdminProfileDelivery    adminProfileChangeError = "verification email delivery failed"
)

func patchAdminProfile(cfg *config.Config, db *gorm.DB, current model.ServerAdmin, request adminProfileMutation, r *http.Request) (model.ServerAdmin, error) {
	if cfg == nil || db == nil {
		return model.ServerAdmin{}, errors.New("profile service unavailable")
	}
	username := current.Username
	if request.Username != nil {
		username = model.NormalizePublicName(*request.Username)
		if !validAdminUsername(username) {
			return model.ServerAdmin{}, errAdminProfileInvalid
		}
	}
	accountEmail := current.Email
	accountChanged := false
	if request.Email != nil {
		value, err := normalizedAccountEmail(*request.Email)
		if err != nil {
			return model.ServerAdmin{}, errAdminProfileInvalid
		}
		accountEmail, accountChanged = value, value != current.Email
	}
	notificationEmail := current.NotificationEmail
	notificationChanged := false
	if request.NotificationEmail != nil {
		value := strings.TrimSpace(*request.NotificationEmail)
		if value != "" {
			normalized, err := normalizedAccountEmail(value)
			if err != nil {
				return model.ServerAdmin{}, errAdminProfileInvalid
			}
			value = normalized
		}
		notificationEmail, notificationChanged = value, value != current.NotificationEmail
	}
	accountNeedsVerification := accountChanged || request.Email != nil && current.Email != "" && !current.EmailVerified
	notificationNeedsVerification := notificationChanged && notificationEmail != "" || request.NotificationEmail != nil && current.NotificationEmail != "" && !current.NotificationEmailVerified
	if (accountNeedsVerification || notificationChanged) && request.CurrentPassword == "" {
		return model.ServerAdmin{}, errAdminProfileCredentials
	}
	if accountNeedsVerification || notificationChanged {
		if err := current.CheckPassword(request.CurrentPassword); err != nil {
			return model.ServerAdmin{}, errAdminProfileCredentials
		}
	}
	needVerification := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
	changes := make([]adminEmailChange, 0, 2)
	for _, change := range []adminEmailChange{{purpose: "account", address: accountEmail}, {purpose: "notification", address: notificationEmail}} {
		changed := change.purpose == "account" && accountNeedsVerification || change.purpose == "notification" && notificationNeedsVerification
		if !changed || change.address == "" || !needVerification {
			continue
		}
		verificationURL, rawToken := prepareUserEmailVerificationURL(cfg, r)
		if verificationURL == "" {
			return model.ServerAdmin{}, errAdminProfileOrigin
		}
		change.url, change.token = verificationURL, rawToken
		changes = append(changes, change)
	}
	now := time.Now().UTC()
	err := db.Transaction(func(tx *gorm.DB) error {
		var latest model.ServerAdmin
		if err := tx.First(&latest, current.ID).Error; err != nil {
			return err
		}
		if (accountNeedsVerification || notificationChanged) && latest.CheckPassword(request.CurrentPassword) != nil {
			return errAdminProfileCredentials
		}
		if accountNeedsVerification && accountChanged {
			enabled, err := model.HasEnabledTOTP(tx, "server_admin", current.ID)
			if err != nil {
				return err
			}
			if enabled && !model.VerifyTOTPSecret(tx, "server_admin", current.ID, strings.TrimSpace(request.TOTPCode)) && !model.ConsumeTOTPRecoveryKey(tx, "server_admin", current.ID, request.TOTPCode) {
				return errAdminProfileCredentials
			}
		}
		if accountNeedsVerification && accountChanged {
			if err := ensureAdminEmailAvailable(tx, accountEmail, current.ID); err != nil {
				return err
			}
		}
		updates := map[string]any{"username": username}
		if accountNeedsVerification && !needVerification {
			updates["email"] = accountEmail
			updates["email_verified"] = true
		}
		if (notificationChanged || notificationNeedsVerification) && (notificationEmail == "" || !needVerification) {
			updates["notification_email"] = notificationEmail
			updates["notification_email_verified"] = notificationEmail != ""
		}
		if err := tx.Model(&model.ServerAdmin{}).Where("id = ?", current.ID).Updates(updates).Error; err != nil {
			return err
		}
		for _, change := range changes {
			if err := tx.Where("user_type = ? AND user_id = ? AND purpose = ? AND verified_at IS NULL", "admin", current.ID, change.purpose).Delete(&model.EmailVerification{}).Error; err != nil {
				return err
			}
			digest := sha256.Sum256([]byte(change.token))
			if err := tx.Create(&model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: "admin", UserID: current.ID, Purpose: change.purpose, Email: change.address, CreatedAt: now, ExpiresAt: now.Add(cfg.Auth.EmailVerifyTTL)}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return model.ServerAdmin{}, errAdminProfileConflict
		}
		return model.ServerAdmin{}, err
	}
	for _, change := range changes {
		if err := sendVerificationEmail(cfg, change.address, change.url); err != nil {
			for _, pending := range changes {
				if deleteErr := deleteAdminEmailVerification(db, current.ID, pending.purpose, pending.token); deleteErr != nil {
					return model.ServerAdmin{}, deleteErr
				}
			}
			return model.ServerAdmin{}, errAdminProfileDelivery
		}
	}
	var updated model.ServerAdmin
	if err := db.First(&updated, current.ID).Error; err != nil {
		return model.ServerAdmin{}, err
	}
	return updated, nil
}

func ensureAdminEmailAvailable(db *gorm.DB, address string, adminID uint) error {
	var adminCount int64
	if err := db.Model(&model.ServerAdmin{}).Where("LOWER(email) = ? AND id <> ?", address, adminID).Count(&adminCount).Error; err != nil {
		return err
	}
	var userCount int64
	if err := db.Model(&model.User{}).Where("LOWER(email) = ?", address).Count(&userCount).Error; err != nil {
		return err
	}
	if adminCount != 0 || userCount != 0 {
		return errAdminProfileConflict
	}
	return nil
}

func deleteAdminEmailVerification(db *gorm.DB, adminID uint, purpose, token string) error {
	digest := sha256.Sum256([]byte(token))
	return db.Where("user_type = ? AND user_id = ? AND purpose = ? AND token_hash = ? AND verified_at IS NULL", "admin", adminID, purpose, hex.EncodeToString(digest[:])).Delete(&model.EmailVerification{}).Error
}

func AdminProfileWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, adminProfilePath(cfg, admin.Username)+"?notice=profile-error"), http.StatusSeeOther)
			return
		}
		var current model.ServerAdmin
		if err := db.First(&current, admin.ID).Error; err != nil {
			http.Error(w, "Administrator profile unavailable", http.StatusInternalServerError)
			return
		}
		username := r.FormValue("username")
		email := r.FormValue("email")
		notificationEmail := r.FormValue("notification_email")
		useAccountEmail, err := parseFormBool(r, "use_account_email", false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if useAccountEmail {
			notificationEmail = ""
		}
		updated, err := patchAdminProfile(cfg, db, current, adminProfileMutation{Username: &username, Email: &email, NotificationEmail: &notificationEmail, CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code")}, r)
		notice := "profile-error"
		if err == nil {
			notice = "profile-updated"
			for _, change := range []struct {
				changed bool
				purpose string
			}{{email != current.Email || !current.EmailVerified && email != "", "account"}, {notificationEmail != current.NotificationEmail || !current.NotificationEmailVerified && notificationEmail != "", "notification"}} {
				if change.changed && cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled && change.purpose == "account" {
					notice = "account-verification-sent"
				}
				if change.changed && cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled && change.purpose == "notification" {
					notice = "notification-verification-sent"
				}
			}
			if updated.Username != current.Username {
				http.Redirect(w, r, pagePath(r, cfg, adminProfilePath(cfg, updated.Username)+"?notice="+notice), http.StatusSeeOther)
				return
			}
		}
		if errors.Is(err, errAdminProfileCredentials) {
			notice = "profile-credentials"
		} else if errors.Is(err, errAdminProfileConflict) || errors.Is(err, errAdminProfileInvalid) {
			notice = "profile-invalid"
		} else if errors.Is(err, errAdminProfileOrigin) || errors.Is(err, errAdminProfileDelivery) {
			notice = "profile-delivery"
		}
		http.Redirect(w, r, pagePath(r, cfg, adminProfilePath(cfg, current.Username)+"?notice="+notice), http.StatusSeeOther)
	}
}

func adminProfilePath(cfg *config.Config, username string) string {
	return "/server/" + cfg.Server.AdminPath + "/" + username + "/profile"
}

func decodeAdminProfileMutation(w http.ResponseWriter, r *http.Request) (adminProfileMutation, error) {
	var request adminProfileMutation
	r.Body = http.MaxBytesReader(w, r.Body, maxIdentityRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return adminProfileMutation{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return adminProfileMutation{}, errors.New("request must contain one JSON object")
	}
	return request, nil
}
