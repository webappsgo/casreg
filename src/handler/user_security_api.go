package handler

import (
	"net/http"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// UserSecuritySettingsAPI returns security metadata for the authenticated user.
func UserSecuritySettingsAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		enabled, err := model.HasEnabledTOTP(db, "user", user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account security settings", nil)
			return
		}
		recoveryKeys, err := model.CountTOTPRecoveryKeys(db, "user", user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account security settings", nil)
			return
		}
		var passkeys, sessions int64
		if err := db.Model(&model.Passkey{}).Where("user_type = ? AND user_id = ?", "user", user.ID).Count(&passkeys).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account security settings", nil)
			return
		}
		if err := db.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", user.ID, time.Now().UTC()).Count(&sessions).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account security settings", nil)
			return
		}
		passkeysEnabled := cfg != nil && cfg.Security.PasskeysEnabled
		writeSuccess(w, r, http.StatusOK, map[string]any{
			"password_changed_at":  user.PasswordChangedAt,
			"must_change_password": user.MustChangePassword,
			"two_factor": map[string]any{
				"enabled":                 enabled,
				"recovery_keys_remaining": recoveryKeys,
			},
			"passkeys": map[string]any{
				"enabled":    passkeysEnabled,
				"registered": passkeys,
			},
			"active_sessions": sessions,
		})
	}
}
