package handler

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// UserTOTPManagement handles authenticated users' TOTP and recovery-key API.
func UserTOTPManagement(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		manageTOTP(w, r, db, "user", user.ID, user.Username, action, func(password string) bool {
			var current model.User
			return db.First(&current, user.ID).Error == nil && current.CheckPassword(password) == nil
		})
	}
}

// AdminTOTPManagement handles an administrator's own MFA security API.
func AdminTOTPManagement(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator profile does not exist", nil)
			return
		}
		manageTOTP(w, r, db, "server_admin", admin.ID, admin.Username, action, func(password string) bool {
			var current model.ServerAdmin
			return db.First(&current, admin.ID).Error == nil && current.CheckPassword(password) == nil
		})
	}
}

func manageTOTP(w http.ResponseWriter, r *http.Request, db *gorm.DB, ownerType string, ownerID uint, account, action string, checkPassword func(string) bool) {
	switch action {
	case "status":
		enabled, err := model.HasEnabledTOTP(db, ownerType, ownerID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load security status", nil)
			return
		}
		remaining, err := model.CountTOTPRecoveryKeys(db, ownerType, ownerID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load recovery status", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"totp_enabled": enabled, "recovery_keys_remaining": remaining})
	case "start":
		var input struct {
			CurrentPassword string `json:"current_password"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.CurrentPassword == "" || !checkPassword(input.CurrentPassword) {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
			return
		}
		secret, uri, err := model.StartTOTPEnrollment(db, ownerType, ownerID, "casreg", account)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start TOTP enrollment", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"secret": secret, "qr_code": uri})
	case "verify":
		var input struct {
			Code string `json:"code"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.Code == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A TOTP code is required", nil)
			return
		}
		keys, acknowledgementID, err := model.VerifyTOTPEnrollment(db, ownerType, ownerID, input.Code)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_TOTP", "TOTP enrollment could not be verified", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID})
	case "ack":
		var input struct {
			AcknowledgementID string      `json:"acknowledgement_id"`
			Acknowledged      config.Bool `json:"acknowledged"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Acknowledgment details are invalid", nil)
			return
		}
		if err := model.AcknowledgeTOTPRecoveryKeys(db, ownerType, ownerID, input.AcknowledgementID, bool(input.Acknowledged)); err != nil {
			if passkeyErr := model.AcknowledgePendingPasskey(db, ownerType, ownerID, input.AcknowledgementID, bool(input.Acknowledged)); passkeyErr != nil {
				writeError(w, r, http.StatusConflict, "INVALID_ACKNOWLEDGMENT", "Recovery-key acknowledgment is invalid or expired", nil)
				return
			}
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"status": "active"})
	case "disable", "regenerate":
		var input struct {
			CurrentPassword string `json:"current_password"`
			TOTPCode        string `json:"totp_code"`
			RecoveryKey     string `json:"recovery_key"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A TOTP code or recovery key is required", nil)
			return
		}
		proof := input.TOTPCode
		if proof == "" {
			proof = input.RecoveryKey
		}
		if action == "disable" {
			if input.CurrentPassword == "" || !checkPassword(input.CurrentPassword) || (input.TOTPCode == "") == (input.RecoveryKey == "") {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROOF", "Current password and exactly one second factor are required", nil)
				return
			}
			if err := model.DisableTOTP(db, ownerType, ownerID, proof); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROOF", "TOTP or recovery proof is invalid", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]bool{"totp_enabled": false})
			return
		}
		if input.CurrentPassword == "" || !checkPassword(input.CurrentPassword) || input.TOTPCode == "" || input.RecoveryKey != "" {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROOF", "Current password and a TOTP code are required", nil)
			return
		}
		keys, err := model.RegenerateTOTPRecoveryKeys(db, ownerType, ownerID, input.TOTPCode)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROOF", "TOTP or recovery proof is invalid", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"recovery_keys": keys})
	default:
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Security action does not exist", nil)
	}
}
