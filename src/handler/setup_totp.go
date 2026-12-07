package handler

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// ServerAdminSetupTOTP handles the three setup-scoped TOTP enrollment actions.
func ServerAdminSetupTOTP(cfg *config.Config, db *gorm.DB, templates fs.FS, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		progress, err := loadSetupProgress(db)
		if err != nil || progress.AdminID == 0 || progress.Step != 4 || progress.CompletedAt != nil {
			setupTOTPError(w, r, cfg, templates, isAPI, http.StatusConflict, "Setup is not at the security step")
			return
		}
		if isAPI {
			if !validSetupBearer(cfg, r) {
				writeError(w, r, http.StatusUnauthorized, "INVALID_SETUP", "Setup token is invalid", nil)
				return
			}
		} else {
			if err := r.ParseForm(); err != nil {
				setupTOTPError(w, r, cfg, templates, false, http.StatusBadRequest, "Enter valid TOTP details.")
				return
			}
			if model.ValidateSetupToken(cfg.ConfigDir, strings.TrimSpace(r.FormValue("setup_token"))) != nil {
				setupTOTPError(w, r, cfg, templates, false, http.StatusUnauthorized, "The setup token is invalid.")
				return
			}
		}
		var payload struct {
			Code              string      `json:"code"`
			AcknowledgementID string      `json:"acknowledgement_id"`
			Acknowledged      config.Bool `json:"acknowledged"`
		}
		if isAPI {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&payload); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Setup details are invalid", nil)
				return
			}
		} else {
			payload.Code = strings.TrimSpace(r.FormValue("code"))
			payload.AcknowledgementID = r.FormValue("acknowledgement_id")
			acknowledged, err := parseFormBool(r, "acknowledged", false)
			if err != nil {
				setupTOTPError(w, r, cfg, templates, false, http.StatusBadRequest, "Enter valid TOTP details.")
				return
			}
			payload.Acknowledged = config.Bool(acknowledged)
		}
		result := map[string]any{}
		switch action {
		case "setup":
			var admin model.ServerAdmin
			if err := db.First(&admin, progress.AdminID).Error; err != nil {
				setupTOTPError(w, r, cfg, templates, isAPI, http.StatusConflict, "Administrator account is unavailable")
				return
			}
			secret, uri, err := model.StartTOTPEnrollment(db, "server_admin", admin.ID, cfg.Application.Name, admin.Username)
			if err != nil {
				setupTOTPError(w, r, cfg, templates, isAPI, http.StatusInternalServerError, "Unable to start TOTP enrollment")
				return
			}
			result["secret"], result["qr_code"] = secret, uri
		case "verify":
			keys, acknowledgement, err := model.VerifyTOTPEnrollment(db, "server_admin", progress.AdminID, payload.Code)
			if err != nil {
				setupTOTPError(w, r, cfg, templates, isAPI, http.StatusBadRequest, "The authenticator code is invalid or expired.")
				return
			}
			result["recovery_keys"], result["acknowledgement_id"] = keys, acknowledgement
		case "recovery-keys/ack":
			if err := model.AcknowledgeTOTPRecoveryKeys(db, "server_admin", progress.AdminID, payload.AcknowledgementID, bool(payload.Acknowledged)); err != nil {
				setupTOTPError(w, r, cfg, templates, isAPI, http.StatusConflict, "Save the recovery keys and acknowledge them before continuing.")
				return
			}
			progress.TwoFactorEnabled = true
			if err := saveSetupProgress(db, &progress); err != nil {
				setupTOTPError(w, r, cfg, templates, isAPI, http.StatusInternalServerError, "Unable to save security settings")
				return
			}
			result["enabled"] = true
		default:
			http.NotFound(w, r)
			return
		}
		if isAPI {
			writeSuccess(w, r, http.StatusOK, result)
			return
		}
		data := setupData(cfg, db, setupInput{SetupToken: r.FormValue("setup_token"), EnableTwoFactor: config.Bool(true)}, progress, 4, "", r)
		switch action {
		case "setup":
			data.TOTPSecret, _ = result["secret"].(string)
			data.TOTPQRCode, _ = result["qr_code"].(string)
		case "verify":
			data.RecoveryKeys, _ = result["recovery_keys"].([]string)
			data.AcknowledgementID, _ = result["acknowledgement_id"].(string)
		case "recovery-keys/ack":
			data.TwoFactorEnabled = true
		}
		renderSetupPage(w, templates, data, r, cfg)
	}
}

func setupTOTPError(w http.ResponseWriter, r *http.Request, cfg *config.Config, templates fs.FS, isAPI bool, status int, message string) {
	if isAPI {
		writeError(w, r, status, "TOTP_SETUP_FAILED", message, nil)
		return
	}
	data := setupPageData{Step: 4, AdminPath: chi.URLParam(r, "adminpath"), SetupToken: r.FormValue("setup_token"), CSRF: r.FormValue("csrf_token"), Theme: validThemeCookie(r)}
	renderSetupError(w, templates, r, cfg, data, status, message)
}
