package handler

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/webappsgo/casreg/src/config"
)

// AdminNotificationPolicyAPI reads and updates the server-wide notification policy.
func AdminNotificationPolicyAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Notification settings are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": notificationPolicySettings(cfg)})
		case http.MethodPatch:
			patchNotificationPolicy(w, r, cfg)
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

type notificationPolicyPatch struct {
	Notifications struct {
		BackupSuccess    *bool `json:"backup_success"`
		BackupFailure    *bool `json:"backup_failure"`
		SSLExpiring      *bool `json:"ssl_expiring"`
		SSLExpiringDays  *int  `json:"ssl_expiring_days"`
		SSLRenewalFailed *bool `json:"ssl_renewal_failed"`
		SecurityAlerts   *bool `json:"security_alerts"`
		UpdateAvailable  *bool `json:"update_available"`
	} `json:"notifications"`
}

func patchNotificationPolicy(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch notificationPolicyPatch
	if decoder.Decode(&patch) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Notification settings are invalid", nil)
		return
	}
	p := patch.Notifications
	if p.BackupSuccess == nil && p.BackupFailure == nil && p.SSLExpiring == nil && p.SSLExpiringDays == nil && p.SSLRenewalFailed == nil && p.SecurityAlerts == nil && p.UpdateAvailable == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one notification setting is required", nil)
		return
	}
	days := cfg.Server.Notifications.SSLExpiringDays
	if p.SSLExpiringDays != nil {
		days = *p.SSLExpiringDays
	}
	if days != 1 && days != 3 && days != 7 {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "SSL expiry days must be 1, 3, or 7", nil)
		return
	}
	settings := map[string]any{}
	if p.BackupSuccess != nil {
		settings["backup_success"] = *p.BackupSuccess
	}
	if p.BackupFailure != nil {
		settings["backup_failure"] = *p.BackupFailure
	}
	if p.SSLExpiring != nil {
		settings["ssl_expiring"] = *p.SSLExpiring
	}
	if p.SSLExpiringDays != nil {
		settings["ssl_expiring_days"] = days
	}
	if p.SSLRenewalFailed != nil {
		settings["ssl_renewal_failed"] = *p.SSLRenewalFailed
	}
	if p.SecurityAlerts != nil {
		settings["security_alerts"] = *p.SecurityAlerts
	}
	if p.UpdateAvailable != nil {
		settings["update_available"] = *p.UpdateAvailable
	}
	if err := config.WriteNotificationSettings(cfg.ConfigDir, settings); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Notification settings could not be saved", nil)
		return
	}
	if p.BackupSuccess != nil {
		cfg.Server.Notifications.BackupSuccess = *p.BackupSuccess
	}
	if p.BackupFailure != nil {
		cfg.Server.Notifications.BackupFailure = *p.BackupFailure
	}
	if p.SSLExpiring != nil {
		cfg.Server.Notifications.SSLExpiring = *p.SSLExpiring
	}
	if p.SSLExpiringDays != nil {
		cfg.Server.Notifications.SSLExpiringDays = days
	}
	if p.SSLRenewalFailed != nil {
		cfg.Server.Notifications.SSLRenewalFailed = *p.SSLRenewalFailed
	}
	if p.SecurityAlerts != nil {
		cfg.Server.Notifications.SecurityAlerts = *p.SecurityAlerts
	}
	if p.UpdateAvailable != nil {
		cfg.Server.Notifications.UpdateAvailable = *p.UpdateAvailable
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"settings": notificationPolicySettings(cfg)})
}

func notificationPolicySettings(cfg *config.Config) map[string]any {
	n := cfg.Server.Notifications
	return map[string]any{"notifications": map[string]any{
		"backup_success": n.BackupSuccess, "backup_failure": n.BackupFailure,
		"ssl_expiring": n.SSLExpiring, "ssl_expiring_days": n.SSLExpiringDays,
		"ssl_renewal_failed": n.SSLRenewalFailed, "security_alerts": n.SecurityAlerts,
		"update_available": n.UpdateAvailable,
	}}
}
