package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AdminPreferencesAPI reads and updates the authenticated administrator's
// own appearance and notification preferences.
func AdminPreferencesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator preferences do not exist", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Preferences are unavailable", nil)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			preferences, err := loadAdminPreferencesRecord(db, admin.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Preferences are unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, adminPreferenceResponse(preferences))
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		var patch struct {
			Theme         *string                           `json:"theme"`
			FontSize      *string                           `json:"font_size"`
			ReduceMotion  *config.Bool                      `json:"reduce_motion"`
			DateFormat    *string                           `json:"date_format"`
			TimeFormat    *string                           `json:"time_format"`
			Notifications map[string]map[string]config.Bool `json:"notifications"`
		}
		if err := decodeIdentityRequest(w, r, &patch); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Preferences are invalid", nil)
			return
		}
		var updated adminPreference
		err := db.Transaction(func(tx *gorm.DB) error {
			current, err := loadAdminPreferencesRecord(tx, admin.ID)
			if err != nil {
				return err
			}
			if patch.Theme != nil {
				current.Theme = *patch.Theme
			}
			if patch.FontSize != nil {
				current.FontSize = *patch.FontSize
			}
			if patch.ReduceMotion != nil {
				current.ReduceMotion = bool(*patch.ReduceMotion)
			}
			if patch.DateFormat != nil {
				current.DateFormat = *patch.DateFormat
			}
			if patch.TimeFormat != nil {
				current.TimeFormat = *patch.TimeFormat
			}
			if !validAdminPreference(current) {
				return errors.New("invalid preferences")
			}
			updates := map[string]map[string]bool{}
			if patch.Notifications != nil {
				for channel, events := range patch.Notifications {
					updates[channel] = make(map[string]bool, len(events))
					for event, enabled := range events {
						updates[channel][event] = bool(enabled)
					}
				}
				notifications, err := mergeAdminNotificationPreferences(current.Notifications, updates)
				if err != nil {
					return err
				}
				encoded, err := json.Marshal(persistedAdminNotificationPreferenceMap(notifications))
				if err != nil {
					return err
				}
				current.Notifications = string(encoded)
			}
			if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "admin_id"}}, UpdateAll: true}).Create(&current).Error; err != nil {
				return err
			}
			updated = current
			return nil
		})
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Preference values are not allowed", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, adminPreferenceResponse(updated))
	}
}

func loadAdminPreferencesRecord(db *gorm.DB, adminID uint) (adminPreference, error) {
	preferences := adminPreference{AdminID: adminID, Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto", Notifications: "{}"}
	err := db.FirstOrCreate(&preferences, adminPreference{AdminID: adminID}).Error
	return preferences, err
}

func adminPreferenceResponse(preferences adminPreference) map[string]any {
	return map[string]any{
		"theme":         preferences.Theme,
		"font_size":     preferences.FontSize,
		"reduce_motion": preferences.ReduceMotion,
		"date_format":   preferences.DateFormat,
		"time_format":   preferences.TimeFormat,
		"notifications": adminNotificationPreferenceMap(preferences.Notifications),
	}
}
