package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminNotificationPreference struct {
	AdminID       uint   `gorm:"primaryKey;uniqueIndex;not null" json:"admin_id"`
	Notifications string `gorm:"type:text;not null;default:'{}'" json:"-"`
}

func (adminNotificationPreference) TableName() string { return "admin_preferences" }

// MigrateAdminNotificationPreferences creates the per-admin event preference table.
func MigrateAdminNotificationPreferences(db *gorm.DB) error {
	return MigrateAdminPreferences(db)
}

type adminNotificationEventView struct {
	Key      string
	Category string
	WebUI    bool
	Email    bool
	Required bool
	HasEmail bool
}

type adminNotificationPreferencesPageView struct {
	AdminNotificationPageShell
	NotificationEvents []adminNotificationEventView
	Notice             string
	Error              string
}

type AdminNotificationPageShell adminPageView

type adminNotificationEventDefinition struct {
	Key          string
	Category     string
	Required     bool
	HasEmail     bool
	WebUIDefault bool
	EmailDefault bool
}

var adminNotificationEvents = []adminNotificationEventDefinition{
	{Key: "login_alert", Category: "security", Required: true, HasEmail: true},
	{Key: "password_changed", Category: "security", Required: true, HasEmail: true},
	{Key: "two_factor_changed", Category: "security", Required: true, HasEmail: true},
	{Key: "token_regenerated", Category: "security", Required: true, HasEmail: true},
	{Key: "breach_admin_alert", Category: "security", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "ssl_expiring", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "ssl_renewed", Category: "server", HasEmail: true, WebUIDefault: true},
	{Key: "ssl_renewal_failed", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "update_available", Category: "server", HasEmail: true, EmailDefault: false},
	{Key: "update_installed", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "update_failed", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "update_staged", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "disk_low", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "database_error", Category: "server", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "maintenance_recovered", Category: "server", HasEmail: true, WebUIDefault: true},
	{Key: "startup", Category: "server", HasEmail: true},
	{Key: "shutdown", Category: "server", HasEmail: true},
	{Key: "backup_complete", Category: "backup", HasEmail: true, WebUIDefault: true},
	{Key: "backup_failed", Category: "backup", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "scheduler_error", Category: "scheduler", HasEmail: true, WebUIDefault: true, EmailDefault: true},
	{Key: "scheduler_manual_run", Category: "scheduler", WebUIDefault: true},
	{Key: "admin_login", Category: "other_admins", HasEmail: true, WebUIDefault: true},
	{Key: "admin_logout", Category: "other_admins"},
}

// AdminNotificationPreferencesPage serves one administrator's notification preferences.
func AdminNotificationPreferencesPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(assets, "server/template/page/admin_notification_preferences.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if !adminNotificationPathMatches(r, admin) {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.forbidden"), http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		preferences, err := loadAdminNotificationPreferences(db, admin.ID)
		if err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		view := adminNotificationPreferencesPageView{AdminNotificationPageShell: AdminNotificationPageShell(newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.notifications.preferences.title")))}
		if err := loadAdminPreferences(db, admin, (*adminPageView)(&view.AdminNotificationPageShell)); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.CurrentPage = "notifications"
		view.Description = i18n.Translate(view.Language, "admin.notifications.preferences.description")
		fillAdminEmailPage((*adminPageView)(&view.AdminNotificationPageShell), cfg)
		view.NotificationEvents = readAdminNotificationPreferences(preferences.Notifications)
		if r.URL.Query().Get("notice") == "saved" {
			view.Notice = "admin.notifications.preferences.saved"
		}
		w.Header().Set("Cache-Control", "private, no-store")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminNotificationPreferencesWebAction saves notification preferences from a CSRF-protected form.
func AdminNotificationPreferencesWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if !adminNotificationPathMatches(r, admin) {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.forbidden"), http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.validation_failed"), http.StatusBadRequest)
			return
		}
		updates, err := adminNotificationFormUpdates(r)
		if err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.validation_failed"), http.StatusBadRequest)
			return
		}
		if err := saveAdminNotificationPreferenceUpdates(db, admin.ID, updates); err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusUnprocessableEntity)
			return
		}
		target := "/server/" + cfg.Server.AdminPath + "/" + admin.Username + "/notifications/preferences?notice=saved"
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
	}
}

// AdminNotificationPreferencesAPI reads or partially updates the authenticated admin's preferences.
func AdminNotificationPreferencesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if !adminNotificationPathMatches(r, admin) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "This administrator cannot access another administrator's preferences", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			preferences, err := loadAdminNotificationPreferences(db, admin.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read notification preferences", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": adminNotificationPreferenceMap(preferences.Notifications)})
		case http.MethodPatch:
			var patch struct {
				Notifications map[string]map[string]config.Bool `json:"notifications"`
			}
			if err := decodeIdentityRequest(w, r, &patch); err != nil || patch.Notifications == nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Notification preferences are invalid", nil)
				return
			}
			updates := make(map[string]map[string]bool, len(patch.Notifications))
			for channel, events := range patch.Notifications {
				updates[channel] = make(map[string]bool, len(events))
				for event, enabled := range events {
					updates[channel][event] = bool(enabled)
				}
			}
			preferences, err := updateAdminNotificationPreferences(db, admin.ID, updates)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Notification preference values are not allowed", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": preferences})
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

func adminNotificationPathMatches(r *http.Request, admin *model.ServerAdmin) bool {
	username := chi.URLParam(r, "username")
	return admin != nil && username != "" && username == admin.Username
}

func loadAdminNotificationPreferences(db *gorm.DB, adminID uint) (adminNotificationPreference, error) {
	if adminID == 0 {
		return adminNotificationPreference{}, gorm.ErrRecordNotFound
	}
	preferences := adminNotificationPreference{AdminID: adminID, Notifications: "{}"}
	err := db.FirstOrCreate(&preferences, adminNotificationPreference{AdminID: adminID}).Error
	return preferences, err
}

func adminNotificationPreferenceMap(raw string) map[string]map[string]bool {
	values := map[string]map[string]bool{"webui": {}, "email": {}}
	var stored map[string]map[string]bool
	if json.Unmarshal([]byte(raw), &stored) == nil {
		for channel, events := range stored {
			if channel != "webui" && channel != "email" {
				continue
			}
			values[channel] = make(map[string]bool, len(events))
			for event, enabled := range events {
				definition := adminNotificationEvent(event)
				if definition != nil && !definition.Required && (channel != "email" || definition.HasEmail) {
					values[channel][event] = enabled
				}
			}
		}
	}
	for _, event := range adminNotificationEvents {
		if event.Required {
			values["webui"][event.Key] = true
			values["email"][event.Key] = true
			continue
		}
		if _, ok := values["webui"][event.Key]; !ok {
			values["webui"][event.Key] = event.WebUIDefault
		}
		if event.HasEmail {
			if _, ok := values["email"][event.Key]; !ok {
				values["email"][event.Key] = event.EmailDefault
			}
		}
	}
	return values
}

func readAdminNotificationPreferences(raw string) []adminNotificationEventView {
	preferences := adminNotificationPreferenceMap(raw)
	result := make([]adminNotificationEventView, 0, len(adminNotificationEvents))
	for _, event := range adminNotificationEvents {
		result = append(result, adminNotificationEventView{Key: event.Key, Category: event.Category, WebUI: preferences["webui"][event.Key], Email: preferences["email"][event.Key], Required: event.Required, HasEmail: event.HasEmail})
	}
	return result
}

func mergeAdminNotificationPreferences(raw string, updates map[string]map[string]bool) (map[string]map[string]bool, error) {
	current := adminNotificationPreferenceMap(raw)
	allowed := map[string]map[string]bool{"webui": {}, "email": {}}
	definitions := make(map[string]adminNotificationEventDefinition, len(adminNotificationEvents))
	for _, event := range adminNotificationEvents {
		allowed["webui"][event.Key] = true
		if event.HasEmail {
			allowed["email"][event.Key] = true
		}
		definitions[event.Key] = event
	}
	for channel, events := range updates {
		if allowed[channel] == nil {
			return nil, errors.New("notification channel is not available")
		}
		for key, enabled := range events {
			if !allowed[channel][key] {
				return nil, errors.New("notification event is not available")
			}
			if definitions[key].Required {
				if !enabled {
					return nil, errors.New("required security notifications cannot be disabled")
				}
				delete(current["webui"], key)
				delete(current["email"], key)
				continue
			}
			current[channel][key] = enabled
		}
	}
	return current, nil
}

func updateAdminNotificationPreferences(db *gorm.DB, adminID uint, updates map[string]map[string]bool) (map[string]map[string]bool, error) {
	if adminID == 0 {
		return nil, errors.New("admin account is invalid")
	}
	var result map[string]map[string]bool
	err := db.Transaction(func(tx *gorm.DB) error {
		preferences, err := loadAdminNotificationPreferences(tx, adminID)
		if err != nil {
			return err
		}
		updated, err := mergeAdminNotificationPreferences(preferences.Notifications, updates)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(persistedAdminNotificationPreferenceMap(updated))
		if err != nil {
			return fmt.Errorf("encode notification preferences: %w", err)
		}
		if err := tx.Model(&adminNotificationPreference{}).Where("admin_id = ?", adminID).Update("notifications", string(encoded)).Error; err != nil {
			return err
		}
		result = updated
		return nil
	})
	return result, err
}

func persistedAdminNotificationPreferenceMap(values map[string]map[string]bool) map[string]map[string]bool {
	result := map[string]map[string]bool{"webui": {}, "email": {}}
	for channel, events := range values {
		if channel != "webui" && channel != "email" {
			continue
		}
		for key, enabled := range events {
			definition := adminNotificationEvent(key)
			if definition == nil || definition.Required || channel == "email" && !definition.HasEmail {
				continue
			}
			result[channel][key] = enabled
		}
	}
	return result
}

func adminNotificationEvent(key string) *adminNotificationEventDefinition {
	for i := range adminNotificationEvents {
		if adminNotificationEvents[i].Key == key {
			return &adminNotificationEvents[i]
		}
	}
	return nil
}

func saveAdminNotificationPreferenceUpdates(db *gorm.DB, adminID uint, updates map[string]map[string]bool) error {
	_, err := updateAdminNotificationPreferences(db, adminID, updates)
	return err
}

func adminNotificationFormUpdates(r *http.Request) (map[string]map[string]bool, error) {
	updates := map[string]map[string]bool{"webui": {}}
	emailVisible := r.FormValue("email_preferences_visible") == "1"
	if emailVisible {
		updates["email"] = map[string]bool{}
	}
	allowed := make(map[string]adminNotificationEventDefinition, len(adminNotificationEvents))
	for _, event := range adminNotificationEvents {
		allowed[event.Key] = event
	}
	for field := range r.Form {
		if field == "csrf_token" || field == "email_preferences_visible" && r.FormValue(field) == "1" {
			continue
		}
		parts := strings.SplitN(field, "_", 2)
		if len(parts) != 2 || parts[0] != "webui" && parts[0] != "email" {
			return nil, errors.New("unsupported notification preference field")
		}
		event, ok := allowed[parts[1]]
		if !ok || parts[0] == "email" && !event.HasEmail || event.Required {
			return nil, errors.New("unsupported notification preference field")
		}
	}
	for _, event := range adminNotificationEvents {
		if event.Required {
			continue
		}
		updates["webui"][event.Key] = r.FormValue("webui_"+event.Key) == "on"
		if event.HasEmail && r.FormValue("email_preferences_visible") == "1" {
			if updates["email"] == nil {
				updates["email"] = make(map[string]bool)
			}
			if emailVisible && event.HasEmail {
				updates["email"][event.Key] = r.FormValue("email_"+event.Key) == "on"
			}
		}
	}
	return updates, nil
}
