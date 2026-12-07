package handler

import (
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

type profileOptions struct {
	Value string
	Label string
}

type userProfilePageView struct {
	ApplicationName string
	CSRF            string
	Theme           string
	NextTheme       string
	Language        string
	Dir             string
	Username        string
	Email           string
	DisplayName     string
	AvatarType      string
	AvatarURL       string
	Bio             string
	Location        string
	Website         string
	Visibility      string
	ShowEmail       bool
	ShowActivity    bool
	ShowOrgs        bool
	Searchable      bool
	OrgVisibility   bool
	Timezone        string
	Timezones       []profileOptions
	Notice          string
	Error           string
}

type userSettingsPageView struct {
	userProfilePageView
	FontSize                    string
	ReduceMotion                bool
	DateFormat                  string
	TimeFormat                  string
	EmailNotificationsAvailable bool
	NotificationEvents          []notificationEventView
}

type notificationEventView struct {
	Key      string
	Label    string
	WebUI    bool
	Email    bool
	Required bool
	HasEmail bool
}

type settingsFormRequestError struct{ err error }

func (e settingsFormRequestError) Error() string { return e.err.Error() }
func (e settingsFormRequestError) Unwrap() error { return e.err }

type userProfileResponse struct {
	ID          uint      `json:"id"`
	Username    string    `json:"username"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Avatar      any       `json:"avatar"`
	AvatarType  string    `json:"avatar_type"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	Bio         string    `json:"bio"`
	Location    string    `json:"location"`
	Website     string    `json:"website"`
	Visibility  string    `json:"visibility"`
	Timezone    string    `json:"timezone"`
	Verified    bool      `json:"verified"`
	CreatedAt   time.Time `json:"created_at"`
}

type profileMutation struct {
	DisplayName *string `json:"display_name"`
	AvatarType  *string `json:"avatar_type"`
	Bio         *string `json:"bio"`
	Location    *string `json:"location"`
	Website     *string `json:"website"`
	Visibility  *string `json:"visibility"`
	Timezone    *string `json:"timezone"`
}

type settingsMutation struct {
	Privacy struct {
		Visibility    *string      `json:"visibility"`
		OrgVisibility *config.Bool `json:"org_visibility"`
		ShowEmail     *config.Bool `json:"show_email"`
		ShowActivity  *config.Bool `json:"show_activity"`
		ShowOrgs      *config.Bool `json:"show_orgs"`
		Searchable    *config.Bool `json:"searchable"`
	} `json:"privacy"`
	Appearance struct {
		Theme        *string      `json:"theme"`
		FontSize     *string      `json:"font_size"`
		ReduceMotion *config.Bool `json:"reduce_motion"`
		DateFormat   *string      `json:"date_format"`
		TimeFormat   *string      `json:"time_format"`
	} `json:"appearance"`
	Notifications map[string]map[string]config.Bool `json:"notifications"`
}

type accountSettingsMutation struct {
	DisplayName *string         `json:"display_name"`
	Bio         *string         `json:"bio"`
	Location    *string         `json:"location"`
	Website     *string         `json:"website"`
	Timezone    json.RawMessage `json:"timezone"`
}

type accountSettingsResponse struct {
	DisplayName string  `json:"display_name"`
	Bio         string  `json:"bio"`
	Location    string  `json:"location"`
	Website     string  `json:"website"`
	Timezone    *string `json:"timezone"`
}

type userPrivacySettingsMutation struct {
	Visibility    *string      `json:"visibility"`
	OrgVisibility *config.Bool `json:"org_visibility"`
	ShowEmail     *config.Bool `json:"show_email"`
	ShowActivity  *config.Bool `json:"show_activity"`
	ShowOrgs      *config.Bool `json:"show_orgs"`
	Searchable    *config.Bool `json:"searchable"`
}

type userAppearanceSettingsMutation struct {
	Theme        *string      `json:"theme"`
	FontSize     *string      `json:"font_size"`
	ReduceMotion *config.Bool `json:"reduce_motion"`
	DateFormat   *string      `json:"date_format"`
	TimeFormat   *string      `json:"time_format"`
}

type userPrivacySettingsResponse struct {
	Visibility    string `json:"visibility"`
	OrgVisibility bool   `json:"org_visibility"`
	ShowEmail     bool   `json:"show_email"`
	ShowActivity  bool   `json:"show_activity"`
	ShowOrgs      bool   `json:"show_orgs"`
	Searchable    bool   `json:"searchable"`
}

type userAppearanceSettingsResponse struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

var userNotificationEvents = []notificationEventView{
	{Key: "password_changed", Label: "Password changed", Required: true, HasEmail: true},
	{Key: "two_factor_changed", Label: "Two-factor authentication changed", Required: true, HasEmail: true},
	{Key: "login_alert", Label: "Login from a new IP or device", Required: true, HasEmail: true},
	{Key: "recovery_key_used", Label: "Recovery key used", Required: true, HasEmail: true},
	{Key: "recovery_keys_low", Label: "Recovery keys running low", Required: true, HasEmail: true},
	{Key: "api_token_created", Label: "API token created"},
	{Key: "api_token_revoked", Label: "API token revoked"},
	{Key: "profile_updated", Label: "Profile updated"},
	{Key: "support_ticket_updates", Label: "Support ticket updates", HasEmail: true},
	{Key: "support_chat_transcripts", Label: "Support chat transcripts", HasEmail: true},
	{Key: "support_sla_warnings", Label: "Support SLA warnings", HasEmail: true},
}

// UserProfilePage serves the signed-in account profile and its no-JavaScript
// update form.
func UserProfilePage(cfg *config.Config, db *gorm.DB, assets fs.FS, stores ...storage.Storage) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "user_profile.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if parseErr != nil {
			http.Error(w, "Account page unavailable", http.StatusInternalServerError)
			return
		}
		current, preference, err := loadProfileState(db, user.ID)
		if err != nil {
			http.Error(w, "Account data unavailable", http.StatusInternalServerError)
			return
		}
		view := makeProfilePageView(cfg, r, current, preference)
		if r.Method == http.MethodPost {
			if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
				r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
				if err := r.ParseMultipartForm(maxAvatarBytes + (1 << 20)); err != nil {
					view.Error = "user_account.messages.profile_invalid"
				} else if err := saveProfile(db, current, profileMutationFromForm(r)); err != nil {
					view.Error = accountPageErrorKey(err, "user_account.messages.profile_save")
				} else if r.FormValue("avatar_action") == "gravatar" {
					if err := resetUserAvatar(db, firstStorage(stores), &current); err != nil {
						view.Error = "user_account.messages.avatar_reset"
					} else {
						http.Redirect(w, r, pagePath(r, cfg, "/users?notice=updated"), http.StatusSeeOther)
						return
					}
				} else if file, _, err := r.FormFile("avatar"); err == nil {
					data, readErr := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
					_ = file.Close()
					if readErr != nil || len(data) > maxAvatarBytes {
						view.Error = "user_account.messages.avatar_size"
					} else if err := saveUserAvatar(db, firstStorage(stores), current.ID, data); err != nil {
						view.Error = "user_account.messages.avatar_save"
					} else {
						http.Redirect(w, r, pagePath(r, cfg, "/users?notice=updated"), http.StatusSeeOther)
						return
					}
				} else {
					http.Redirect(w, r, pagePath(r, cfg, "/users?notice=updated"), http.StatusSeeOther)
					return
				}
			} else if err := saveProfile(db, current, profileMutationFromForm(r)); err != nil {
				view.Error = accountPageErrorKey(err, "user_account.messages.profile_save")
			} else {
				http.Redirect(w, r, pagePath(r, cfg, "/users?notice=updated"), http.StatusSeeOther)
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = "user_account.messages.profile_updated"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, accountPageTranslate(view.Language, "user_account.profile.title"), accountPageTranslate(view.Language, "user_account.profile.description"))); err != nil {
			http.Error(w, "Account page unavailable", http.StatusInternalServerError)
		}
	}
}

// CurrentUserProfile returns the current user's private profile fields only.
func CurrentUserProfile(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		current, _, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, profileResponse(current, r))
	}
}

// PatchCurrentUserProfile updates only the authenticated user's editable
// profile fields.
func PatchCurrentUserProfile(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		current, _, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account", nil)
			return
		}
		mutation, err := decodeProfileMutation(w, r)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Profile fields are invalid", nil)
			return
		}
		if err := saveProfile(db, current, mutation); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		updated, _, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated account", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, profileResponse(updated, r))
	}
}

// UserSettingsPage serves account and appearance settings through a standard
// CSRF-protected form.
func UserSettingsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	pages := make(map[string]*template.Template)
	parseErrors := make(map[string]error)
	for section, name := range map[string]string{
		"account": "user_settings.tmpl", "privacy": "user_settings_privacy.tmpl",
		"appearance": "user_settings_appearance.tmpl", "notifications": "user_settings_notifications.tmpl",
	} {
		pages[section], parseErrors[section] = parsePublicShellPage(assets, name)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		current, preference, err := loadProfileState(db, user.ID)
		if err != nil {
			http.Error(w, "Account settings unavailable", http.StatusInternalServerError)
			return
		}
		section := strings.TrimPrefix(r.URL.Path, "/users/settings")
		section = strings.Trim(section, "/")
		if section == "" {
			section = "account"
		}
		if section != "account" && section != "privacy" && section != "appearance" && section != "notifications" {
			http.NotFound(w, r)
			return
		}
		if parseErrors[section] != nil {
			http.Error(w, "Account settings unavailable", http.StatusInternalServerError)
			return
		}
		view := userSettingsPageView{userProfilePageView: makeProfilePageView(cfg, r, current, preference), FontSize: preference.FontSize, ReduceMotion: preference.ReduceMotion, DateFormat: preference.DateFormat, TimeFormat: preference.TimeFormat, EmailNotificationsAvailable: cfg.SMTP.Enabled}
		view.ShowEmail, view.ShowActivity, view.ShowOrgs, view.Searchable, view.OrgVisibility = preference.ShowEmail, preference.ShowActivity, preference.ShowOrgs, preference.Searchable, current.OrgVisibility
		view.NotificationEvents = readUserNotificationPreferences(preference.Notifications)
		if r.Method == http.MethodPost {
			var err error
			if section == "account" {
				var mutation accountSettingsMutation
				mutation, err = decodeAccountSettingsForm(r)
				if err == nil {
					err = saveAccountSettings(db, current, mutation)
				}
			} else {
				var settings settingsMutation
				settings, err = decodeSettingsForm(r, section, cfg.SMTP.Enabled)
				if err == nil {
					err = saveSettings(db, current, preference, settings)
				}
			}
			if err != nil {
				view.Error = accountPageErrorKey(err, "user_account.messages.settings_save")
				var booleanErr booleanRequestError
				var requestErr settingsFormRequestError
				if errors.As(err, &booleanErr) || errors.As(err, &requestErr) {
					w.WriteHeader(http.StatusBadRequest)
				} else {
					w.WriteHeader(http.StatusUnprocessableEntity)
				}
			} else {
				location := "/users/settings"
				if section != "account" {
					location += "/" + section
				}
				http.Redirect(w, r, pagePath(r, cfg, location+"?notice=updated"), http.StatusSeeOther)
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = "user_account.messages.settings_updated"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		titles := map[string][2]string{
			"account":       {"user_account.settings.title", "user_account.settings.description"},
			"privacy":       {"user_account.privacy.title", "user_account.privacy.description"},
			"appearance":    {"user_account.appearance.title", "user_account.appearance.description"},
			"notifications": {"user_account.notifications.title", "user_account.notifications.description"},
		}
		metadata := titles[section]
		data := publicShellTemplateData(view, cfg, r, accountPageTranslate(view.Language, metadata[0]), accountPageTranslate(view.Language, metadata[1]))
		if err := executePageTemplate(w, pages[section], data); err != nil {
			http.Error(w, "Account settings unavailable", http.StatusInternalServerError)
		}
	}
}

func accountPageTranslate(language, key string) string {
	return i18n.Translate(language, key)
}

func accountPageErrorKey(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	if _, ok := err.(booleanRequestError); ok {
		return "user_account.messages.boolean_invalid"
	}
	keys := map[string]string{
		"use the avatar endpoint to upload or reset an avatar":            "user_account.messages.avatar_action_invalid",
		"display name, biography, or location exceeds its maximum length": "user_account.messages.profile_too_long",
		"website must be an absolute HTTP or HTTPS URL":                   "user_account.messages.website_invalid",
		"profile visibility must be public or private":                    "user_account.messages.visibility_invalid",
		"timezone must be a valid IANA timezone":                          "user_account.messages.timezone_invalid",
		"language is not available":                                       "user_account.messages.language_unavailable",
		"account is invalid":                                              "user_account.messages.account_invalid",
		"theme must be dark, light, or auto":                              "user_account.messages.theme_invalid",
		"font size must be small, medium, or large":                       "user_account.messages.font_size_invalid",
		"date format is invalid":                                          "user_account.messages.date_format_invalid",
		"time format must be auto, 12h, or 24h":                           "user_account.messages.time_format_invalid",
	}
	if key, ok := keys[err.Error()]; ok {
		return key
	}
	return fallback
}

// UserSettingsAPI reads or partially updates the current user's account settings.
func UserSettingsAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		current, _, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account settings", nil)
			return
		}
		if r.Method == http.MethodGet {
			writeSuccess(w, r, http.StatusOK, accountSettings(current))
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		var mutation accountSettingsMutation
		if decodeIdentityRequest(w, r, &mutation) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Account settings are invalid", nil)
			return
		}
		if err := saveAccountSettings(db, current, mutation); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		current, _, err = loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated settings", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, accountSettings(current))
	}
}

// UserSettingsResourceAPI exposes one flat privacy or appearance settings resource.
func UserSettingsResourceAPI(db *gorm.DB, resource string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if resource != "privacy" && resource != "appearance" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		current, preference, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read settings", nil)
			return
		}
		if resource == "privacy" {
			if r.Method == http.MethodPatch {
				var mutation userPrivacySettingsMutation
				if decodeIdentityRequest(w, r, &mutation) != nil {
					writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Privacy settings are invalid", nil)
					return
				}
				settings := settingsMutation{}
				settings.Privacy.Visibility = mutation.Visibility
				settings.Privacy.OrgVisibility = mutation.OrgVisibility
				settings.Privacy.ShowEmail = mutation.ShowEmail
				settings.Privacy.ShowActivity = mutation.ShowActivity
				settings.Privacy.ShowOrgs = mutation.ShowOrgs
				settings.Privacy.Searchable = mutation.Searchable
				if err := saveSettings(db, current, preference, settings); err != nil {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
					return
				}
				current, preference, err = loadProfileState(db, user.ID)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated settings", nil)
					return
				}
			}
			writeSuccess(w, r, http.StatusOK, userPrivacySettingsResponse{Visibility: current.Visibility, OrgVisibility: current.OrgVisibility, ShowEmail: preference.ShowEmail, ShowActivity: preference.ShowActivity, ShowOrgs: preference.ShowOrgs, Searchable: preference.Searchable})
			return
		}
		if r.Method == http.MethodPatch {
			var mutation userAppearanceSettingsMutation
			if decodeIdentityRequest(w, r, &mutation) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Appearance settings are invalid", nil)
				return
			}
			settings := settingsMutation{}
			settings.Appearance.Theme = mutation.Theme
			settings.Appearance.FontSize = mutation.FontSize
			settings.Appearance.ReduceMotion = mutation.ReduceMotion
			settings.Appearance.DateFormat = mutation.DateFormat
			settings.Appearance.TimeFormat = mutation.TimeFormat
			if err := saveSettings(db, current, preference, settings); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			_, preference, err = loadProfileState(db, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated settings", nil)
				return
			}
		}
		writeSuccess(w, r, http.StatusOK, userAppearanceSettingsResponse{Theme: preference.Theme, FontSize: preference.FontSize, ReduceMotion: preference.ReduceMotion, DateFormat: preference.DateFormat, TimeFormat: preference.TimeFormat})
	}
}

func accountSettings(user model.User) accountSettingsResponse {
	result := accountSettingsResponse{
		DisplayName: user.DisplayName, Bio: user.Bio, Location: user.Location,
		Website: user.Website,
	}
	if timezone := strings.TrimSpace(user.Timezone); timezone != "" {
		result.Timezone = &timezone
	}
	return result
}

func decodeAccountSettingsForm(r *http.Request) (accountSettingsMutation, error) {
	if err := r.ParseForm(); err != nil {
		return accountSettingsMutation{}, settingsFormRequestError{err: err}
	}
	allowed := map[string]bool{"csrf_token": true, "display_name": true, "bio": true, "location": true, "website": true, "timezone": true}
	for key := range r.Form {
		if !allowed[key] {
			return accountSettingsMutation{}, settingsFormRequestError{err: fmt.Errorf("unknown account setting %q", key)}
		}
	}
	value := func(key string) *string {
		text := r.FormValue(key)
		return &text
	}
	mutation := accountSettingsMutation{DisplayName: value("display_name"), Bio: value("bio"), Location: value("location"), Website: value("website")}
	timezone := r.FormValue("timezone")
	encoded, _ := json.Marshal(timezone)
	mutation.Timezone = encoded
	return mutation, nil
}

func saveAccountSettings(db *gorm.DB, user model.User, mutation accountSettingsMutation) error {
	values := map[string]any{
		"display_name": user.DisplayName, "bio": user.Bio, "location": user.Location,
		"website": user.Website, "timezone": nil,
	}
	if strings.TrimSpace(user.Timezone) != "" {
		values["timezone"] = user.Timezone
	}
	for key, value := range map[string]*string{"display_name": mutation.DisplayName, "bio": mutation.Bio, "location": mutation.Location, "website": mutation.Website} {
		if value != nil {
			values[key] = strings.TrimSpace(*value)
		}
	}
	if len([]rune(fmt.Sprint(values["display_name"]))) > 100 || len([]rune(fmt.Sprint(values["bio"]))) > 500 || len([]rune(fmt.Sprint(values["location"]))) > 120 {
		return errors.New("display name, biography, or location exceeds its maximum length")
	}
	if website := fmt.Sprint(values["website"]); website != "" {
		parsed, err := validateProfileURL(website)
		if err != nil || parsed.Scheme != "https" {
			return errors.New("website must be an absolute HTTPS URL or empty")
		}
	}
	if mutation.Timezone != nil {
		var timezone *string
		if string(mutation.Timezone) != "null" {
			var value string
			if err := json.Unmarshal(mutation.Timezone, &value); err != nil {
				return errors.New("timezone must be an IANA name or null")
			}
			value = strings.TrimSpace(value)
			if value != "" && value != "Auto-detect" {
				if _, err := time.LoadLocation(value); err != nil {
					return errors.New("timezone must be a valid IANA timezone or Auto-detect")
				}
				timezone = &value
			}
		}
		values["timezone"] = timezone
	}
	if user.ID == 0 {
		return errors.New("account is invalid")
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&model.User{}).Where("id = ?", user.ID).Updates(values).Error; err != nil {
			return err
		}
		return nil
	})
}

// UserNotificationPreferencesAPI reads or partially updates the authenticated
// user's notification event preferences without exposing other account settings.
func UserNotificationPreferencesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		current, preference, err := loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read notification preferences", nil)
			return
		}
		if r.Method == http.MethodGet {
			writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": userNotificationPreferenceMap(preference.Notifications)})
			return
		}
		var request struct {
			Notifications map[string]map[string]config.Bool `json:"notifications"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.Notifications == nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Notification preferences are invalid", nil)
			return
		}
		mutation := settingsMutation{Notifications: request.Notifications}
		if err := saveSettings(db, current, preference, mutation); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		_, preference, err = loadProfileState(db, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated notification preferences", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": userNotificationPreferenceMap(preference.Notifications)})
	}
}

func loadProfileState(db *gorm.DB, userID uint) (model.User, model.UserPreference, error) {
	var user model.User
	if err := db.First(&user, userID).Error; err != nil {
		return user, model.UserPreference{}, err
	}
	preference, err := model.GetOrCreateUserPreference(db, &user)
	return user, preference, err
}

func makeProfilePageView(cfg *config.Config, r *http.Request, user model.User, preference model.UserPreference) userProfilePageView {
	language := accountLanguage(cfg, r)
	view := userProfilePageView{ApplicationName: cfg.Application.Name, CSRF: middleware.CSRFTokenFromContext(r), Theme: preference.Theme, Language: language, Dir: languageDirection(language), Username: user.Username, Email: user.Email, DisplayName: user.DisplayName, AvatarType: user.AvatarType, AvatarURL: user.AvatarURL, Bio: user.Bio, Location: user.Location, Website: user.Website, Visibility: user.Visibility, Timezone: user.Timezone}
	view.NextTheme = nextPublicTheme(view.Theme)
	if user.AvatarType == "gravatar" {
		view.AvatarURL = gravatarURL(user.Email, 128, r)
	}
	view.Timezones = timezoneOptions()
	return view
}

func profileResponse(user model.User, r *http.Request) userProfileResponse {
	if user.AvatarType == "upload" {
		urls := map[string]string{}
		for _, size := range []string{"256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/user_%d_%s.png", user.ID, size)
		}
		urls["original"] = fmt.Sprintf("/uploads/avatars/user_%d_original.png", user.ID)
		avatar := map[string]any{"type": "upload", "urls": urls}
		return userProfileResponse{ID: user.ID, Username: user.Username, Email: user.Email, DisplayName: user.DisplayName, Avatar: avatar, AvatarType: user.AvatarType, AvatarURL: user.AvatarURL, Bio: user.Bio, Location: user.Location, Website: user.Website, Visibility: user.Visibility, Timezone: user.Timezone, Verified: user.EmailVerified, CreatedAt: user.CreatedAt}
	}
	avatar := map[string]any{"type": user.AvatarType, "urls": map[string]string{}}
	if user.AvatarType == "gravatar" {
		email := strings.ToLower(strings.TrimSpace(user.Email))
		hash := fmt.Sprintf("%x", md5.Sum([]byte(email)))
		urls := map[string]string{}
		for _, size := range []string{"256", "128", "64", "32"} {
			urls[size] = gravatarURLForHash(hash, size, r)
		}
		avatar["urls"] = urls
	} else if user.AvatarURL != "" {
		avatar["url"] = user.AvatarURL
	}
	return userProfileResponse{ID: user.ID, Username: user.Username, Email: user.Email, DisplayName: user.DisplayName, Avatar: avatar, AvatarType: user.AvatarType, AvatarURL: user.AvatarURL, Bio: user.Bio, Location: user.Location, Website: user.Website, Visibility: user.Visibility, Timezone: user.Timezone, Verified: user.EmailVerified, CreatedAt: user.CreatedAt}
}

func gravatarURL(email string, size int, r *http.Request) string {
	hash := fmt.Sprintf("%x", md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email)))))
	return gravatarURLForHash(hash, strconv.Itoa(size), r)
}

func gravatarURLForHash(hash, size string, r *http.Request) string {
	if isTorRequest(r) {
		return "/static/img/default-avatar.svg"
	}
	return "https://www.gravatar.com/avatar/" + hash + "?s=" + size + "&d=identicon"
}

func isTorRequest(r *http.Request) bool {
	if r == nil || r.Host == "" {
		return false
	}
	host := r.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.HasSuffix(strings.ToLower(host), ".onion")
}

func firstStorage(stores []storage.Storage) storage.Storage {
	if len(stores) == 0 {
		return nil
	}
	return stores[0]
}

func decodeProfileMutation(w http.ResponseWriter, r *http.Request) (profileMutation, error) {
	var mutation profileMutation
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return mutation, decodeIdentityRequest(w, r, &mutation)
	}
	if err := r.ParseForm(); err != nil {
		return mutation, err
	}
	mutation = profileMutationFromForm(r)
	return mutation, nil
}

func profileMutationFromForm(r *http.Request) profileMutation {
	value := func(key string) *string {
		text := r.FormValue(key)
		return &text
	}
	return profileMutation{DisplayName: value("display_name"), Bio: value("bio"), Location: value("location"), Website: value("website"), Visibility: value("visibility"), Timezone: value("timezone")}
}

func saveProfile(db *gorm.DB, user model.User, mutation profileMutation) error {
	if mutation.AvatarType != nil && strings.TrimSpace(*mutation.AvatarType) != user.AvatarType {
		return errors.New("use the avatar endpoint to upload or reset an avatar")
	}
	values := map[string]any{"display_name": user.DisplayName, "bio": user.Bio, "location": user.Location, "website": user.Website, "visibility": user.Visibility, "timezone": user.Timezone}
	for key, value := range map[string]*string{"display_name": mutation.DisplayName, "bio": mutation.Bio, "location": mutation.Location, "website": mutation.Website, "visibility": mutation.Visibility, "timezone": mutation.Timezone} {
		if value != nil {
			values[key] = strings.TrimSpace(*value)
		}
	}
	profileValues := make(map[string]string, len(values))
	for key, value := range values {
		profileValues[key] = value.(string)
	}
	if err := validateProfileValues(user.ID, profileValues); err != nil {
		return err
	}
	return db.Model(&model.User{}).Where("id = ?", user.ID).Updates(values).Error
}

func validateProfileValues(userID uint, values map[string]string) error {
	if len([]rune(values["display_name"])) > 100 || len([]rune(values["bio"])) > 500 || len([]rune(values["location"])) > 120 {
		return errors.New("display name, biography, or location exceeds its maximum length")
	}
	if values["website"] != "" {
		if _, err := validateProfileURL(values["website"]); err != nil {
			return errors.New("website must be an absolute HTTP or HTTPS URL")
		}
	}
	if values["visibility"] != model.VisibilityPublic && values["visibility"] != model.VisibilityPrivate {
		return errors.New("profile visibility must be public or private")
	}
	if _, err := time.LoadLocation(values["timezone"]); err != nil {
		return errors.New("timezone must be a valid IANA timezone")
	}
	if userID == 0 {
		return errors.New("account is invalid")
	}
	return nil
}

func validateProfileURL(value string) (*url.URL, error) {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" && len(parsed.RawQuery) > 1024 || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("invalid URL")
	}
	return parsed, nil
}

func timezoneOptions() []profileOptions {
	values := []string{"UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Paris", "Europe/Berlin", "Asia/Kolkata", "Asia/Tokyo", "Australia/Sydney"}
	options := make([]profileOptions, 0, len(values))
	for _, value := range values {
		options = append(options, profileOptions{Value: value, Label: value})
	}
	return options
}

func userNotificationPreferenceMap(raw string) map[string]map[string]bool {
	values := storedUserNotificationPreferenceMap(raw)
	if values["webui"] == nil {
		values["webui"] = map[string]bool{}
	}
	if values["email"] == nil {
		values["email"] = map[string]bool{}
	}
	for _, event := range userNotificationEvents {
		if event.Required {
			values["webui"][event.Key] = true
			values["email"][event.Key] = true
			continue
		}
		if _, exists := values["webui"][event.Key]; !exists {
			values["webui"][event.Key] = true
		}
		if event.HasEmail {
			if _, exists := values["email"][event.Key]; !exists {
				values["email"][event.Key] = false
			}
		}
	}
	return values
}

func storedUserNotificationPreferenceMap(raw string) map[string]map[string]bool {
	values := map[string]map[string]bool{"webui": {}, "email": {}}
	var stored map[string]map[string]config.Bool
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored == nil {
		return values
	}
	if stored["webui"] == nil {
		stored["webui"] = map[string]config.Bool{}
	}
	if stored["email"] == nil {
		stored["email"] = map[string]config.Bool{}
	}
	for channel, events := range stored {
		if channel != "webui" && channel != "email" {
			continue
		}
		for eventKey, enabled := range events {
			definition := notificationEventDefinition(eventKey)
			if definition.Key == "" || definition.Required || channel == "email" && !definition.HasEmail {
				continue
			}
			values[channel][eventKey] = bool(enabled)
		}
	}
	return values
}

func readUserNotificationPreferences(raw string) []notificationEventView {
	preferences := userNotificationPreferenceMap(raw)
	events := make([]notificationEventView, 0, len(userNotificationEvents))
	for _, event := range userNotificationEvents {
		event.WebUI = preferences["webui"][event.Key]
		event.Email = preferences["email"][event.Key]
		events = append(events, event)
	}
	return events
}

func updateUserNotificationPreferences(raw string, updates map[string]map[string]bool) (map[string]map[string]bool, error) {
	current := storedUserNotificationPreferenceMap(raw)
	allowed := map[string]map[string]bool{"webui": {}, "email": {}}
	for _, event := range userNotificationEvents {
		allowed["webui"][event.Key] = true
		if event.HasEmail {
			allowed["email"][event.Key] = true
		}
	}
	for channel, events := range updates {
		if allowed[channel] == nil {
			return nil, errors.New("notification channel is unavailable")
		}
		for event, enabled := range events {
			if !allowed[channel][event] {
				return nil, errors.New("notification event is unavailable")
			}
			definition := notificationEventDefinition(event)
			if definition.Required {
				if !enabled {
					return nil, errors.New("required security notifications cannot be disabled")
				}
				delete(current["webui"], event)
				delete(current["email"], event)
				continue
			}
			current[channel][event] = enabled
		}
	}
	return current, nil
}

func notificationEventDefinition(key string) notificationEventView {
	for _, event := range userNotificationEvents {
		if event.Key == key {
			return event
		}
	}
	return notificationEventView{}
}

func decodeSettingsForm(r *http.Request, section string, emailAvailable bool) (settingsMutation, error) {
	if err := r.ParseForm(); err != nil {
		return settingsMutation{}, settingsFormRequestError{err: err}
	}
	allowed := map[string]bool{"csrf_token": true}
	switch section {
	case "privacy":
		for _, key := range []string{"visibility", "org_visibility", "show_email", "show_activity", "show_orgs", "searchable"} {
			allowed[key] = true
		}
	case "appearance":
		for _, key := range []string{"theme", "font_size", "reduce_motion", "date_format", "time_format"} {
			allowed[key] = true
		}
	case "notifications":
		for _, event := range userNotificationEvents {
			if event.Required {
				continue
			}
			allowed["webui_"+event.Key] = true
			if emailAvailable && event.HasEmail {
				allowed["email_"+event.Key] = true
			}
		}
	default:
		return settingsMutation{}, fmt.Errorf("settings section is invalid")
	}
	for key := range r.Form {
		if !allowed[key] {
			return settingsMutation{}, settingsFormRequestError{err: fmt.Errorf("unknown settings field %q", key)}
		}
	}
	mutation := settingsMutation{}
	setString := func(target **string, key string) {
		if _, exists := r.Form[key]; exists {
			value := r.FormValue(key)
			*target = &value
		}
	}
	if section == "privacy" {
		setString(&mutation.Privacy.Visibility, "visibility")
	}
	setBool := func(target **config.Bool, key string) error {
		if _, exists := r.Form[key]; exists {
			value := false
			for _, item := range r.Form[key] {
				parsed, err := config.ParseBool(item, false)
				if err != nil {
					return booleanRequestError{field: key, err: err}
				}
				value = value || parsed
			}
			parsed := config.Bool(value)
			*target = &parsed
		}
		return nil
	}
	for _, field := range []struct {
		key    string
		target **config.Bool
	}{{"org_visibility", &mutation.Privacy.OrgVisibility}, {"show_email", &mutation.Privacy.ShowEmail}, {"show_activity", &mutation.Privacy.ShowActivity}, {"show_orgs", &mutation.Privacy.ShowOrgs}, {"searchable", &mutation.Privacy.Searchable}} {
		if section == "privacy" {
			if err := setBool(field.target, field.key); err != nil {
				return settingsMutation{}, err
			}
		}
	}
	if section == "appearance" {
		setString(&mutation.Appearance.Theme, "theme")
		setString(&mutation.Appearance.FontSize, "font_size")
		setString(&mutation.Appearance.DateFormat, "date_format")
		setString(&mutation.Appearance.TimeFormat, "time_format")
		if err := setBool(&mutation.Appearance.ReduceMotion, "reduce_motion"); err != nil {
			return settingsMutation{}, err
		}
	}
	if section == "notifications" {
		mutation.Notifications = map[string]map[string]config.Bool{"webui": {}}
		if emailAvailable {
			mutation.Notifications["email"] = map[string]config.Bool{}
		}
		for _, event := range userNotificationEvents {
			if event.Required {
				continue
			}
			webui, err := parseFormBool(r, "webui_"+event.Key, false)
			if err != nil {
				return settingsMutation{}, err
			}
			mutation.Notifications["webui"][event.Key] = config.Bool(webui)
			if emailAvailable && event.HasEmail {
				email, err := parseFormBool(r, "email_"+event.Key, false)
				if err != nil {
					return settingsMutation{}, err
				}
				mutation.Notifications["email"][event.Key] = config.Bool(email)
			}
		}
	}
	return mutation, nil
}

func saveSettings(db *gorm.DB, user model.User, preference model.UserPreference, mutation settingsMutation) error {
	profile := profileMutation{Visibility: mutation.Privacy.Visibility}
	updates := map[string]any{}
	if mutation.Privacy.OrgVisibility != nil {
		updates["org_visibility"] = bool(*mutation.Privacy.OrgVisibility)
	}
	preferenceUpdates := map[string]any{}
	for key, value := range map[string]*config.Bool{"show_email": mutation.Privacy.ShowEmail, "show_activity": mutation.Privacy.ShowActivity, "show_orgs": mutation.Privacy.ShowOrgs, "searchable": mutation.Privacy.Searchable} {
		if value != nil {
			preferenceUpdates[key] = bool(*value)
		}
	}
	var notificationJSON string
	if mutation.Notifications != nil {
		notifications := make(map[string]map[string]bool, len(mutation.Notifications))
		for channel, events := range mutation.Notifications {
			notifications[channel] = make(map[string]bool, len(events))
			for event, enabled := range events {
				notifications[channel][event] = bool(enabled)
			}
		}
		updated, err := updateUserNotificationPreferences(preference.Notifications, notifications)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		notificationJSON = string(raw)
		preferenceUpdates["notifications"] = notificationJSON
	}
	if mutation.Appearance.Theme != nil {
		value := strings.TrimSpace(*mutation.Appearance.Theme)
		if value != "dark" && value != "light" && value != "auto" {
			return errors.New("theme must be dark, light, or auto")
		}
		updates["theme"] = value
		preferenceUpdates["theme"] = value
	}
	if mutation.Appearance.FontSize != nil {
		value := strings.TrimSpace(*mutation.Appearance.FontSize)
		if value != "small" && value != "medium" && value != "large" {
			return errors.New("font size must be small, medium, or large")
		}
		preferenceUpdates["font_size"] = value
	}
	if mutation.Appearance.ReduceMotion != nil {
		preferenceUpdates["reduce_motion"] = bool(*mutation.Appearance.ReduceMotion)
	}
	if mutation.Appearance.DateFormat != nil {
		value := strings.TrimSpace(*mutation.Appearance.DateFormat)
		if value != "auto" && value != "YYYY-MM-DD" && value != "MM/DD/YYYY" && value != "DD/MM/YYYY" {
			return errors.New("date format is invalid")
		}
		preferenceUpdates["date_format"] = value
	}
	if mutation.Appearance.TimeFormat != nil {
		value := strings.TrimSpace(*mutation.Appearance.TimeFormat)
		if value != "auto" && value != "12h" && value != "24h" {
			return errors.New("time format must be auto, 12h, or 24h")
		}
		preferenceUpdates["time_format"] = value
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := saveProfile(tx, user, profile); err != nil {
			return err
		}
		if mutation.Appearance.Theme != nil {
			if err := tx.Model(&model.User{}).Where("id = ?", user.ID).Update("theme", strings.TrimSpace(*mutation.Appearance.Theme)).Error; err != nil {
				return err
			}
		}
		if len(preferenceUpdates) > 0 {
			if err := tx.Model(&model.UserPreference{}).Where("id = ? AND user_id = ?", preference.ID, user.ID).Updates(preferenceUpdates).Error; err != nil {
				return err
			}
		}
		if len(updates) == 0 {
			return nil
		}
		return tx.Model(&model.User{}).Where("id = ?", user.ID).Updates(updates).Error
	})
}
