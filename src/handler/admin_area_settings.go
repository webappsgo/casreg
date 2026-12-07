package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

const maxBrandingImageBytes = 256 * 1024

var adminAccentColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
var adminPolicyVersion = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
var stableUpdateVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var betaUpdateVersion = regexp.MustCompile(`^[0-9]{14}-beta$`)
var develUpdateVersion = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

func configuredTheme(theme string) string {
	switch strings.ToLower(strings.TrimSpace(theme)) {
	case "dark", "light", "auto":
		return strings.ToLower(strings.TrimSpace(theme))
	default:
		return "dark"
	}
}

func configuredUpdateBranch(branch string) string {
	switch branch {
	case "beta", "devel":
		return branch
	default:
		return "stable"
	}
}

// AdminAreaSettingsWebAction persists branding or privacy settings from a browser form.
func AdminAreaSettingsWebAction(cfg *config.Config, section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				http.Error(w, "Settings form is invalid", http.StatusBadRequest)
				return
			}
			if r.MultipartForm != nil {
				defer func() {
					if err := r.MultipartForm.RemoveAll(); err != nil {
						logrus.WithError(err).Warn("Unable to remove temporary settings upload files")
					}
				}()
			}
		} else if err := r.ParseForm(); err != nil {
			http.Error(w, "Settings form is invalid", http.StatusBadRequest)
			return
		}
		if err := validateFormFields(r, section); err != nil {
			http.Error(w, "Settings form contains an unsupported field", http.StatusBadRequest)
			return
		}
		var err error
		switch section {
		case "branding":
			err = saveAdminBrandingSettings(cfg, r)
		case "privacy":
			err = saveAdminPrivacySettings(cfg, r)
		case "updates":
			err = saveAdminUpdateSettings(cfg, r.Form)
		case "notifications":
			err = saveAdminNotificationSettings(cfg, r.Form)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "Settings could not be saved: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/"+section+"?notice=saved"), http.StatusSeeOther)
	}
}

// AdminAreaSettingsAPI exposes the JSON mirror for supported branding and privacy settings.
func AdminAreaSettingsAPI(cfg *config.Config, section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if section == "branding" {
				settings, err := readAdminBrandingSettings(cfg)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "BRANDING_UNAVAILABLE", "Branding settings are unavailable", nil)
					return
				}
				writeSuccess(w, r, http.StatusOK, settings)
				return
			}
			if section == "privacy" {
				writeSuccess(w, r, http.StatusOK, privacySettingsResponse(cfg))
				return
			}
			if section == "updates" {
				writeSuccess(w, r, http.StatusOK, updateSettingsResponse(cfg))
				return
			}
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Settings section not found", nil)
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if section == "branding" {
			patch, err := decodeAdminBrandingPatch(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Branding settings are invalid", nil)
				return
			}
			settings, status, err := saveAdminBrandingPatch(cfg, patch)
			if err != nil {
				code := "VALIDATION_FAILED"
				if status == http.StatusRequestEntityTooLarge {
					writeError(w, r, status, "IMAGE_TOO_LARGE", "Branding image exceeds the 256 KiB limit", nil)
					return
				}
				writeError(w, r, status, code, err.Error(), nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, settings)
			return
		}
		if section == "updates" {
			var patch struct {
				Branch          *string      `json:"branch"`
				AutoInstall     *config.Bool `json:"auto_install"`
				DeferDays       *int         `json:"defer_days"`
				CLIMinVersion   *string      `json:"cli_min_version"`
				AgentMinVersion *string      `json:"agent_min_version"`
			}
			if err := decodeSettingsJSON(w, r, &patch); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Update settings are invalid", nil)
				return
			}
			values := updateSettingsForm(cfg)
			if patch.Branch != nil {
				values.Set("branch", *patch.Branch)
			}
			if patch.AutoInstall != nil {
				values.Set("auto_install", boolFormValue(bool(*patch.AutoInstall)))
			}
			if patch.DeferDays != nil {
				values.Set("defer_days", fmt.Sprint(*patch.DeferDays))
			}
			if patch.CLIMinVersion != nil {
				values.Set("cli_min_version", *patch.CLIMinVersion)
			}
			if patch.AgentMinVersion != nil {
				values.Set("agent_min_version", *patch.AgentMinVersion)
			}
			if err := saveAdminUpdateSettings(cfg, values); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"saved": true, "settings": updateSettingsResponse(cfg)})
			return
		}
		if section == "privacy" {
			var patch privacySettingsPatch
			if err := decodeSettingsJSON(w, r, &patch); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Privacy settings are invalid", nil)
				return
			}
			values := privacySettingsForm(cfg)
			patch.apply(values)
			if err := saveAdminPrivacySettings(cfg, &http.Request{Form: values}); err != nil {
				writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, privacySettingsResponse(cfg))
			return
		}
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Settings section not found", nil)
	}
}

type privacySettingsPatch struct {
	Data struct {
		Sold *config.Bool `json:"sold"`
	} `json:"data"`
	Consent struct {
		ShowUntilAcknowledged *config.Bool `json:"show_until_acknowledged"`
		Message               *string      `json:"message"`
		MessageIfSold         *string      `json:"message_if_sold"`
		Policy                struct {
			Text    *string `json:"text"`
			URL     *string `json:"url"`
			Version *string `json:"version"`
		} `json:"policy"`
		Buttons struct {
			Decline *string `json:"decline"`
			Accept  *string `json:"accept"`
		} `json:"buttons"`
		ShowPreferences *config.Bool `json:"show_preferences"`
		PreferencesText *string      `json:"preferences_text"`
	} `json:"consent"`
	Cookies struct {
		Preferences struct {
			Enabled *config.Bool `json:"enabled"`
		} `json:"preferences"`
		Analytics struct {
			Enabled *config.Bool `json:"enabled"`
		} `json:"analytics"`
	} `json:"cookies"`
}

func (patch privacySettingsPatch) apply(values url.Values) {
	setBool := func(name string, value *config.Bool) {
		if value == nil {
			return
		}
		if bool(*value) {
			values[name] = []string{"1"}
		} else {
			values[name] = []string{"0"}
		}
	}
	setString := func(name string, value *string) {
		if value != nil {
			values.Set(name, *value)
		}
	}
	setBool("server.privacy.data.sold", patch.Data.Sold)
	setBool("server.privacy.consent.show_until_acknowledged", patch.Consent.ShowUntilAcknowledged)
	setString("server.privacy.consent.message", patch.Consent.Message)
	setString("server.privacy.consent.message_if_sold", patch.Consent.MessageIfSold)
	setString("server.privacy.consent.policy.text", patch.Consent.Policy.Text)
	setString("server.privacy.consent.policy.url", patch.Consent.Policy.URL)
	setString("server.privacy.consent.policy.version", patch.Consent.Policy.Version)
	setString("server.privacy.consent.buttons.decline", patch.Consent.Buttons.Decline)
	setString("server.privacy.consent.buttons.accept", patch.Consent.Buttons.Accept)
	setBool("server.privacy.consent.show_preferences", patch.Consent.ShowPreferences)
	setString("server.privacy.consent.preferences_text", patch.Consent.PreferencesText)
	setBool("server.privacy.cookies.preferences.enabled", patch.Cookies.Preferences.Enabled)
	setBool("server.privacy.cookies.analytics.enabled", patch.Cookies.Analytics.Enabled)
}

func privacySettingsForm(cfg *config.Config) url.Values {
	form := url.Values{}
	setBool := func(name string, value bool) {
		if value {
			form.Set(name, "1")
		} else {
			form.Set(name, "0")
		}
	}
	setBool("server.privacy.data.sold", cfg.Privacy.DataSold)
	setBool("server.privacy.consent.show_until_acknowledged", cfg.Privacy.Consent.ShowUntilAcknowledged)
	form.Set("server.privacy.consent.message", cfg.Privacy.Consent.Message)
	form.Set("server.privacy.consent.message_if_sold", cfg.Privacy.Consent.MessageIfSold)
	form.Set("server.privacy.consent.policy.text", cfg.Privacy.Consent.PolicyText)
	form.Set("server.privacy.consent.policy.url", cfg.Privacy.Consent.PolicyURL)
	form.Set("server.privacy.consent.policy.version", cfg.Privacy.Consent.PolicyVersion)
	form.Set("server.privacy.consent.buttons.decline", cfg.Privacy.Consent.DeclineText)
	form.Set("server.privacy.consent.buttons.accept", cfg.Privacy.Consent.AcceptText)
	setBool("server.privacy.consent.show_preferences", cfg.Privacy.Consent.ShowPreferences)
	form.Set("server.privacy.consent.preferences_text", cfg.Privacy.Consent.PreferencesText)
	setBool("server.privacy.cookies.preferences.enabled", cfg.Privacy.Cookies.PreferencesEnabled)
	setBool("server.privacy.cookies.analytics.enabled", cfg.Privacy.Cookies.AnalyticsEnabled)
	return form
}

func privacySettingsResponse(cfg *config.Config) map[string]any {
	return map[string]any{
		"data": map[string]any{"sold": cfg.Privacy.DataSold},
		"consent": map[string]any{
			"show_until_acknowledged": cfg.Privacy.Consent.ShowUntilAcknowledged,
			"message":                 cfg.Privacy.Consent.Message, "message_if_sold": cfg.Privacy.Consent.MessageIfSold,
			"policy":           map[string]any{"text": cfg.Privacy.Consent.PolicyText, "url": cfg.Privacy.Consent.PolicyURL, "version": cfg.Privacy.Consent.PolicyVersion},
			"buttons":          map[string]any{"decline": cfg.Privacy.Consent.DeclineText, "accept": cfg.Privacy.Consent.AcceptText},
			"show_preferences": cfg.Privacy.Consent.ShowPreferences, "preferences_text": cfg.Privacy.Consent.PreferencesText,
		},
		"cookies": map[string]any{
			"preferences": map[string]any{"enabled": cfg.Privacy.Cookies.PreferencesEnabled},
			"analytics":   map[string]any{"enabled": cfg.Privacy.Cookies.AnalyticsEnabled},
		},
	}
}

func decodeSettingsJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("request body must contain one JSON object")
	}
	return nil
}

func validateFormFields(r *http.Request, section string) error {
	allowed := map[string]bool{"csrf_token": true}
	switch section {
	case "branding":
		for _, name := range []string{"title", "tagline", "description", "theme", "accent_color", "logo", "favicon", "seo.og_image"} {
			allowed[name] = true
		}
		for _, name := range []string{"seo.keywords", "seo.author", "seo.twitter_handle", "seo.title_separator", "seo.meta_tags", "seo.canonical", "seo.noindex", "seo.opengraph.enabled", "seo.opengraph.type", "seo.opengraph.site_name", "seo.twitter.enabled", "seo.twitter.card", "seo.twitter.creator", "web.ui.theme", "web.ui.accent"} {
			allowed[name] = true
		}
	case "privacy":
		for _, name := range []string{
			"server.privacy.data.sold", "server.privacy.consent.show_until_acknowledged",
			"server.privacy.consent.message", "server.privacy.consent.message_if_sold",
			"server.privacy.consent.policy.text", "server.privacy.consent.policy.url", "server.privacy.consent.policy.version",
			"server.privacy.consent.buttons.decline", "server.privacy.consent.buttons.accept",
			"server.privacy.consent.show_preferences", "server.privacy.consent.preferences_text",
			"server.privacy.cookies.preferences.enabled", "server.privacy.cookies.analytics.enabled",
		} {
			allowed[name] = true
		}
	case "updates":
		for _, name := range []string{"branch", "auto_install", "defer_days", "cli_min_version", "agent_min_version"} {
			allowed[name] = true
		}
	case "notifications":
		for _, name := range []string{"notifications.backup_success", "notifications.backup_failure", "notifications.ssl_expiring", "notifications.ssl_expiring_days", "notifications.ssl_renewal_failed", "notifications.security_alerts", "notifications.update_available"} {
			allowed[name] = true
		}
	default:
		return fmt.Errorf("unsupported settings section")
	}
	for name := range r.Form {
		if !allowed[name] {
			return fmt.Errorf("unsupported field")
		}
	}
	return nil
}

func saveAdminNotificationSettings(cfg *config.Config, values url.Values) error {
	names := []string{"backup_success", "backup_failure", "ssl_expiring", "ssl_renewal_failed", "security_alerts", "update_available"}
	settings := make(map[string]any, len(names)+1)
	parsed := make(map[string]bool, len(names))
	for _, name := range names {
		value, err := postedToggle(values["notifications."+name])
		if err != nil {
			return fmt.Errorf("%s must be a boolean toggle", name)
		}
		parsed[name] = value
		settings[name] = value
	}
	days, err := strconv.Atoi(strings.TrimSpace(values.Get("notifications.ssl_expiring_days")))
	if err != nil || days != 1 && days != 3 && days != 7 {
		return fmt.Errorf("ssl_expiring_days must be 1, 3, or 7")
	}
	settings["ssl_expiring_days"] = days
	if err := config.WriteNotificationSettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write notification settings")
	}
	n := &cfg.Server.Notifications
	n.BackupSuccess = parsed["backup_success"]
	n.BackupFailure = parsed["backup_failure"]
	n.SSLExpiring = parsed["ssl_expiring"]
	n.SSLExpiringDays = days
	n.SSLRenewalFailed = parsed["ssl_renewal_failed"]
	n.SecurityAlerts = parsed["security_alerts"]
	n.UpdateAvailable = parsed["update_available"]
	return nil
}

func updateSettingsForm(cfg *config.Config) url.Values {
	return url.Values{
		"branch":            {configuredUpdateBranch(cfg.Server.Update.Branch)},
		"auto_install":      {boolFormValue(cfg.Server.Update.AutoInstall)},
		"defer_days":        {strconv.Itoa(cfg.Server.Update.DeferDays)},
		"cli_min_version":   {cfg.Server.Update.CLIMinVersion},
		"agent_min_version": {cfg.Server.Update.AgentMinVersion},
	}
}

func updateSettingsResponse(cfg *config.Config) map[string]any {
	return map[string]any{
		"branch": cfg.Server.Update.Branch, "auto_install": cfg.Server.Update.AutoInstall,
		"defer_days":        cfg.Server.Update.DeferDays,
		"cli_min_version":   cfg.Server.Update.CLIMinVersion,
		"agent_min_version": cfg.Server.Update.AgentMinVersion,
	}
}

func saveAdminUpdateSettings(cfg *config.Config, values url.Values) error {
	branch := strings.TrimSpace(values.Get("branch"))
	if branch != "stable" && branch != "beta" && branch != "devel" {
		return fmt.Errorf("branch must be stable, beta, or devel")
	}
	autoInstall, err := postedToggle(values["auto_install"])
	if err != nil {
		return fmt.Errorf("auto_install must be a boolean toggle")
	}
	deferDays, err := strconv.Atoi(strings.TrimSpace(values.Get("defer_days")))
	if err != nil || deferDays < 0 || deferDays > 365 {
		return fmt.Errorf("defer_days must be between 0 and 365")
	}
	cliMinimum := strings.TrimSpace(values.Get("cli_min_version"))
	agentMinimum := strings.TrimSpace(values.Get("agent_min_version"))
	if !validUpdateMinimum(branch, cliMinimum) || !validUpdateMinimum(branch, agentMinimum) {
		return fmt.Errorf("minimum versions must use the selected channel's version format")
	}
	settings := map[string]any{
		"branch": branch, "auto_install": autoInstall, "defer_days": deferDays,
		"cli_min_version": cliMinimum, "agent_min_version": agentMinimum,
	}
	if err := config.WriteUpdateSettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write update settings")
	}
	cfg.Server.Update.Branch = branch
	cfg.Server.Update.AutoInstall = autoInstall
	cfg.Server.Update.DeferDays = deferDays
	cfg.Server.Update.CLIMinVersion = cliMinimum
	cfg.Server.Update.AgentMinVersion = agentMinimum
	return nil
}

func validUpdateMinimum(branch, value string) bool {
	if value == "" {
		return true
	}
	switch branch {
	case "stable":
		return stableUpdateVersion.MatchString(value)
	case "beta":
		return betaUpdateVersion.MatchString(value)
	case "devel":
		return develUpdateVersion.MatchString(value)
	default:
		return false
	}
}

func decodeAdminBrandingPatch(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	var input map[string]json.RawMessage
	if err := decodeSettingsJSON(w, r, &input); err != nil {
		return nil, err
	}
	patch := map[string]any{}
	for section, raw := range input {
		if section == "theme" || section == "accent_color" {
			var decoded any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				return nil, err
			}
			uiKey := "theme"
			if section == "accent_color" {
				uiKey = "accent"
			}
			if patch["web"] == nil {
				patch["web"] = map[string]any{"ui": map[string]any{}}
			}
			patch["web"].(map[string]any)["ui"].(map[string]any)[uiKey] = decoded
			continue
		}
		if section != "branding" && section != "seo" {
			return nil, fmt.Errorf("unsupported branding section %q", section)
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return nil, fmt.Errorf("branding section %q must be an object", section)
		}
		allowed := map[string]bool{}
		switch section {
		case "branding":
			allowed = stringSet("title", "tagline", "description", "favicon", "logo")
		case "seo":
			allowed = stringSet("keywords", "author", "og_image", "twitter_handle", "title_separator", "meta_tags", "canonical", "noindex", "opengraph", "twitter")
		}
		sectionValues := map[string]any{}
		for key, value := range values {
			if !allowed[key] {
				return nil, fmt.Errorf("unsupported %s setting %q", section, key)
			}
			var decoded any
			if err := json.Unmarshal(value, &decoded); err != nil {
				return nil, err
			}
			if key == "opengraph" || key == "twitter" {
				nested, ok := decoded.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%s must be an object", key)
				}
				allowedNested := stringSet("enabled", "type", "site_name")
				if key == "twitter" {
					allowedNested = stringSet("enabled", "card", "creator")
				}
				for nestedKey := range nested {
					if !allowedNested[nestedKey] {
						return nil, fmt.Errorf("unsupported %s setting %q", key, nestedKey)
					}
				}
			}
			sectionValues[key] = decoded
		}
		root := "server"
		if patch[root] == nil {
			patch[root] = map[string]any{}
		}
		server := patch[root].(map[string]any)
		server[section] = sectionValues
	}
	if len(patch) == 0 {
		return nil, fmt.Errorf("branding settings are empty")
	}
	return patch, nil
}

func saveAdminBrandingPatch(cfg *config.Config, patch map[string]any) (map[string]any, int, error) {
	if err := validateAdminBrandingConfigPatch(cfg, patch); err != nil {
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "256 KiB") {
			status = http.StatusRequestEntityTooLarge
		}
		return nil, status, err
	}
	if err := config.WriteSetupConfig(cfg.ConfigDir, nil, patch); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("write branding settings")
	}
	applyAdminBrandingConfig(cfg, patch)
	settings, err := readAdminBrandingSettings(cfg)
	return settings, http.StatusOK, err
}

func readAdminBrandingSettings(cfg *config.Config) (map[string]any, error) {
	branding := map[string]any{"title": cfg.Application.Name, "tagline": cfg.Application.Tagline, "description": cfg.Application.Description, "favicon": "", "logo": ""}
	seo := map[string]any{
		"keywords": []string{}, "author": "", "og_image": "", "twitter_handle": "", "title_separator": " - ",
		"meta_tags": map[string]any{}, "canonical": "", "noindex": false,
		"opengraph": map[string]any{"enabled": true, "type": "website", "site_name": ""},
		"twitter":   map[string]any{"enabled": true, "card": "summary_large_image", "creator": ""},
	}
	ui := map[string]any{"theme": configuredTheme(cfg.Application.Theme), "accent": cfg.Application.AccentColor}
	values, err := config.ReadBrandingSettings(cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	server := mapValue(values["server"])
	mergeAnyMap(branding, mapValue(server["branding"]))
	mergeAnyMap(seo, mapValue(server["seo"]))
	web := mapValue(values["web"])
	mergeAnyMap(ui, mapValue(web["ui"]))
	return map[string]any{"branding": branding, "seo": seo, "theme": ui["theme"], "accent_color": ui["accent"]}, nil
}

func validateAdminBrandingConfigPatch(cfg *config.Config, patch map[string]any) error {
	server, _ := patch["server"].(map[string]any)
	branding := mapValue(server["branding"])
	for _, key := range []string{"title", "tagline", "description"} {
		if value, ok := branding[key]; ok {
			text, valid := value.(string)
			limit := 4000
			switch key {
			case "title":
				limit = 128
			case "tagline":
				limit = 256
			}
			if !valid || (key == "title" && strings.TrimSpace(text) == "") || !validAdminText(text, limit) {
				return fmt.Errorf("%s is invalid", key)
			}
		}
	}
	for _, key := range []string{"logo", "favicon"} {
		if value, ok := branding[key]; ok {
			text, valid := value.(string)
			if !valid {
				return fmt.Errorf("%s must be an image URL, data URI, file name, or empty", key)
			}
			if err := validateBrandingImage(cfg.DataDir, text); err != nil {
				return err
			}
		}
	}
	seo := mapValue(server["seo"])
	if value, ok := seo["og_image"]; ok {
		text, valid := value.(string)
		if !valid {
			return fmt.Errorf("og_image must be an image URL, data URI, file name, or empty")
		}
		if err := validateBrandingImage(cfg.DataDir, text); err != nil {
			return err
		}
	}
	if value, ok := seo["title_separator"]; ok {
		text, valid := value.(string)
		if !valid || utf8.RuneCountInString(text) > 8 {
			return fmt.Errorf("title_separator must be at most 8 characters")
		}
	}
	if value, ok := seo["canonical"]; ok {
		text, valid := value.(string)
		if !valid || text != "" && !validHTTPSOrigin(text) {
			return fmt.Errorf("canonical must be an absolute HTTPS URL or empty")
		}
	}
	if value, ok := seo["meta_tags"]; ok {
		tags := map[string]any{}
		switch input := value.(type) {
		case map[string]any:
			tags = input
		case map[string]string:
			for key, item := range input {
				tags[key] = item
			}
		default:
			return fmt.Errorf("meta_tags must be a key/value map")
		}
		if len(tags) > 20 {
			return fmt.Errorf("meta_tags must contain at most 20 entries")
		}
		for key, tag := range tags {
			text, valid := tag.(string)
			if !regexp.MustCompile(`^[a-z0-9:_.-]+$`).MatchString(key) || !valid || !validAdminText(text, 4096) {
				return fmt.Errorf("meta_tags contains an invalid entry")
			}
		}
	}
	if value, ok := seo["keywords"]; ok {
		keywords, valid := value.([]any)
		if !valid {
			if stringsValid, ok := value.([]string); ok {
				keywords = make([]any, len(stringsValid))
				for i, item := range stringsValid {
					keywords[i] = item
				}
			} else {
				return fmt.Errorf("keywords must be a list of strings")
			}
		}
		if len(keywords) > 64 {
			return fmt.Errorf("keywords must contain at most 64 entries")
		}
		for _, keyword := range keywords {
			text, ok := keyword.(string)
			if !ok || !validAdminText(text, 128) {
				return fmt.Errorf("keywords must contain valid strings")
			}
		}
	}
	for _, field := range []struct {
		key   string
		limit int
	}{
		{key: "author", limit: 256},
		{key: "twitter_handle", limit: 64},
	} {
		if value, ok := seo[field.key]; ok {
			text, valid := value.(string)
			if !valid || !validAdminText(text, field.limit) || field.key == "twitter_handle" && text != "" && !regexp.MustCompile(`^@?[A-Za-z0-9_]{1,15}$`).MatchString(text) {
				return fmt.Errorf("%s is invalid", field.key)
			}
		}
	}
	if value, ok := seo["noindex"]; ok {
		if _, valid := value.(bool); !valid {
			return fmt.Errorf("noindex must be a boolean")
		}
	}
	for _, section := range []struct {
		key     string
		allowed map[string]bool
	}{
		{key: "opengraph", allowed: stringSet("enabled", "type", "site_name")},
		{key: "twitter", allowed: stringSet("enabled", "card", "creator")},
	} {
		if value, ok := seo[section.key]; ok {
			nested, valid := value.(map[string]any)
			if !valid {
				return fmt.Errorf("%s must be an object", section.key)
			}
			for key, item := range nested {
				if !section.allowed[key] {
					return fmt.Errorf("unsupported %s setting %q", section.key, key)
				}
				if key == "enabled" {
					if _, ok := item.(bool); !ok {
						return fmt.Errorf("%s.enabled must be a boolean", section.key)
					}
					continue
				}
				text, ok := item.(string)
				limit := 128
				if key == "site_name" || key == "creator" {
					limit = 256
				}
				if !ok || !validAdminText(text, limit) {
					return fmt.Errorf("%s.%s is invalid", section.key, key)
				}
				if section.key == "twitter" && key == "card" && text != "summary" && text != "summary_large_image" {
					return fmt.Errorf("twitter.card is invalid")
				}
				if section.key == "twitter" && key == "creator" && text != "" && !regexp.MustCompile(`^@?[A-Za-z0-9_]{1,15}$`).MatchString(text) {
					return fmt.Errorf("twitter.creator is invalid")
				}
			}
		}
	}
	if uiRoot, ok := patch["web"].(map[string]any); ok {
		ui := mapValue(uiRoot["ui"])
		if value, ok := ui["theme"]; ok {
			theme, valid := value.(string)
			if !valid || theme != "dark" && theme != "light" && theme != "auto" {
				return fmt.Errorf("theme must be dark, light, or auto")
			}
		}
		if value, ok := ui["accent"]; ok {
			accent, valid := value.(string)
			if !valid || accent != "" && !adminAccentColor.MatchString(accent) {
				return fmt.Errorf("accent must be empty or a six-digit hexadecimal color")
			}
		}
	}
	return nil
}

func applyAdminBrandingConfig(cfg *config.Config, patch map[string]any) {
	server, _ := patch["server"].(map[string]any)
	branding := mapValue(server["branding"])
	if value, ok := branding["title"].(string); ok {
		cfg.Application.Name = value
	}
	if value, ok := branding["tagline"].(string); ok {
		cfg.Application.Tagline = value
	}
	if value, ok := branding["description"].(string); ok {
		cfg.Application.Description = value
	}
	if uiRoot, ok := patch["web"].(map[string]any); ok {
		ui := mapValue(uiRoot["ui"])
		if value, ok := ui["theme"].(string); ok {
			cfg.Application.Theme = value
		}
		if value, ok := ui["accent"].(string); ok {
			cfg.Application.AccentColor = value
		}
	}
}

func validateBrandingImage(dataDir, value string) error {
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "data:") {
		metadata, payload, ok := strings.Cut(value, ",")
		if !ok || !strings.HasPrefix(metadata, "data:image/") {
			return fmt.Errorf("branding data URI type is invalid")
		}
		mediaType := strings.TrimPrefix(strings.Split(metadata, ";")[0], "data:")
		if !brandingImageTypes[mediaType] {
			return fmt.Errorf("branding data URI type is invalid")
		}
		var decoded []byte
		var err error
		if strings.HasSuffix(metadata, ";base64") {
			decoded, err = base64.StdEncoding.DecodeString(payload)
		} else {
			var unescaped string
			unescaped, err = url.PathUnescape(payload)
			decoded = []byte(unescaped)
		}
		if err != nil {
			return fmt.Errorf("branding data URI is invalid")
		}
		if len(decoded) > maxBrandingImageBytes {
			return fmt.Errorf("branding image exceeds the 256 KiB limit")
		}
		extension := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/x-icon": ".ico", "image/svg+xml": ".svg"}[mediaType]
		if !validBrandingImageContents(extension, decoded) {
			return fmt.Errorf("branding data URI content does not match its image type")
		}
		return nil
	}
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return fmt.Errorf("branding image URL must be an absolute HTTPS URL without credentials or fragments")
		}
		host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return fmt.Errorf("branding image URL cannot target a local host")
		}
		if address := net.ParseIP(host); address != nil {
			if !globallyReachableIP(address) {
				return fmt.Errorf("branding image URL cannot target a private address")
			}
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addresses) == 0 {
			return fmt.Errorf("branding image URL host cannot be resolved")
		}
		for _, address := range addresses {
			if !globallyReachableIP(address.IP) {
				return fmt.Errorf("branding image URL cannot resolve to a private address")
			}
		}
		return nil
	}
	if filepath.Base(value) != value || strings.Contains(value, "..") {
		return fmt.Errorf("branding image file name is invalid")
	}
	extension := strings.ToLower(filepath.Ext(value))
	if !brandingImageExtensions[extension] {
		return fmt.Errorf("branding image file type is invalid")
	}
	path := filepath.Join(dataDir, "assets", value)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("branding image file is unavailable")
	}
	if info.Size() > maxBrandingImageBytes {
		return fmt.Errorf("branding image exceeds the 256 KiB limit")
	}
	return nil
}

var brandingImageTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true, "image/x-icon": true, "image/svg+xml": true}
var brandingImageExtensions = map[string]bool{".png": true, ".jpg": true, ".webp": true, ".ico": true, ".svg": true}

func validHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == "" && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == ""
}

func storeBrandingImage(dataDir, originalName string, contents []byte) (string, error) {
	if len(contents) > maxBrandingImageBytes {
		return "", fmt.Errorf("branding image exceeds the 256 KiB limit")
	}
	extension := strings.ToLower(filepath.Ext(filepath.Base(originalName)))
	if !brandingImageExtensions[extension] || !validBrandingImageContents(extension, contents) {
		return "", fmt.Errorf("branding image file type is invalid")
	}
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(assetsDir, 0o700); err != nil {
		return "", err
	}
	digest := sha256.Sum256(contents)
	name := hex.EncodeToString(digest[:16]) + extension
	temporary, err := os.CreateTemp(assetsDir, ".branding-upload-*")
	if err != nil {
		return "", err
	}
	tempPath := temporary.Name()
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := os.Chmod(tempPath, 0o600); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := os.Rename(tempPath, filepath.Join(assetsDir, name)); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	return name, nil
}

func validBrandingImageContents(extension string, contents []byte) bool {
	switch extension {
	case ".png":
		return bytes.HasPrefix(contents, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	case ".jpg":
		return bytes.HasPrefix(contents, []byte{0xff, 0xd8, 0xff})
	case ".webp":
		return len(contents) >= 12 && string(contents[:4]) == "RIFF" && string(contents[8:12]) == "WEBP"
	case ".ico":
		return bytes.HasPrefix(contents, []byte{0x00, 0x00, 0x01, 0x00})
	case ".svg":
		trimmed := bytes.TrimSpace(contents)
		return bytes.HasPrefix(trimmed, []byte("<svg")) || bytes.HasPrefix(trimmed, []byte("<?xml")) && bytes.Contains(trimmed, []byte("<svg"))
	default:
		return false
	}
}

func mapValue(value any) map[string]any {
	if result, ok := value.(map[string]any); ok {
		return result
	}
	return map[string]any{}
}

func mergeAnyMap(destination, source map[string]any) {
	for key, value := range source {
		if nested, ok := value.(map[string]any); ok {
			current, ok := destination[key].(map[string]any)
			if !ok {
				current = map[string]any{}
				destination[key] = current
			}
			mergeAnyMap(current, nested)
			continue
		}
		destination[key] = value
	}
}

func stringSet(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func saveAdminBrandingSettings(cfg *config.Config, r *http.Request) error {
	branding := map[string]any{}
	seo := map[string]any{}
	ui := map[string]any{}
	setFormString := func(values url.Values, key string, target map[string]any, targetKey string) {
		if _, exists := values[key]; exists {
			target[targetKey] = values.Get(key)
		}
	}
	if _, exists := r.Form["title"]; exists {
		branding["title"] = r.FormValue("title")
	}
	if _, exists := r.Form["tagline"]; exists {
		branding["tagline"] = r.FormValue("tagline")
	}
	if _, exists := r.Form["description"]; exists {
		branding["description"] = r.FormValue("description")
	}
	setFormString(r.Form, "seo.author", seo, "author")
	setFormString(r.Form, "seo.twitter_handle", seo, "twitter_handle")
	setFormString(r.Form, "seo.title_separator", seo, "title_separator")
	setFormString(r.Form, "seo.canonical", seo, "canonical")
	if raw, exists := r.Form["seo.keywords"]; exists && len(raw) > 0 {
		keywords := []string{}
		for _, keyword := range strings.FieldsFunc(raw[len(raw)-1], func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			if value := strings.TrimSpace(keyword); value != "" {
				keywords = append(keywords, value)
			}
		}
		seo["keywords"] = keywords
	}
	if raw, exists := r.Form["seo.meta_tags"]; exists && len(raw) > 0 {
		tags := map[string]string{}
		for _, line := range strings.Split(raw[len(raw)-1], "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			name, content, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(name) == "" {
				return fmt.Errorf("meta_tags entries must use name=content")
			}
			tags[strings.TrimSpace(name)] = strings.TrimSpace(content)
		}
		seo["meta_tags"] = tags
	}
	if raw, exists := r.Form["seo.noindex"]; exists {
		value, err := postedToggle(raw)
		if err != nil {
			return fmt.Errorf("noindex must be a boolean toggle")
		}
		seo["noindex"] = value
	}
	for _, section := range []string{"opengraph", "twitter"} {
		nested := map[string]any{}
		for _, key := range []string{"enabled", "type", "site_name", "card", "creator"} {
			field := "seo." + section + "." + key
			raw, exists := r.Form[field]
			if !exists {
				continue
			}
			if key == "enabled" {
				value, err := postedToggle(raw)
				if err != nil {
					return fmt.Errorf("%s.enabled must be a boolean toggle", section)
				}
				nested[key] = value
			} else {
				nested[key] = raw[len(raw)-1]
			}
		}
		if len(nested) > 0 {
			seo[section] = nested
		}
	}
	if _, exists := r.Form["theme"]; exists {
		ui["theme"] = r.FormValue("theme")
	}
	if _, exists := r.Form["accent_color"]; exists {
		ui["accent"] = r.FormValue("accent_color")
	}
	patch := map[string]any{}
	if len(branding) > 0 || len(seo) > 0 {
		server := map[string]any{}
		if len(branding) > 0 {
			server["branding"] = branding
		}
		if len(seo) > 0 {
			server["seo"] = seo
		}
		patch["server"] = server
	}
	if len(ui) > 0 {
		patch["web"] = map[string]any{"ui": ui}
	}
	if err := validateAdminBrandingConfigPatch(cfg, patch); err != nil {
		return err
	}
	// Validate scalar settings before storing uploads so a rejected form does not
	// leave unreferenced assets behind.
	for _, upload := range []struct {
		field string
		key   string
	}{
		{field: "logo", key: "logo"},
		{field: "favicon", key: "favicon"},
		{field: "seo.og_image", key: "og_image"},
	} {
		if r.MultipartForm == nil || len(r.MultipartForm.File[upload.field]) == 0 {
			continue
		}
		file, header, err := r.FormFile(upload.field)
		if err != nil {
			if err == http.ErrMissingFile {
				continue
			}
			return fmt.Errorf("%s upload is invalid", upload.key)
		}
		contents, readErr := io.ReadAll(io.LimitReader(file, maxBrandingImageBytes+1))
		_ = file.Close()
		if readErr != nil {
			return fmt.Errorf("%s upload is invalid", upload.key)
		}
		if len(contents) > maxBrandingImageBytes || header.Size > maxBrandingImageBytes {
			return fmt.Errorf("%s exceeds the 256 KiB image limit", upload.key)
		}
		filename, err := storeBrandingImage(cfg.DataDir, header.Filename, contents)
		if err != nil {
			return err
		}
		if upload.key == "og_image" {
			seo[upload.key] = filename
		} else {
			branding[upload.key] = filename
		}
	}
	patch = map[string]any{}
	if len(branding) > 0 || len(seo) > 0 {
		server := map[string]any{}
		if len(branding) > 0 {
			server["branding"] = branding
		}
		if len(seo) > 0 {
			server["seo"] = seo
		}
		patch["server"] = server
	}
	if len(ui) > 0 {
		patch["web"] = map[string]any{"ui": ui}
	}
	if len(patch) == 0 {
		return fmt.Errorf("no branding settings were submitted")
	}
	if err := validateAdminBrandingConfigPatch(cfg, patch); err != nil {
		return err
	}
	if err := config.WriteSetupConfig(cfg.ConfigDir, nil, patch); err != nil {
		return fmt.Errorf("write branding settings")
	}
	applyAdminBrandingConfig(cfg, patch)
	return nil
}

func saveAdminPrivacySettings(cfg *config.Config, r *http.Request) error {
	boolValue := func(name string) (bool, error) {
		return postedToggle(r.Form[name])
	}
	dataSold, err := boolValue("server.privacy.data.sold")
	if err != nil {
		return fmt.Errorf("data sharing setting is invalid")
	}
	showUntilAcknowledged, err := boolValue("server.privacy.consent.show_until_acknowledged")
	if err != nil {
		return fmt.Errorf("consent acknowledgment setting is invalid")
	}
	showPreferences, err := boolValue("server.privacy.consent.show_preferences")
	if err != nil {
		return fmt.Errorf("preference setting is invalid")
	}
	preferencesEnabled, err := boolValue("server.privacy.cookies.preferences.enabled")
	if err != nil {
		return fmt.Errorf("preference cookie setting is invalid")
	}
	analyticsEnabled, err := boolValue("server.privacy.cookies.analytics.enabled")
	if err != nil {
		return fmt.Errorf("analytics cookie setting is invalid")
	}
	fields := map[string]string{
		"consent message":  strings.TrimSpace(r.FormValue("server.privacy.consent.message")),
		"sharing message":  strings.TrimSpace(r.FormValue("server.privacy.consent.message_if_sold")),
		"policy text":      strings.TrimSpace(r.FormValue("server.privacy.consent.policy.text")),
		"policy URL":       strings.TrimSpace(r.FormValue("server.privacy.consent.policy.url")),
		"policy version":   strings.TrimSpace(r.FormValue("server.privacy.consent.policy.version")),
		"decline button":   strings.TrimSpace(r.FormValue("server.privacy.consent.buttons.decline")),
		"accept button":    strings.TrimSpace(r.FormValue("server.privacy.consent.buttons.accept")),
		"preferences text": strings.TrimSpace(r.FormValue("server.privacy.consent.preferences_text")),
	}
	for _, label := range []string{"consent message", "sharing message"} {
		if !validAdminText(fields[label], 2000) {
			return fmt.Errorf("%s is too long or contains invalid text", label)
		}
	}
	for _, label := range []string{"policy text"} {
		if !validAdminText(fields[label], 80) {
			return fmt.Errorf("%s is too long or contains invalid text", label)
		}
	}
	for _, label := range []string{"decline button", "accept button", "preferences text"} {
		if !validAdminText(fields[label], 40) {
			return fmt.Errorf("%s is too long or contains invalid text", label)
		}
	}
	if !adminPolicyVersion.MatchString(fields["policy version"]) {
		return fmt.Errorf("policy version must contain 1 to 32 letters, numbers, periods, underscores, or hyphens")
	}
	if !validPrivacyPolicyURL(fields["policy URL"]) {
		return fmt.Errorf("policy URL must be a local path or an absolute HTTPS URL")
	}
	settings := map[string]any{
		"data": map[string]any{"sold": dataSold},
		"consent": map[string]any{
			"show_until_acknowledged": showUntilAcknowledged,
			"message":                 fields["consent message"], "message_if_sold": fields["sharing message"],
			"policy":           map[string]any{"text": fields["policy text"], "url": fields["policy URL"], "version": fields["policy version"]},
			"buttons":          map[string]any{"decline": fields["decline button"], "accept": fields["accept button"]},
			"show_preferences": showPreferences, "preferences_text": fields["preferences text"],
		},
		"cookies": map[string]any{
			"preferences": map[string]any{"enabled": preferencesEnabled},
			"analytics":   map[string]any{"enabled": analyticsEnabled},
		},
	}
	if err := config.WritePrivacySettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write privacy settings")
	}
	cfg.Privacy.DataSold = dataSold
	cfg.Privacy.Consent.ShowUntilAcknowledged = showUntilAcknowledged
	cfg.Privacy.Consent.Message = fields["consent message"]
	cfg.Privacy.Consent.MessageIfSold = fields["sharing message"]
	cfg.Privacy.Consent.PolicyText = fields["policy text"]
	cfg.Privacy.Consent.PolicyURL = fields["policy URL"]
	cfg.Privacy.Consent.PolicyVersion = fields["policy version"]
	cfg.Privacy.Consent.DeclineText = fields["decline button"]
	cfg.Privacy.Consent.AcceptText = fields["accept button"]
	cfg.Privacy.Consent.ShowPreferences = showPreferences
	cfg.Privacy.Consent.PreferencesText = fields["preferences text"]
	cfg.Privacy.Cookies.PreferencesEnabled = preferencesEnabled
	cfg.Privacy.Cookies.AnalyticsEnabled = analyticsEnabled
	return nil
}

func validAdminText(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func validPrivacyPolicyURL(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.IsAbs() {
		return parsed.Scheme == "https" && parsed.Host != ""
	}
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.Contains(value, "\\")
}
