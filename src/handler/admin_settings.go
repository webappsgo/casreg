package handler

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminConfigurationView struct {
	Admin                string
	AdminPath            string
	ApplicationName      string
	Tagline              string
	CSRF                 string
	Language             string
	Dir                  string
	Theme                string
	Preferences          adminPreference
	Title                string
	Description          string
	CurrentPage          string
	Notice               string
	RevealedToken        string
	Fields               []adminConfigurationField
	EditableSettings     []adminSettingsField
	Email                string
	EmailVerified        bool
	NotificationEmail    string
	NotificationVerified bool
	UseAccountEmail      bool
	TOTPEnabled          bool
	UpdateCurrentVersion string
	UpdateLatestVersion  string
	UpdateChannel        string
	UpdateAvailable      bool
	UpdateDismissed      bool
}

type adminConfigurationField struct {
	Label       string
	Value       string
	Description string
}

type adminSettingsField struct {
	Name        string
	Label       string
	Value       string
	Type        string
	Description string
}

// AdminConfigurationPage renders a read-only view of the server configuration
// available to this application build.
func AdminConfigurationPage(cfg *config.Config, db *gorm.DB, assets fs.FS, section string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_configuration.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if username := chi.URLParam(r, "username"); username != "" && username != admin.Username {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		if templateErr != nil {
			http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
			return
		}
		if cfg == nil {
			http.Error(w, "Server configuration unavailable", http.StatusInternalServerError)
			return
		}
		view := adminConfigurationView{
			Admin: admin.Username, AdminPath: cfg.Server.AdminPath,
			ApplicationName: cfg.Application.Name, Tagline: cfg.Application.Tagline,
			CSRF: middleware.CSRFTokenFromContext(r), Language: accountLanguage(cfg, r), Theme: "dark",
			Preferences: adminPreference{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"},
		}
		view.Dir = languageDirection(view.Language)
		if err := db.FirstOrCreate(&view.Preferences, adminPreference{AdminID: admin.ID}).Error; err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if section == "updates" {
			view.UpdateCurrentVersion = cfg.Version
			view.UpdateChannel = configuredUpdateBranch(cfg.Server.Update.Branch)
			if state, err := model.LoadUpdateCheckState(db); err == nil && state.CurrentVersion == cfg.Version && state.Channel == view.UpdateChannel {
				view.UpdateLatestVersion = state.LatestVersion
				view.UpdateAvailable = state.Available
				view.UpdateDismissed = state.Available && view.Preferences.UpdateDismissedVersion == state.LatestVersion
			}
		}
		if section == "auth" {
			view.Notice = authSettingsStatusNotice(r.URL.Query().Get("notice"))
		}
		view.Theme = view.Preferences.Theme
		if section == "profile" {
			switch r.URL.Query().Get("notice") {
			case "password-changed":
				view.Notice = "Your password was changed. Other browser sessions were signed out."
			case "password-error":
				view.Notice = "The password could not be changed. Check your current password, confirmation, and password requirements."
			case "profile-updated":
				view.Notice = "Your administrator profile was updated."
			case "account-verification-sent":
				view.Notice = "Check your new account email for a verification link. Your current address remains active until verification."
			case "notification-verification-sent":
				view.Notice = "Check your new notification email for a verification link."
			case "profile-credentials":
				view.Notice = "The profile could not be updated. Check your current password and second-factor proof."
			case "profile-invalid":
				view.Notice = "The profile fields are invalid or unavailable."
			case "profile-delivery":
				view.Notice = "The verification email could not be sent. No email address was changed."
			case "profile-error":
				view.Notice = "The administrator profile could not be updated. Try again."
			case "token-created":
				view.Notice = "Your profile API token was created. Copy it now; it is shown once."
			case "token-rotated":
				view.Notice = "Your profile API token was regenerated. Copy it now; it is shown once."
			case "token-adopted":
				view.Notice = "The existing API token is now your profile token. Its value was not changed."
			case "token-error":
				view.Notice = "The profile token action failed. Check your password, second-factor proof, and token value."
			}
		}
		if section == "settings" {
			switch r.URL.Query().Get("notice") {
			case "saved":
				view.Notice = "Server settings saved. The FQDN change is active immediately."
			case "saved-restart":
				view.Notice = "Server settings saved. Restart the server to apply listener, mode, daemon, or PID file changes."
			case "invalid":
				view.Notice = "Settings could not be saved. Review the values and try again."
			}
		}
		if section == "branding" || section == "privacy" {
			switch r.URL.Query().Get("notice") {
			case "saved":
				view.Notice = "Changes saved. They are active for new requests."
			case "invalid":
				view.Notice = "Changes could not be saved. Review the values and try again."
			}
		}
		if section == "updates" {
			switch r.URL.Query().Get("notice") {
			case "saved":
				view.Notice = "Update settings saved."
			case "checked-current":
				view.Notice = "The server is up to date."
			case "checked-available":
				view.Notice = "An update is available."
			case "staged":
				view.Notice = "The update was staged. The server will restart to apply it."
			case "restarting":
				view.Notice = "The server is restarting."
			case "dismissed":
				view.Notice = "This update was dismissed for your account."
			case "invalid":
				view.Notice = "Update settings could not be saved. Review the values and try again."
			case "failed":
				view.Notice = "The requested update action failed."
			}
		}
		switch section {
		case "settings":
			view.Title, view.Description, view.CurrentPage = "Server settings", "Current listener, process, and request configuration.", "settings"
			portValue := strconv.Itoa(cfg.Server.Port)
			if cfg.Server.HTTPSPort != 0 {
				portValue += "," + strconv.Itoa(cfg.Server.HTTPSPort)
			}
			httpsValue := "disabled"
			if cfg.Server.SSLEnabled || cfg.Server.HTTPSPort != 0 || cfg.Server.Port == 443 {
				httpsValue = "enabled"
			}
			view.Fields = []adminConfigurationField{
				{Label: "Listen port", Value: portValue, Description: "A dual value lists HTTP first and HTTPS second. Changing listener ports requires a server restart."},
				{Label: "HTTPS listener", Value: httpsValue, Description: "HTTPS requires a valid certificate for the configured server host."},
				{Label: "Mode", Value: cfg.Server.Mode, Description: "The configured runtime mode."},
				{Label: "Public origin", Value: safeOriginHost(cfg.Server.PublicOrigin), Description: "The configured public origin, when set."},
				{Label: "Listen address", Value: cfg.Server.Host, Description: "The configured listener address."},
				{Label: "Base URL path", Value: cfg.Server.BaseURL, Description: "The configured URL path prefix."},
				{Label: "Request size limit", Value: strconv.FormatInt(cfg.Server.MaxRequestSize, 10), Description: "Maximum request body size in bytes."},
				{Label: "Request timeout", Value: durationString(cfg.Server.RequestTimeout), Description: "Maximum time allowed for a request."},
				{Label: "Timezone", Value: cfg.Server.Timezone, Description: "The configured application timezone."},
				{Label: "Daemon mode", Value: boolState(cfg.Daemon), Description: "Whether this process was started in daemon mode."},
				{Label: "PID file", Value: configuredOrNone(cfg.PIDFile), Description: "The configured process identifier file."},
			}
			view.EditableSettings = []adminSettingsField{
				{Name: "port", Label: "Listen port", Value: portValue, Type: "text", Description: "Enter one port or an HTTP,HTTPS pair. Changing ports requires a server restart."},
				{Name: "mode", Label: "Mode", Value: cfg.Server.Mode, Type: "select", Description: "Production, development, or debug. Changing mode requires a restart."},
				{Name: "fqdn", Label: "FQDN", Value: cfg.Server.FQDN, Type: "text", Description: "Fully qualified public hostname. This setting applies immediately."},
				{Name: "address", Label: "Listen address", Value: cfg.Server.Host, Type: "text", Description: "IPv4 or IPv6 bind address. Changing the listener requires a restart."},
				{Name: "daemonize", Label: "Daemonize", Value: boolFormValue(cfg.Server.Daemonize), Type: "toggle", Description: "Detach from the terminal on start. Changing this setting requires a restart."},
				{Name: "pidfile", Label: "PID file", Value: boolFormValue(cfg.Server.PIDFileEnabled), Type: "toggle", Description: "Write a process identifier file. Changing this setting requires a restart."},
			}
		case "branding":
			view.Title, view.Description, view.CurrentPage = "Branding", "Configure the name, description, and visual theme shown across the service.", "branding"
			settings, err := readAdminBrandingSettings(cfg)
			if err != nil {
				http.Error(w, "Branding settings are unavailable", http.StatusInternalServerError)
				return
			}
			branding := mapValue(settings["branding"])
			seo := mapValue(settings["seo"])
			ui := map[string]any{"theme": settings["theme"], "accent": settings["accent_color"]}
			openGraph := mapValue(seo["opengraph"])
			twitter := mapValue(seo["twitter"])
			view.EditableSettings = []adminSettingsField{
				{Name: "title", Label: "Title", Value: fmt.Sprint(branding["title"]), Type: "text", Description: "The application display name."},
				{Name: "tagline", Label: "Tagline", Value: fmt.Sprint(branding["tagline"]), Type: "text", Description: "A short description shown with the application name."},
				{Name: "description", Label: "Description", Value: fmt.Sprint(branding["description"]), Type: "textarea", Description: "The application description used by public pages and search previews."},
				{Name: "logo", Label: "Logo image", Value: fmt.Sprint(branding["logo"]), Type: "file", Description: "Upload a PNG, JPEG, WebP, ICO, or SVG logo (maximum 256 KiB)."},
				{Name: "favicon", Label: "Favicon image", Value: fmt.Sprint(branding["favicon"]), Type: "file", Description: "Upload a PNG, JPEG, WebP, ICO, or SVG favicon (maximum 256 KiB)."},
				{Name: "seo.og_image", Label: "OpenGraph image", Value: fmt.Sprint(seo["og_image"]), Type: "file", Description: "Upload a PNG, JPEG, WebP, ICO, or SVG social preview image (maximum 256 KiB)."},
				{Name: "seo.keywords", Label: "Keywords", Value: brandingListValue(seo["keywords"]), Type: "tags", Description: "Comma-separated meta keywords."},
				{Name: "seo.author", Label: "Author", Value: fmt.Sprint(seo["author"]), Type: "text", Description: "Author or organization name."},
				{Name: "seo.twitter_handle", Label: "Twitter handle", Value: fmt.Sprint(seo["twitter_handle"]), Type: "text", Description: "Optional @handle used for Twitter card attribution."},
				{Name: "seo.title_separator", Label: "Title separator", Value: fmt.Sprint(seo["title_separator"]), Type: "text", Description: "At most 8 characters between the title and tagline."},
				{Name: "seo.meta_tags", Label: "Extra meta tags", Value: brandingMetaTagsValue(seo["meta_tags"]), Type: "keyvalue", Description: "One name=content pair per line; at most 20 entries."},
				{Name: "seo.canonical", Label: "Canonical origin", Value: fmt.Sprint(seo["canonical"]), Type: "text", Description: "Optional absolute HTTPS origin for canonical and OpenGraph URLs."},
				{Name: "seo.noindex", Label: "Hide from search engines", Value: boolFormValue(brandingBool(seo["noindex"])), Type: "toggle", Description: "Mark every page noindex,nofollow."},
				{Name: "seo.opengraph.enabled", Label: "OpenGraph tags", Value: boolFormValue(brandingBool(openGraph["enabled"])), Type: "toggle", Description: "Include OpenGraph metadata."},
				{Name: "seo.opengraph.type", Label: "OpenGraph type", Value: fmt.Sprint(openGraph["type"]), Type: "text", Description: "The og:type value."},
				{Name: "seo.opengraph.site_name", Label: "OpenGraph site name", Value: fmt.Sprint(openGraph["site_name"]), Type: "text", Description: "Leave empty to use the application title."},
				{Name: "seo.twitter.enabled", Label: "Twitter cards", Value: boolFormValue(brandingBool(twitter["enabled"])), Type: "toggle", Description: "Include Twitter card metadata."},
				{Name: "seo.twitter.card", Label: "Twitter card type", Value: fmt.Sprint(twitter["card"]), Type: "select-twitter-card", Description: "Summary card style."},
				{Name: "seo.twitter.creator", Label: "Twitter creator", Value: fmt.Sprint(twitter["creator"]), Type: "text", Description: "Optional @handle of the content creator."},
				{Name: "theme", Label: "Default theme", Value: fmt.Sprint(ui["theme"]), Type: "select-theme", Description: "The default theme for visitors without a saved preference."},
				{Name: "accent_color", Label: "Accent color", Value: fmt.Sprint(ui["accent"]), Type: "color", Description: "A six-digit hexadecimal color. Leave empty to use the built-in palette."},
			}
		case "privacy":
			view.Title, view.Description, view.CurrentPage = "Privacy", "Configure consent behavior, the privacy notice, and optional cookies.", "privacy"
			view.EditableSettings = []adminSettingsField{
				{Name: "server.privacy.data.sold", Label: "Data sold or shared", Value: boolFormValue(cfg.Privacy.DataSold), Type: "toggle", Description: "Show the applicable data-sale and sharing notice."},
				{Name: "server.privacy.consent.show_until_acknowledged", Label: "Require consent acknowledgment", Value: boolFormValue(cfg.Privacy.Consent.ShowUntilAcknowledged), Type: "toggle", Description: "Keep the consent notice visible until the visitor makes a choice."},
				{Name: "server.privacy.consent.message", Label: "Consent message", Value: cfg.Privacy.Consent.Message, Type: "textarea", Description: "The consent message shown when data is not sold or shared."},
				{Name: "server.privacy.consent.message_if_sold", Label: "Sharing consent message", Value: cfg.Privacy.Consent.MessageIfSold, Type: "textarea", Description: "The consent message shown when data is sold or shared."},
				{Name: "server.privacy.consent.policy.text", Label: "Policy link text", Value: cfg.Privacy.Consent.PolicyText, Type: "text", Description: "The visible text for the privacy policy link."},
				{Name: "server.privacy.consent.policy.url", Label: "Policy URL", Value: cfg.Privacy.Consent.PolicyURL, Type: "text", Description: "A local path or absolute HTTPS privacy policy URL."},
				{Name: "server.privacy.consent.policy.version", Label: "Policy version", Value: cfg.Privacy.Consent.PolicyVersion, Type: "text", Description: "The policy version used to request renewed consent."},
				{Name: "server.privacy.consent.buttons.decline", Label: "Decline button", Value: cfg.Privacy.Consent.DeclineText, Type: "text", Description: "Text on the consent decline button."},
				{Name: "server.privacy.consent.buttons.accept", Label: "Accept button", Value: cfg.Privacy.Consent.AcceptText, Type: "text", Description: "Text on the consent acceptance button."},
				{Name: "server.privacy.consent.show_preferences", Label: "Show cookie preferences", Value: boolFormValue(cfg.Privacy.Consent.ShowPreferences), Type: "toggle", Description: "Offer a visitor control for optional cookie categories."},
				{Name: "server.privacy.consent.preferences_text", Label: "Preferences link text", Value: cfg.Privacy.Consent.PreferencesText, Type: "text", Description: "Text used for the cookie preferences control."},
				{Name: "server.privacy.cookies.preferences.enabled", Label: "Optional preference cookies", Value: boolFormValue(cfg.Privacy.Cookies.PreferencesEnabled), Type: "toggle", Description: "Allow optional cookies that remember visitor preferences after consent."},
				{Name: "server.privacy.cookies.analytics.enabled", Label: "Analytics cookies", Value: boolFormValue(cfg.Privacy.Cookies.AnalyticsEnabled), Type: "toggle", Description: "Allow analytics cookies after the visitor consents."},
			}
		case "updates":
			view.Title, view.Description, view.CurrentPage = "Updates", "Review the release channel and update policy for this server.", "updates"
			view.EditableSettings = []adminSettingsField{
				{Name: "branch", Label: "Release channel", Value: configuredUpdateBranch(cfg.Server.Update.Branch), Type: "select-update-channel", Description: "Stable releases, cumulative beta releases, or the rolling devel channel."},
				{Name: "auto_install", Label: "Install scheduled updates automatically", Value: boolFormValue(cfg.Server.Update.AutoInstall), Type: "toggle", Description: "admin.configuration.updates.scheduled_updates_auto_install_help"},
				{Name: "defer_days", Label: "Release delay (days)", Value: strconv.Itoa(cfg.Server.Update.DeferDays), Type: "number", Description: "Scheduled stable and beta checks wait 0 to 365 days after publication. Manual checks ignore this delay."},
				{Name: "cli_min_version", Label: "Minimum CLI version", Value: cfg.Server.Update.CLIMinVersion, Type: "text", Description: "Optional minimum version in the selected channel's format."},
				{Name: "agent_min_version", Label: "Minimum agent version", Value: cfg.Server.Update.AgentMinVersion, Type: "text", Description: "Optional minimum version in the selected channel's format."},
			}
		case "notifications":
			view.Title, view.Description, view.CurrentPage = "Notifications", "Configure which server events send notification emails.", "notifications"
			n := cfg.Server.Notifications
			view.EditableSettings = []adminSettingsField{
				{Name: "notifications.backup_success", Label: "admin.configuration.notifications.backup_success", Value: boolFormValue(n.BackupSuccess), Type: "toggle", Description: "admin.configuration.notifications.backup_success_help"},
				{Name: "notifications.backup_failure", Label: "admin.configuration.notifications.backup_failure", Value: boolFormValue(n.BackupFailure), Type: "toggle", Description: "admin.configuration.notifications.backup_failure_help"},
				{Name: "notifications.ssl_expiring", Label: "admin.configuration.notifications.ssl_expiring", Value: boolFormValue(n.SSLExpiring), Type: "toggle", Description: "admin.configuration.notifications.ssl_expiring_help"},
				{Name: "notifications.ssl_expiring_days", Label: "admin.configuration.notifications.ssl_expiring_days", Value: strconv.Itoa(n.SSLExpiringDays), Type: "select-notification-days", Description: "admin.configuration.notifications.ssl_expiring_days_help"},
				{Name: "notifications.ssl_renewal_failed", Label: "admin.configuration.notifications.ssl_renewal_failed", Value: boolFormValue(n.SSLRenewalFailed), Type: "toggle", Description: "admin.configuration.notifications.ssl_renewal_failed_help"},
				{Name: "notifications.security_alerts", Label: "admin.configuration.notifications.security_alerts", Value: boolFormValue(n.SecurityAlerts), Type: "toggle", Description: "admin.configuration.notifications.security_alerts_help"},
				{Name: "notifications.update_available", Label: "admin.configuration.notifications.update_available", Value: boolFormValue(n.UpdateAvailable), Type: "toggle", Description: "admin.configuration.notifications.update_available_help"},
			}
		case "security":
			view.Title, view.Description, view.CurrentPage = "Security overview", "Security controls currently configured for this server.", "security"
			view.Fields = []adminConfigurationField{
				{Label: "Admin route", Value: "/server/" + cfg.Server.AdminPath, Description: "The configured administrative route segment."},
				{Label: "Rate limiting", Value: boolState(cfg.RateLimit.Enabled), Description: "Rate limiting status. This page does not provide an enable switch."},
				{Label: "Requests per window", Value: strconv.Itoa(cfg.RateLimit.Requests), Description: "Configured request limit."},
				{Label: "Rate limit window", Value: durationString(cfg.RateLimit.Window), Description: "Configured rate-limit window."},
				{Label: "Trusted IP addresses", Value: joinOrNone(cfg.Security.TrustedIPs), Description: "Addresses configured as trusted security sources."},
				{Label: "CORS origins", Value: cfg.Server.WebCORS, Description: "Origins configured by web.cors."},
				{Label: "Passkeys", Value: boolState(cfg.Security.PasskeysEnabled), Description: "Whether passkey authentication is enabled."},
			}
		case "auth":
			view.Title, view.Description, view.CurrentPage = "Authentication configuration", "Authentication capabilities and current server settings.", "auth"
			policy := cfg.Security.Password
			view.EditableSettings = []adminSettingsField{
				{Name: "password.min_length", Label: "Minimum password length", Value: strconv.Itoa(policy.MinLength), Type: "number", Description: "The minimum number of characters required for account passwords."},
				{Name: "password.require_uppercase", Label: "Require uppercase", Value: boolFormValue(policy.RequireUppercase), Type: "toggle", Description: "Require at least one uppercase letter."},
				{Name: "password.require_lowercase", Label: "Require lowercase", Value: boolFormValue(policy.RequireLowercase), Type: "toggle", Description: "Require at least one lowercase letter."},
				{Name: "password.require_number", Label: "Require a number", Value: boolFormValue(policy.RequireNumber), Type: "toggle", Description: "Require at least one number."},
				{Name: "password.require_special", Label: "Require a special character", Value: boolFormValue(policy.RequireSpecial), Type: "toggle", Description: "Require at least one special character."},
			}
			view.Fields = []adminConfigurationField{
				{Label: "Administrator sessions", Value: "30 days maximum", Description: "Server administrator sessions use the configured session policy."},
				{Label: "Two-factor authentication", Value: "TOTP supported", Description: "Administrators can enroll an authenticator from their account security page."},
				{Label: "Passkeys", Value: boolState(cfg.Security.PasskeysEnabled), Description: "Passkey support follows the server security configuration."},
				{Label: "User accounts", Value: boolState(cfg.Users.Enabled), Description: "Whether regular user accounts are enabled."},
				{Label: "Registration email verification", Value: boolState(cfg.Users.RequireEmailVerification), Description: "Whether registration requires email verification."},
				{Label: "Email verification lifetime", Value: durationString(cfg.Auth.EmailVerifyTTL), Description: "Configured email verification token lifetime."},
				{Label: "Password reset lifetime", Value: durationString(cfg.Auth.PasswordResetTTL), Description: "Configured password reset token lifetime."},
			}
		case "profile":
			var current model.ServerAdmin
			if err := db.First(&current, admin.ID).Error; err != nil {
				http.Error(w, "Administrator profile unavailable", http.StatusInternalServerError)
				return
			}
			totpEnabled, err := model.HasEnabledTOTP(db, "server_admin", current.ID)
			if err != nil {
				http.Error(w, "Administrator profile unavailable", http.StatusInternalServerError)
				return
			}
			view.Email, view.EmailVerified = current.Email, current.EmailVerified
			if cookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
				view.RevealedToken = consumeAdminTokenReveal(db, current.ID, cookie.Value, cfg)
			}
			view.NotificationEmail, view.NotificationVerified = current.NotificationEmail, current.NotificationEmailVerified
			view.UseAccountEmail, view.TOTPEnabled = current.NotificationEmail == "", totpEnabled
			view.Title, view.Description, view.CurrentPage = "Your administrator account", "Review your own administrator account and security controls.", "profile"
			view.Fields = []adminConfigurationField{
				{Label: "Username", Value: admin.Username, Description: "Your administrator account name."},
				{Label: "Account email", Value: configuredOrNone(current.Email), Description: emailVerificationState(current.Email, current.EmailVerified)},
				{Label: "Notification email", Value: configuredOrNone(current.NotificationEmail), Description: emailVerificationState(current.NotificationEmail, current.NotificationEmailVerified)},
				{Label: "Account type", Value: adminAccountType(admin.IsPrimary), Description: "Your role in the server administration system."},
				{Label: "Account status", Value: adminAccountStatus(admin.IsActive), Description: "Your current sign-in status."},
				{Label: "Last sign-in", Value: adminLastLogin(r, admin.LastLogin, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), Description: "The last successful sign-in recorded for this account."},
			}
		default:
			http.NotFound(w, r)
			return
		}
		localizeAdminConfigurationView(&view)
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func brandingBool(value any) bool {
	result, _ := value.(bool)
	return result
}

func brandingListValue(value any) string {
	items := []string{}
	switch list := value.(type) {
	case []string:
		items = append(items, list...)
	case []any:
		for _, item := range list {
			if text, ok := item.(string); ok {
				items = append(items, text)
			}
		}
	}
	return strings.Join(items, ", ")
}

func brandingMetaTagsValue(value any) string {
	tags := map[string]string{}
	switch values := value.(type) {
	case map[string]string:
		tags = values
	case map[string]any:
		for key, item := range values {
			if text, ok := item.(string); ok {
				tags[key] = text
			}
		}
	}
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, key+"="+tags[key])
	}
	return strings.Join(lines, "\n")
}

func localizeAdminConfigurationView(view *adminConfigurationView) {
	language := view.Language
	view.Title = adminConfigurationTranslate(language, "titles", view.Title)
	view.Description = adminConfigurationTranslate(language, "descriptions", view.Description)
	view.Notice = adminConfigurationTranslate(language, "messages", view.Notice)
	for index := range view.Fields {
		view.Fields[index].Label = adminConfigurationTranslate(language, "descriptions", view.Fields[index].Label)
		view.Fields[index].Description = adminConfigurationTranslate(language, "descriptions", view.Fields[index].Description)
		view.Fields[index].Value = adminConfigurationValue(language, view.Fields[index].Value)
	}
	for index := range view.EditableSettings {
		view.EditableSettings[index].Label = adminConfigurationTranslate(language, "descriptions", view.EditableSettings[index].Label)
		view.EditableSettings[index].Description = adminConfigurationTranslate(language, "descriptions", view.EditableSettings[index].Description)
	}
}

func adminConfigurationValue(language, value string) string {
	if value == "" {
		return value
	}
	for _, category := range []string{"values", "descriptions"} {
		key := "admin.configuration." + category + "." + adminConfigurationSlug(value)
		translated := i18n.Translate(language, key)
		if translated != key {
			return translated
		}
	}
	return value
}

func adminConfigurationTranslate(language, category, text string) string {
	if text == "" {
		return text
	}
	if strings.HasPrefix(text, "admin.configuration.") {
		return i18n.Translate(language, text)
	}
	key := "admin.configuration." + category + "." + adminConfigurationSlug(text)
	return i18n.Translate(language, key)
}

func adminConfigurationSlug(text string) string {
	var slug strings.Builder
	separator := false
	for _, value := range strings.ToLower(text) {
		if value >= 'a' && value <= 'z' || value >= '0' && value <= '9' {
			if separator && slug.Len() > 0 {
				slug.WriteByte('_')
			}
			separator = false
			slug.WriteRune(value)
		} else {
			separator = true
		}
	}
	return strings.Trim(slug.String(), "_")
}

func emailVerificationState(address string, verified bool) string {
	if address == "" {
		return "No address is configured."
	}
	if verified {
		return "Verified."
	}
	return "Not verified."
}

func safeOriginHost(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		if strings.TrimSpace(value) == "" {
			return "Not configured"
		}
		return "Invalid or incomplete origin"
	}
	return parsed.Host
}

func configuredOrNone(value string) string {
	if strings.TrimSpace(value) == "" {
		return "Not configured"
	}
	return value
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "None configured"
	}
	return strings.Join(values, ", ")
}

func durationString(value time.Duration) string {
	if value <= 0 {
		return "Not configured"
	}
	return value.String()
}

func boolState(value bool) string {
	if value {
		return "Enabled"
	}
	return "Disabled"
}

func boolFormValue(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func adminAccountType(primary bool) string {
	if primary {
		return "Primary administrator"
	}
	return "Administrator"
}

func adminAccountStatus(active bool) string {
	if active {
		return "Active"
	}
	return "Disabled"
}

func adminLastLogin(r *http.Request, value *time.Time, language, timezone string, tor bool, serverTimezone ...string) string {
	if value == nil || value.IsZero() {
		return "No successful sign-in recorded"
	}
	return formatTimeForRequest(r, *value, language, timezone, tor, serverTimezone...)
}
