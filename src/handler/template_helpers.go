package handler

import (
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

func executePageTemplate(writer io.Writer, page *template.Template, data any) error {
	var err error
	executed := false
	shell := ""
	initialLength := 0
	countableWriter, countable := writer.(interface{ Len() int })
	if countable {
		initialLength = countableWriter.Len()
	}
	if page.Lookup("base") != nil {
		shell = "base"
		err = page.ExecuteTemplate(writer, "base", data)
		executed = true
	} else if page.Lookup("layout/public") != nil {
		shell = "layout/public"
		err = page.ExecuteTemplate(writer, "layout/public", data)
		executed = true
	} else if page.Lookup("layout/admin") != nil {
		shell = "layout/admin"
		err = page.ExecuteTemplate(writer, "layout/admin", data)
		executed = true
	} else if page.Name() != "page" && page.Tree != nil {
		err = page.Execute(writer, data)
		executed = true
	} else {
		for _, candidate := range page.Templates() {
			if candidate.Name() != page.Name() && candidate.Tree != nil {
				err = page.ExecuteTemplate(writer, candidate.Name(), data)
				executed = true
				break
			}
		}
	}
	if !executed {
		err = page.Execute(writer, data)
	}
	if err == nil && shell != "" && countable && countableWriter.Len() == initialLength {
		err = fmt.Errorf("template %q rendered no content", shell)
	}
	if err != nil {
		logrus.WithError(err).Error("unable to render server page template")
	}
	return err
}

func parsePublicPageTemplate(assets fs.FS, page string) (*template.Template, error) {
	layout := "server/template/layout/public.tmpl"
	pageName := path.Base(page)
	if strings.HasPrefix(pageName, "user_") && pageName != "user_invites.tmpl" || pageName == "organization_audit.tmpl" || pageName == "public_user_profile.tmpl" || pageName == "public_organization_profile.tmpl" {
		layout = "server/template/layout/account.tmpl"
	}
	parsed, err := template.New("page").Funcs(pageTemplateFuncs()).ParseFS(assets,
		page,
		"server/template/layout/base.tmpl",
		layout,
		"server/template/partial/head.tmpl",
		"server/template/partial/skip_links.tmpl",
		"server/template/partial/banner_dock.tmpl",
		"server/template/partial/toast.tmpl",
		"server/template/partial/confirm_dialog.tmpl",
		"server/template/partial/scripts.tmpl",
		"server/template/partial/public/header.tmpl",
		"server/template/partial/public/actions.tmpl",
		"server/template/partial/public/actions_guest.tmpl",
		"server/template/partial/public/actions_user.tmpl",
		"server/template/partial/public/nav.tmpl",
		"server/template/partial/public/nav_drawer.tmpl",
		"server/template/partial/public/footer.tmpl",
		"server/template/partial/account/subnav.tmpl",
	)
	if err != nil {
		return nil, err
	}
	entry, err := parsed.New("public-shell-entry").Parse(`{{template "layout/public" .}}`)
	if err != nil {
		return nil, err
	}
	return entry, nil
}

func pageTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"t": func(language, key string) string { return i18n.Translate(language, key) },
		"tf": func(language, key string, values ...any) string {
			arguments := make(map[string]string, len(values)/2)
			for index := 0; index+1 < len(values); index += 2 {
				arguments[fmt.Sprint(values[index])] = fmt.Sprint(values[index+1])
			}
			return i18n.TranslateFormat(language, key, arguments)
		},
		"tp": func(language, key string, count int64) string { return i18n.TranslatePlural(language, key, count) },
		"formatTime": func(language, timezone string, tor bool, dateFormat, timeFormat, serverTimezone string, value any) string {
			return i18n.FormatTimeForRequestWithPreferences(templateTimeValue(value), language, timezone, tor, dateFormat, timeFormat, serverTimezone)
		},
		"formatDate": func(language, timezone string, tor bool, dateFormat, serverTimezone string, value any) string {
			return i18n.FormatDateForRequestWithPreferences(templateTimeValue(value), language, timezone, tor, dateFormat, serverTimezone)
		},
		"slice": func(values ...string) []string { return values },
		"healthFeatureEntries": func(values map[string]any) []healthTemplateEntry {
			return orderedHealthEntries(values, []string{"tor", "i2p", "geoip", "cache", "multi_user", "organizations"})
		},
		"healthCheckEntries": func(values map[string]string) []healthTemplateEntry {
			return orderedHealthCheckEntries(values, nil, "en")
		},
		"healthCheckEntriesInOrder": func(values map[string]string, order []string, language string) []healthTemplateEntry {
			return orderedHealthCheckEntries(values, order, language)
		},
		"healthStatusClass": func(status string) string {
			switch status {
			case "healthy":
				return "status-ok"
			case "degraded", "restart_required":
				return "status-warning"
			default:
				return "status-error"
			}
		},
		"healthStatLabel": healthStatLabel,
		"healthCheckClass": func(status string) string {
			switch status {
			case "ok", "active", "healthy", "enabled":
				return "status-ok"
			case "degraded", "starting", "fallback", "unavailable":
				return "status-warning"
			case "disabled":
				return "status-disabled"
			default:
				return "status-error"
			}
		},
		"healthFeatureClass": func(feature any) string {
			switch value := feature.(type) {
			case bool:
				if value {
					return "feature-enabled"
				}
			case string:
				if value == "active" {
					return "feature-enabled"
				}
			case map[string]any:
				if value["enabled"] == true {
					return "feature-enabled"
				}
			}
			return "feature-disabled"
		},
		"healthFeatureStatus": func(feature any) string {
			switch value := feature.(type) {
			case bool:
				if value {
					return "enabled"
				}
				return "disabled"
			case string:
				return value
			case map[string]any:
				if status, ok := value["status"].(string); ok && status != "" {
					return status
				}
				if fallback, ok := value["fallback"].(bool); ok && fallback {
					return "degraded"
				}
				return "ok"
			default:
				return "unknown"
			}
		},
		"healthFeatureHostname": func(name string, feature any) string {
			if name != "tor" && name != "i2p" {
				return ""
			}
			if value, ok := feature.(map[string]any); ok {
				if hostname, ok := value["hostname"].(string); ok && value["enabled"] == true {
					return hostname
				}
			}
			return ""
		},
		"healthFeatureID": func(name string) string {
			if name == "i2p" {
				return "i2p-b32-address"
			}
			return "tor-onion-address"
		},
		"path": func(view any, target string) string {
			return templatePath(templateBaseURL(view), target)
		},
		"asset": func(view any, target string) string {
			value := templatePath(templateBaseURL(view), target)
			parsed, err := url.Parse(value)
			if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
				return ""
			}
			query := parsed.Query()
			query.Set("v", server.AssetStamp())
			parsed.RawQuery = query.Encode()
			return parsed.String()
		},
	}
}

func templateTimeValue(value any) time.Time {
	switch typed := value.(type) {
	case time.Time:
		return typed
	case *time.Time:
		if typed != nil {
			return *typed
		}
	}
	return time.Time{}
}

func formatTimeForRequest(r *http.Request, value time.Time, language, timezone string, tor bool, serverTimezone ...string) string {
	preference := middleware.GetDisplayFormatPreference(r.Context())
	return i18n.FormatTimeForRequestWithPreferences(value, language, timezone, tor, preference.DateFormat, preference.TimeFormat, serverTimezone...)
}

func formatDateForRequest(r *http.Request, value time.Time, language, timezone string, tor bool, serverTimezone ...string) string {
	preference := middleware.GetDisplayFormatPreference(r.Context())
	return i18n.FormatDateForRequestWithPreferences(value, language, timezone, tor, preference.DateFormat, serverTimezone...)
}

func formatTimeInZoneForRequest(r *http.Request, value time.Time, language string, zone *time.Location) string {
	preference := middleware.GetDisplayFormatPreference(r.Context())
	return i18n.FormatTimeInZoneWithPreferences(value, language, zone, preference.DateFormat, preference.TimeFormat)
}

func formatDateInZoneForRequest(r *http.Request, value time.Time, language string, zone *time.Location) string {
	preference := middleware.GetDisplayFormatPreference(r.Context())
	return i18n.FormatDateInZoneWithPreference(value, language, zone, preference.DateFormat)
}

type healthTemplateEntry struct {
	Name  string
	Label string
	Value any
}

func orderedHealthCheckEntries(values map[string]string, order []string, language string) []healthTemplateEntry {
	keys := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, key := range append([]string{"database", "cache", "disk", "scheduler", "tor", "i2p"}, order...) {
		if _, exists := values[key]; !exists {
			continue
		}
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	extra := make([]string, 0, len(values)-len(keys))
	for key := range values {
		if _, exists := seen[key]; !exists {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	keys = append(keys, extra...)
	entries := make([]healthTemplateEntry, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, healthTemplateEntry{Name: key, Label: healthCheckLabel(language, key), Value: values[key]})
	}
	return entries
}

func orderedHealthEntries(values map[string]any, priority []string) []healthTemplateEntry {
	entries := make([]healthTemplateEntry, 0, len(values))
	used := make(map[string]struct{}, len(values))
	for _, name := range priority {
		if value, ok := values[name]; ok {
			entries = append(entries, healthTemplateEntry{Name: name, Value: value})
			used[name] = struct{}{}
		}
	}
	extra := make([]string, 0, len(values)-len(entries))
	for name := range values {
		if _, ok := used[name]; !ok {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		entries = append(entries, healthTemplateEntry{Name: name, Value: values[name]})
	}
	return entries
}

func templateBaseURL(view any) string {
	value := reflect.ValueOf(view)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return ""
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return ""
	}
	if value.Kind() == reflect.Map {
		field := value.MapIndex(reflect.ValueOf("BaseURL"))
		for field.IsValid() && (field.Kind() == reflect.Interface || field.Kind() == reflect.Pointer) {
			if field.IsNil() {
				return ""
			}
			field = field.Elem()
		}
		if field.IsValid() && field.Kind() == reflect.String {
			return field.String()
		}
		return ""
	}
	if value.Kind() == reflect.Struct {
		field := value.FieldByName("BaseURL")
		if field.IsValid() && field.Kind() == reflect.String && field.CanInterface() {
			return field.String()
		}
	}
	return ""
}

func pageTemplateData(view any, baseURL string, runtimeConfig ...*config.Config) map[string]any {
	data := make(map[string]any)
	var cfg *config.Config
	if len(runtimeConfig) > 0 {
		cfg = runtimeConfig[0]
	}
	value := reflect.ValueOf(view)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			break
		}
		value = value.Elem()
	}
	if value.IsValid() && value.Kind() == reflect.Map {
		iter := value.MapRange()
		for iter.Next() {
			if iter.Key().Kind() == reflect.String && iter.Value().CanInterface() {
				data[iter.Key().String()] = iter.Value().Interface()
			}
		}
	} else if value.IsValid() && value.Kind() == reflect.Struct {
		typeOf := value.Type()
		collectPromotedTemplateFields(data, value, typeOf)
		for index := 0; index < value.NumField(); index++ {
			field := value.Field(index)
			if typeOf.Field(index).IsExported() && field.CanInterface() {
				data[typeOf.Field(index).Name] = field.Interface()
			}
		}
	}
	if baseURL == "" {
		baseURL = templateBaseURL(view)
	}
	data["BaseURL"] = baseURL
	settings := loadToastRuntimeSettings(cfg)
	data["ToastDuration"] = settings.Duration
	data["ToastWarningDuration"] = settings.WarningDuration
	runtimeURL, _ := url.Parse(templatePath(baseURL, "/static/css/runtime.css"))
	if runtimeURL != nil {
		query := runtimeURL.Query()
		query.Set("v", runtimeCSSVersion(settings))
		runtimeURL.RawQuery = query.Encode()
		data["RuntimeCSSURL"] = runtimeURL.String()
	}
	if language, ok := data["Language"].(string); ok {
		data["Lang"] = language
	} else if language, ok := data["Lang"].(string); ok {
		data["Language"] = language
	}
	return data
}

func publicShellTemplateData(view any, cfg *config.Config, r *http.Request, title, description string) map[string]any {
	data := pageTemplateData(view, resolvedBaseURL(r, cfg), cfg)
	language := accountLanguage(cfg, r)
	data["Language"] = language
	data["Lang"] = language
	addRedirectFlash(data, r, language)
	data["Dir"] = languageDirection(language)
	if locale, ok := i18n.LocaleFor(language); ok {
		data["LanguageName"] = locale.NativeName
	}
	user := middleware.GetUserFromContext(r.Context())
	preference := middleware.GetDisplayFormatPreference(r.Context())
	data["Timezone"] = ""
	data["DateFormat"] = preference.DateFormat
	data["TimeFormat"] = preference.TimeFormat
	data["ServerTimezone"] = "America/New_York"
	if cfg != nil && cfg.Server.Timezone != "" {
		data["ServerTimezone"] = cfg.Server.Timezone
	}
	data["Tor"] = middleware.IsTorRequest(r) || middleware.IsI2PRequest(r)
	torAddress, i2pAddress := middleware.OverlayAddresses(r)
	if cfg != nil && cfg.Server.Tor.Expose {
		data["OnionAddress"] = torAddress
	} else {
		data["OnionAddress"] = ""
	}
	if cfg != nil && cfg.Server.I2P.Enabled && cfg.Server.I2P.Expose {
		data["I2PAddress"] = i2pAddress
	} else {
		data["I2PAddress"] = ""
	}
	dataString := func(name string) string {
		value, ok := data[name]
		if !ok || value == nil {
			return ""
		}
		return fmt.Sprint(value)
	}
	data["TorEnabled"] = torAddress != ""
	data["TorExpose"] = cfg != nil && cfg.Server.Tor.Expose
	data["TorRunning"] = dataString("OnionAddress") != ""
	data["I2PEnabled"] = cfg != nil && cfg.Server.I2P.Enabled && cfg.Server.I2P.Expose
	data["I2PRunning"] = dataString("I2PAddress") != ""
	if cfg != nil {
		data["FooterBuildDate"] = formatFooterBuildDate(cfg.BuildEpoch, cfg.Server.Timezone)
		if dataString("Version") == "" {
			data["Version"] = cfg.Version
		}
	}
	data["SignedIn"] = user != nil
	data["SignedInUsername"] = ""
	data["SignedInAvatarURL"] = ""
	data["NotificationCount"] = int64(0)
	data["Notifications"] = []middleware.NotificationSummaryItem{}
	data["NotificationCenterPath"] = "/users/notifications"
	data["NotificationReadAllPath"] = "/users/notifications/read-all"
	if user != nil {
		data["Timezone"] = user.Timezone
		data["SignedInUsername"] = user.Username
		if user.AvatarType == "upload" && user.AvatarURL != "" {
			data["SignedInAvatarURL"] = fmt.Sprintf("/uploads/avatars/user_%d_256.png", user.ID)
		}
		if summary, ok := middleware.GetNotificationSummary(r.Context()); ok {
			data["NotificationCount"] = summary.Count
			data["Notifications"] = summary.Notifications
			data["NotificationCenterPath"] = summary.CenterPath
			data["NotificationReadAllPath"] = summary.ReadAllPath
		}
	}
	data["LoginEnabled"] = cfg != nil && cfg.Users.Enabled && user == nil
	data["RegistrationEnabled"] = cfg != nil && cfg.Users.Enabled && cfg.Users.RegistrationMode != "private" && user == nil
	csrf := middleware.CSRFTokenFromContext(r)
	if csrf == "" {
		if cookie, err := r.Cookie("csrf_token"); err == nil {
			csrf = cookie.Value
		}
	}
	data["CSRF"] = csrf
	data["Theme"] = accountTheme(r, user)
	data["RuntimeCSSURL"] = runtimeCSSURL(r, cfg)
	if cfg != nil {
		data["ToastDuration"] = cfg.Server.Notifications.WebUI.Duration
		data["ToastWarningDuration"] = cfg.Server.Notifications.WebUI.WarningDuration
	} else {
		data["ToastDuration"] = 3
		data["ToastWarningDuration"] = 5
	}
	data["NextTheme"] = nextPublicTheme(fmt.Sprint(data["Theme"]))
	data["Mode"] = "profile"
	data["Title"] = title
	data["PageDescription"] = description
	data["Canonical"] = NewPublicPages(cfg, nil, server.Assets).buildURL(r, r.URL.Path)
	data["Robots"] = "index,follow"
	data["Tor"] = middleware.IsTorRequest(r) || middleware.IsI2PRequest(r)
	data["OperatorFooter"] = operatorHTML(cfg, r, "footer", map[string]string{
		"{project_version}": dataString("Version"),
		"{build_datetime}":  dataString("FooterBuildDate"),
		"{onion_address}":   dataString("OnionAddress"),
		"{i2p_address}":     dataString("I2PAddress"),
	})
	return data
}

func operatorHTML(cfg *config.Config, r *http.Request, name string, variables ...map[string]string) template.HTML {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" || (name != "header" && name != "about" && name != "privacy" && name != "terms" && name != "footer") {
		return ""
	}
	settings, err := config.ReadBrandingSettings(cfg.ConfigDir)
	if err != nil {
		logrus.Warnf("branding.content.%s could not be read; using built-in content", name)
		return ""
	}
	serverSettings, _ := settings["server"].(map[string]any)
	branding, _ := serverSettings["branding"].(map[string]any)
	content, _ := branding["content"].(map[string]any)
	entry, _ := content[name].(map[string]any)
	if entry == nil || entry["format"] != "html" {
		if entry != nil {
			logrus.Warnf("branding.content.%s is unusable; using built-in content", name)
		}
		return ""
	}
	body, ok := entry["body"].(string)
	if !ok {
		if localized, mapOK := entry["body"].(map[string]any); mapOK {
			language := accountLanguage(cfg, r)
			body, _ = localized[language].(string)
			if strings.TrimSpace(body) == "" {
				body, _ = localized["default"].(string)
			}
			ok = true
		}
	}
	if !ok || len(body) > 256*1024 {
		logrus.Warnf("branding.content.%s is unusable; using built-in content", name)
		return ""
	}
	if strings.TrimSpace(body) == "" {
		return ""
	}
	values := map[string]string{
		"{current_year}":    strconv.Itoa(time.Now().Year()),
		"{project_name}":    config.InternalName,
		"{project_org}":     config.InternalOrg,
		"{project_version}": cfg.Version,
		"{build_datetime}":  formatFooterBuildDate(cfg.BuildEpoch, cfg.Server.Timezone),
		"{onion_address}":   "",
		"{i2p_address}":     "",
	}
	if len(variables) > 0 {
		for key, value := range variables[0] {
			values[key] = value
		}
	}
	for key, value := range values {
		body = strings.ReplaceAll(body, key, value)
	}
	return template.HTML(sanitizeAdminFooter(body))
}

func formatFooterBuildDate(value, timezone string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var built time.Time
	if epoch, err := strconv.ParseInt(value, 10, 64); err == nil && epoch > 0 {
		built = time.Unix(epoch, 0)
	} else {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
			parsed, err := time.Parse(layout, value)
			if err == nil {
				built = parsed
				break
			}
		}
	}
	if built.IsZero() {
		return ""
	}
	location := time.UTC
	if timezone != "" {
		if configured, err := time.LoadLocation(timezone); err == nil {
			location = configured
		}
	}
	return built.In(location).Format("January 02, 2006 at 15:04:05 MST")
}

func collectPromotedTemplateFields(data map[string]any, value reflect.Value, typeOf reflect.Type) {
	for index := 0; index < typeOf.NumField(); index++ {
		fieldType := typeOf.Field(index)
		if !fieldType.Anonymous {
			continue
		}
		embeddedType := fieldType.Type
		embeddedValue := value.Field(index)
		for embeddedType.Kind() == reflect.Pointer {
			embeddedType = embeddedType.Elem()
			if embeddedValue.IsNil() {
				embeddedValue = reflect.Value{}
				break
			}
			embeddedValue = embeddedValue.Elem()
		}
		if embeddedType.Kind() == reflect.Struct && embeddedValue.IsValid() {
			collectEmbeddedTemplateFields(data, embeddedValue, embeddedType)
		}
	}
}

func collectEmbeddedTemplateFields(data map[string]any, value reflect.Value, typeOf reflect.Type) {
	for index := 0; index < typeOf.NumField(); index++ {
		fieldType := typeOf.Field(index)
		if fieldType.Anonymous && fieldType.Type.Kind() == reflect.Struct {
			collectEmbeddedTemplateFields(data, value, fieldType.Type)
			continue
		}
		if !fieldType.IsExported() {
			continue
		}
		field := value.FieldByName(fieldType.Name)
		if field.IsValid() && field.CanInterface() {
			data[fieldType.Name] = field.Interface()
		}
	}
}

func templatePath(baseURL, target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return ""
	}
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" || baseURL == "/" {
		return parsed.String()
	}
	if !strings.HasPrefix(baseURL, "/") || strings.HasPrefix(baseURL, "//") || strings.ContainsAny(baseURL, "\\?#%\r\n\t ") {
		return parsed.String()
	}
	for _, segment := range strings.Split(baseURL, "/") {
		if segment == ".." {
			return parsed.String()
		}
	}
	prefix := strings.TrimSuffix(path.Clean(baseURL), "/")
	if prefix == "." || prefix == "/" || parsed.Path == prefix || strings.HasPrefix(parsed.Path, prefix+"/") {
		return parsed.String()
	}
	parsed.Path = prefix + parsed.Path
	return parsed.String()
}
