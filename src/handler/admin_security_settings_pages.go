package handler

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

type securityFormField struct {
	Name, Label, Kind, Value string
	Checked                  bool
}
type securitySettingsPage struct {
	adminPageView
	Fields      []securityFormField
	Methods     []securityFormField
	IsRateLimit bool
}

// AdminSecuritySettingsPage serves either documented security configuration form.
func AdminSecuritySettingsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, rateLimit bool) http.HandlerFunc {
	filename := "server/template/page/admin_security_settings.tmpl"
	if rateLimit {
		filename = "server/template/page/admin_rate_limits.tmpl"
	}
	page, pageErr := parseAdminShellPage(assets, filename)
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Security settings are unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Security settings page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		if r.Method == http.MethodPost {
			status := applySecuritySettingsForm(w, r, cfg, rateLimit)
			code := "saved"
			if status != http.StatusOK {
				code = "failed"
				if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
					code = "invalid"
				}
			}
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice="+url.QueryEscape(code), http.StatusSeeOther)
			return
		}
		titleKey := "admin.security_settings.title"
		if rateLimit {
			titleKey = "admin.security_settings.ratelimit_title"
		}
		view := securitySettingsPage{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, titleKey)), IsRateLimit: rateLimit}
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		values := securitySettingsView(cfg)
		if rateLimit {
			values = rateLimitSettingsView(cfg)
		}
		view.Fields = securityFields(values, rateLimit, language)
		view.Methods = methodFields(values, rateLimit, language)
		if r.URL.Query().Get("notice") == "saved" {
			view.Notice = i18n.Translate(language, "admin.security_settings.saved")
		} else if r.URL.Query().Get("notice") == "invalid" {
			view.Error = i18n.Translate(language, "admin.security_settings.invalid")
		} else if r.URL.Query().Get("notice") == "failed" {
			view.Error = i18n.Translate(language, "admin.security_settings.failed")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func applySecuritySettingsForm(w http.ResponseWriter, r *http.Request, cfg *config.Config, rateLimit bool) int {
	r.Body = http.MaxBytesReader(w, r.Body, adminSecuritySettingsBodyLimit)
	if err := r.ParseForm(); err != nil {
		return http.StatusBadRequest
	}
	var patch map[string]any
	if rateLimit {
		patch = parseRateLimitForm(r)
	} else {
		patch = parseSecurityForm(r)
	}
	if len(patch) == 0 {
		return http.StatusBadRequest
	}
	schema := securitySettingsSchema
	applyPatch := patch
	if rateLimit {
		schema = rateLimitSettingsSchema
		applyPatch = map[string]any{"rate_limit": patch}
	}
	if _, ok := validateAdminSettingsPatch(patch, schema, ""); !ok {
		return http.StatusUnprocessableEntity
	}
	if err := config.ApplyAdminSecuritySettings(cfg, applyPatch); err != nil {
		return http.StatusInternalServerError
	}
	return http.StatusOK
}

func parseSecurityForm(r *http.Request) map[string]any {
	number := func(key string) any {
		n, err := strconv.Atoi(r.FormValue(key))
		if err != nil {
			return nil
		}
		return n
	}
	text := func(key string) string { return strings.TrimSpace(r.FormValue(key)) }
	boolean := func(key string) bool { return r.FormValue(key) == "on" }
	methods := []any{}
	for _, m := range r.Form["cors.methods"] {
		methods = append(methods, m)
	}
	origins := []any{}
	for _, line := range strings.Split(r.FormValue("cors.origins"), "\n") {
		if v := strings.TrimSpace(line); v != "" {
			origins = append(origins, v)
		}
	}
	class := func(prefix string) map[string]any {
		return map[string]any{"requests": number(prefix + ".requests"), "window": number(prefix + ".window")}
	}
	lock := map[string]any{}
	for _, key := range []string{"soft_lock_attempts", "hard_lock_attempts", "permanent_lock_attempts"} {
		lock[key] = number("security.account_lockout." + key)
	}
	for _, key := range []string{"soft_lock_window", "soft_lock_duration", "hard_lock_window", "hard_lock_duration", "permanent_lock_window"} {
		lock[key] = text("security.account_lockout." + key)
	}
	return map[string]any{
		"admin_path": text("admin_path"), "rate_limit": map[string]any{"read": class("rate_limit.read"), "write": class("rate_limit.write"), "health": class("rate_limit.health"), "global_burst": number("rate_limit.global_burst")},
		"cors": map[string]any{"enabled": boolean("cors.enabled"), "origins": origins, "methods": methods}, "csp": map[string]any{"enabled": boolean("csp.enabled")},
		"hsts": map[string]any{"enabled": boolean("hsts.enabled"), "max_age": text("hsts.max_age"), "include_subdomains": boolean("hsts.include_subdomains"), "preload": boolean("hsts.preload")}, "security": map[string]any{"account_lockout": lock},
		"ip_block": map[string]any{"enabled": boolean("ip_block.enabled"), "escalation": boolean("ip_block.escalation"), "first_duration": text("ip_block.first_duration"), "max_duration": text("ip_block.max_duration")},
	}
}

func parseRateLimitForm(r *http.Request) map[string]any {
	number := func(key string) any {
		n, err := strconv.Atoi(r.FormValue(key))
		if err != nil {
			return nil
		}
		return n
	}
	class := func(prefix string) map[string]any {
		return map[string]any{"requests": number(prefix + ".requests"), "window": number(prefix + ".window")}
	}
	result := map[string]any{}
	for _, name := range []string{"read", "write", "health", "strict", "file_upload"} {
		result[name] = class(name)
	}
	result["global_burst"] = number("global_burst")
	result["auth_failures"] = map[string]any{"requests": number("auth_failures.requests"), "window": number("auth_failures.window"), "prefix_requests": number("auth_failures.prefix_requests"), "global_requests": number("auth_failures.global_requests")}
	result["auth"] = map[string]any{"login": class("auth.login"), "password_reset": class("auth.password_reset"), "registration": class("auth.registration")}
	return result
}

func securityFields(values map[string]any, rate bool, language string) []securityFormField {
	rows := []securityFormField{}
	add := func(name, label, kind string, value any) {
		rows = append(rows, securityFormField{Name: name, Label: i18n.Translate(language, "admin.security_settings.field."+label), Kind: kind, Value: fmt.Sprint(value)})
	}
	get := func(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
	addClass := func(prefix, label string, m map[string]any) {
		add(prefix+".requests", label+"_requests", "number", m["requests"])
		add(prefix+".window", label+"_window", "number", m["window"])
	}
	if rate {
		for _, name := range []string{"read", "write", "health", "strict", "file_upload"} {
			addClass(name, name, get(values, name))
		}
		add("global_burst", "global_burst", "number", values["global_burst"])
		af := get(values, "auth_failures")
		for _, k := range []string{"requests", "window", "prefix_requests", "global_requests"} {
			add("auth_failures."+k, "auth_failures_"+k, "number", af[k])
		}
		auth := get(values, "auth")
		for _, n := range []string{"login", "password_reset", "registration"} {
			addClass("auth."+n, "auth_"+n, get(auth, n))
		}
		return rows
	}
	add("admin_path", "admin_path", "text", values["admin_path"])
	rl := get(values, "rate_limit")
	for _, n := range []string{"read", "write", "health"} {
		addClass("rate_limit."+n, "rate_"+n, get(rl, n))
	}
	add("rate_limit.global_burst", "global_burst", "number", rl["global_burst"])
	hsts := get(values, "hsts")
	rows = append(rows, securityFormField{Name: "hsts.enabled", Label: i18n.Translate(language, "admin.security_settings.field.hsts_enabled"), Kind: "checkbox", Checked: hsts["enabled"] == true})
	add("hsts.max_age", "hsts_max_age", "text", hsts["max_age"])
	rows = append(rows, securityFormField{Name: "hsts.include_subdomains", Label: i18n.Translate(language, "admin.security_settings.field.hsts_include_subdomains"), Kind: "checkbox", Checked: hsts["include_subdomains"] == true})
	rows = append(rows, securityFormField{Name: "hsts.preload", Label: i18n.Translate(language, "admin.security_settings.field.hsts_preload"), Kind: "checkbox", Checked: hsts["preload"] == true})
	lock := get(get(values, "security"), "account_lockout")
	for _, k := range []string{"soft_lock_attempts", "soft_lock_window", "soft_lock_duration", "hard_lock_attempts", "hard_lock_window", "hard_lock_duration", "permanent_lock_attempts", "permanent_lock_window"} {
		kind := "number"
		if strings.Contains(k, "window") || strings.Contains(k, "duration") {
			kind = "text"
		}
		add("security.account_lockout."+k, "lockout_"+k, kind, lock[k])
	}
	block := get(values, "ip_block")
	rows = append(rows, securityFormField{Name: "ip_block.enabled", Label: i18n.Translate(language, "admin.security_settings.field.ip_block_enabled"), Kind: "checkbox", Checked: block["enabled"] == true})
	rows = append(rows, securityFormField{Name: "ip_block.escalation", Label: i18n.Translate(language, "admin.security_settings.field.ip_block_escalation"), Kind: "checkbox", Checked: block["escalation"] == true})
	add("ip_block.first_duration", "ip_block_first_duration", "text", block["first_duration"])
	add("ip_block.max_duration", "ip_block_max_duration", "text", block["max_duration"])
	cors := get(values, "cors")
	rows = append(rows, securityFormField{Name: "cors.enabled", Label: i18n.Translate(language, "admin.security_settings.field.cors_enabled"), Kind: "checkbox", Checked: cors["enabled"] == true})
	rows = append(rows, securityFormField{Name: "cors.origins", Label: i18n.Translate(language, "admin.security_settings.field.cors_origins"), Kind: "textarea", Value: strings.Join(anyStrings(cors["origins"]), "\n")})
	rows = append(rows, securityFormField{Name: "csp.enabled", Label: i18n.Translate(language, "admin.security_settings.field.csp_enabled"), Kind: "checkbox", Checked: get(values, "csp")["enabled"] == true})
	return rows
}
func anyStrings(value any) []string {
	result := []string{}
	if values, ok := value.([]string); ok {
		return values
	}
	if values, ok := value.([]any); ok {
		for _, v := range values {
			result = append(result, fmt.Sprint(v))
		}
	}
	return result
}
func methodFields(values map[string]any, rate bool, language string) []securityFormField {
	if rate {
		return nil
	}
	raw := getNested(values, "cors", "methods")
	selected := map[string]bool{}
	for _, m := range anyStrings(raw) {
		selected[m] = true
	}
	out := []securityFormField{}
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		out = append(out, securityFormField{Name: m, Label: m, Kind: "checkbox", Checked: selected[m]})
	}
	return out
}
func getNested(m map[string]any, a, b string) any {
	if n, ok := m[a].(map[string]any); ok {
		return n[b]
	}
	return nil
}
