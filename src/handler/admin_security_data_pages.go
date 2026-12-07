package handler

import (
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/securitydata"
	"gorm.io/gorm"
)

type adminBlocklistsPageView struct {
	adminPageView
	Settings     config.BlocklistsConfig
	Sources      []securitydata.BlocklistSourceState
	Total        int
	Blocked      uint64
	CheckIP      string
	CheckRange   string
	CheckLists   []string
	CheckBlocked bool
}

type adminGeoIPPageView struct {
	adminPageView
	GeoIP          config.GeoIPConfig
	Databases      []securitydata.GeoIPDatabase
	DenyText       string
	AllowText      string
	Restrictions   string
	Presets        string
	SelectedPreset string
	SelectedSource string
}

// AdminBlocklistsPage renders and updates blocklist settings and sources.
func AdminBlocklistsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, manager *securitydata.BlocklistManager, action string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_blocklists.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, "Blocklist page unavailable", http.StatusInternalServerError)
			return
		}
		if manager == nil {
			http.Error(w, "Blocklist service is unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			if err := applyBlocklistForm(w, cfg, manager, r, action); err != nil {
				http.Error(w, "Blocklist settings could not be updated", http.StatusUnprocessableEntity)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/network/blocklists?notice=updated"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminBlocklistsPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.network.blocklists_title")), Settings: cfg.Security.Blocklists, Sources: manager.Sources()}
		view.Total, view.Blocked = manager.Summary()
		if db != nil {
			if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
				http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
				return
			}
		}
		if value := strings.TrimSpace(r.URL.Query().Get("check_ip")); value != "" {
			blocked, lists, matchedRange, err := manager.CheckIP(value)
			if err != nil {
				view.Notice = i18n.Translate(language, "admin.network.blocklist_invalid_ip")
			} else {
				view.CheckIP, view.CheckBlocked, view.CheckLists, view.CheckRange = value, blocked, lists, matchedRange
			}
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = i18n.Translate(language, "admin.network.notice.saved")
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func applyBlocklistForm(w http.ResponseWriter, cfg *config.Config, manager *securitydata.BlocklistManager, r *http.Request, action string) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		return err
	}
	settings := cfg.Security.Blocklists
	switch action {
	case "", "settings":
		settings.Enabled = formBool(r, "enabled")
		settings.AutoUpdate = formBool(r, "auto_update")
		settings.LogBlocked = formBool(r, "log_blocked")
		settings.Action = strings.TrimSpace(r.FormValue("action"))
		settings.RejectMessage = r.FormValue("reject_message")
		if err := config.ValidateBlocklists(settings); err != nil {
			return err
		}
		if err := persistBlocklists(cfg, settings); err != nil {
			return err
		}
		cfg.Security.Blocklists = settings
		manager.ReplaceConfig(settings)
	case "source-create":
		enabled := formBool(r, "enabled")
		source := config.BlocklistSourceConfig{ID: strings.TrimSpace(r.FormValue("id")), Type: strings.TrimSpace(r.FormValue("type")), URL: strings.TrimSpace(r.FormValue("url")), Format: strings.TrimSpace(r.FormValue("format")), Enabled: enabled}
		if source.Format == "" {
			source.Format = "auto"
		}
		for _, current := range settings.ExtraSources {
			if current.ID == source.ID {
				return fmt.Errorf("source already exists")
			}
		}
		settings.ExtraSources = append(settings.ExtraSources, source)
		if err := config.ValidateBlocklists(settings); err != nil {
			return err
		}
		if err := persistBlocklists(cfg, settings); err != nil {
			return err
		}
		cfg.Security.Blocklists = settings
		manager.ReplaceConfig(settings)
	case "source-update":
		id := chi.URLParam(r, "id")
		for index := range settings.ExtraSources {
			if settings.ExtraSources[index].ID != id {
				continue
			}
			updated := settings.ExtraSources[index]
			updated.Type, updated.URL, updated.Format = strings.TrimSpace(r.FormValue("type")), strings.TrimSpace(r.FormValue("url")), strings.TrimSpace(r.FormValue("format"))
			updated.Enabled = formBool(r, "enabled")
			if updated.Format == "" {
				updated.Format = "auto"
			}
			if err := manager.ValidateReclassification(id, updated.Type, updated.Format); err != nil {
				return err
			}
			settings.ExtraSources[index] = updated
			if err := config.ValidateBlocklists(settings); err != nil {
				return err
			}
			if err := persistBlocklists(cfg, settings); err != nil {
				return err
			}
			cfg.Security.Blocklists = settings
			manager.ReplaceConfig(settings)
			return nil
		}
		return gorm.ErrRecordNotFound
	case "source-delete":
		id := chi.URLParam(r, "id")
		if r.FormValue("confirm") != id {
			return fmt.Errorf("source confirmation does not match")
		}
		filtered := make([]config.BlocklistSourceConfig, 0, len(settings.ExtraSources))
		found := false
		for _, source := range settings.ExtraSources {
			if source.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, source)
		}
		if !found {
			return gorm.ErrRecordNotFound
		}
		settings.ExtraSources = filtered
		if err := persistBlocklists(cfg, settings); err != nil {
			return err
		}
		cfg.Security.Blocklists = settings
		manager.ReplaceConfig(settings)
	case "update":
		manager.UpdateAll(r.Context(), formBool(r, "force"))
	case "update-source":
		id := chi.URLParam(r, "name")
		if id == "" {
			id = chi.URLParam(r, "id")
		}
		result := manager.UpdateSource(r.Context(), id, formBool(r, "force"))
		if result.Status == "error" {
			return fmt.Errorf("source update failed: %s", result.ErrorCode)
		}
	case "check":
		_, _, _, err := manager.CheckIP(strings.TrimSpace(r.FormValue("ip")))
		return err
	default:
		return fmt.Errorf("unsupported blocklist action")
	}
	return nil
}

// AdminGeoIPPage renders and updates the operator's GeoIP policy.
func AdminGeoIPPage(cfg *config.Config, db *gorm.DB, assets fs.FS, manager *securitydata.GeoIPManager, action string, updateTask ...SecurityDataTaskFunc) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_geoip.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, "GeoIP page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPost {
			if manager == nil {
				http.Error(w, "GeoIP database service is unavailable", http.StatusServiceUnavailable)
				return
			}
			if err := applyGeoIPForm(w, cfg, manager, r, action, updateTask...); err != nil {
				http.Error(w, "GeoIP settings could not be updated", http.StatusUnprocessableEntity)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/network/geoip?notice=updated"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		geo := cfg.GeoIP
		view := adminGeoIPPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.network.geoip_title")), GeoIP: geo, DenyText: strings.Join(geo.DenyCountries, ", "), AllowText: strings.Join(geo.AllowCountries, ", "), Restrictions: formatGeoRestrictions(geo.ContentRestrictions), Presets: formatGeoPresets(geo.Presets)}
		if manager != nil {
			view.Databases = manager.Databases()
		} else {
			view.Databases = securitydata.UnavailableGeoIPDatabases()
		}
		if selected := r.URL.Query().Get("preset"); selected != "" {
			view.SelectedPreset, view.SelectedSource = selected, r.URL.Query().Get("source")
			if codes, ok := geo.Presets[selected]; ok {
				if view.SelectedSource == "allow" {
					view.AllowText = strings.Join(codes, ", ")
				} else {
					view.DenyText = strings.Join(codes, ", ")
				}
			}
		}
		if db != nil {
			if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
				http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
				return
			}
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = i18n.Translate(language, "admin.network.notice.saved")
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func applyGeoIPForm(w http.ResponseWriter, cfg *config.Config, manager *securitydata.GeoIPManager, r *http.Request, action string, updateTask ...SecurityDataTaskFunc) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		return err
	}
	if action == "update" {
		if len(updateTask) > 0 && updateTask[0] != nil {
			return updateTask[0](r.Context())
		} else {
			manager.UpdateAll(r.Context())
		}
		return nil
	}
	value := cfg.GeoIP
	value.DenyCountries = parseCountryForm(r.FormValue("deny_countries"))
	value.AllowCountries = parseCountryForm(r.FormValue("allow_countries"))
	value.UnknownBehavior = r.FormValue("unknown_behavior")
	value.TorBehavior = r.FormValue("tor_behavior")
	restrictions, err := parseGeoRestrictions(r.FormValue("content_restrictions"))
	if err != nil {
		return err
	}
	value.ContentRestrictions = restrictions
	presets, err := parseGeoPresets(r.FormValue("presets"))
	if err != nil {
		return err
	}
	value.Presets = presets
	presetName, presetSource := strings.TrimSpace(r.FormValue("preset_name")), r.FormValue("preset_source")
	if presetName != "" {
		if presetSource != "deny" && presetSource != "allow" {
			return fmt.Errorf("preset source must be deny or allow")
		}
		codes := value.DenyCountries
		if presetSource == "allow" {
			codes = value.AllowCountries
		}
		if value.Presets == nil {
			value.Presets = map[string][]string{}
		}
		value.Presets[presetName] = append([]string(nil), codes...)
	}
	if err := validateGeoIPPolicy(value); err != nil {
		return err
	}
	if err := config.WriteSecurityConfig(cfg.ConfigDir, nil, geoIPConfigMap(value)); err != nil {
		return err
	}
	cfg.GeoIP = value
	manager.ReplaceConfig(value)
	return nil
}

func formBool(r *http.Request, key string) bool {
	values := r.Form[key]
	if len(values) == 0 {
		return false
	}
	value := strings.ToLower(strings.TrimSpace(values[len(values)-1]))
	return value == "1" || value == "true" || value == "on" || value == "yes"
}

func parseCountryForm(value string) []string {
	return splitFormValues(value, ", \t\r\n")
}

func splitFormValues(value, separators string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(separators, r) })
}

func parseGeoRestrictions(value string) (map[string][]string, error) {
	result := map[string][]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		country, resource, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(country) == "" || strings.TrimSpace(resource) == "" {
			return nil, fmt.Errorf("content restriction must use COUNTRY=resource_type:canonical_id")
		}
		result[strings.TrimSpace(country)] = append(result[strings.TrimSpace(country)], strings.TrimSpace(resource))
	}
	return result, nil
}

func parseGeoPresets(value string) (map[string][]string, error) {
	result := map[string][]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, codes, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("preset must use name=CODE,CODE")
		}
		name = strings.TrimSpace(name)
		if _, exists := result[name]; exists {
			return nil, fmt.Errorf("preset name is duplicated")
		}
		result[name] = parseCountryForm(codes)
	}
	return result, nil
}

func formatGeoRestrictions(values map[string][]string) string {
	lines := []string{}
	for key, entries := range values {
		for _, entry := range entries {
			lines = append(lines, key+"="+entry)
		}
	}
	return strings.Join(lines, "\n")
}

func formatGeoPresets(values map[string][]string) string {
	lines := []string{}
	for key, entries := range values {
		lines = append(lines, key+"="+strings.Join(entries, ","))
	}
	return strings.Join(lines, "\n")
}
