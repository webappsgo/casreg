package handler

import (
	"html/template"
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

type adminWebPageView struct {
	adminPageView
	Settings  map[string]any
	Messages  []adminAnnouncement
	PageName  string
	PageNames []string
	Section   string
}

func AdminAnnouncementsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return adminWebPage(cfg, db, assets, "announcements")
}

func AdminFooterPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return adminWebPage(cfg, db, assets, "footer")
}

func AdminPagesPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return adminWebPage(cfg, db, assets, "pages")
}

func AdminWebSettingsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, section string) http.HandlerFunc {
	return adminWebPage(cfg, db, assets, "web/"+section)
}

func AdminPagePreviewWeb(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_page_preview.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		pageName := chi.URLParam(r, "page")
		if admin == nil || r.Method != http.MethodPost || !isAdminEditablePage(pageName) || pageName == "contact" {
			http.NotFound(w, r)
			return
		}
		if templateErr != nil || cfg == nil {
			http.Error(w, "Preview unavailable", http.StatusInternalServerError)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Preview content is invalid", http.StatusBadRequest)
			return
		}
		value := map[string]any{"format": r.FormValue("format"), "body": r.FormValue("body")}
		if err := validateAdminPage(pageName, value); err != nil {
			http.Error(w, "Preview content is invalid", http.StatusUnprocessableEntity)
			return
		}
		body := value["body"].(string)
		var preview template.HTML
		if value["format"] == "html" {
			preview = template.HTML(sanitizeAdminFooter(body))
		} else {
			preview = renderSupportMarkdown(body)
		}
		view := struct {
			adminPageView
			PageName string
			Preview  template.HTML
		}{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.web.preview_title")), PageName: pageName, Preview: preview}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func AdminPageResetWeb(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := chi.URLParam(r, "page")
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil || r.Method != http.MethodPost || !isAdminEditablePage(page) || page == "contact" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil || r.FormValue("confirm") != page {
			redirectAdminWebPage(w, r, cfg, "pages", page, "invalid")
			return
		}
		if err := db.Delete(&model.WebAdminSetting{}, "key = ?", "pages/"+page).Error; err != nil {
			redirectAdminWebPage(w, r, cfg, "pages", page, "invalid")
			return
		}
		auditAdminWebChange(db, r, "pages/"+page)
		redirectAdminWebPage(w, r, cfg, "pages", page, "saved")
	}
}

func adminWebPage(cfg *config.Config, db *gorm.DB, assets fs.FS, section string) http.HandlerFunc {
	templateName := map[string]string{
		"announcements":  "admin_announcements.tmpl",
		"footer":         "admin_footer.tmpl",
		"pages":          "admin_pages_editor.tmpl",
		"web/web":        "admin_web_settings.tmpl",
		"web/robots":     "admin_web_settings.tmpl",
		"web/security":   "admin_web_settings.tmpl",
		"web/well-known": "admin_web_settings.tmpl",
	}[section]
	if templateName == "" {
		templateName = "admin_web_settings.tmpl"
	}
	page, templateErr := parseAdminShellPage(assets, "server/template/page/"+templateName)
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil || cfg == nil {
			http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		name := chi.URLParam(r, "page")
		if r.Method == http.MethodPost {
			if err := saveAdminWebPage(r, cfg, db, section, name); err != nil {
				redirectAdminWebPage(w, r, cfg, section, name, "invalid")
				return
			}
			redirectAdminWebPage(w, r, cfg, section, name, "saved")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		titleKey := map[string]string{
			"announcements": "admin.web.announcements_title", "footer": "admin.web.footer_title",
			"pages": "admin.web.pages_title", "web/web": "admin.web.settings_title",
			"web/robots": "admin.web.robots_title", "web/security": "admin.web.security_title",
			"web/well-known": "admin.web.well_known_title",
		}[section]
		view := adminWebPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, titleKey)), Section: section}
		view.Description = i18n.Translate(language, "admin.web.description")
		view.CurrentPage = map[string]string{"announcements": "announcements", "footer": "footer", "pages": "pages", "web/web": "web", "web/robots": "web", "web/security": "web", "web/well-known": "web"}[section]
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if notice := r.URL.Query().Get("notice"); notice != "" {
			view.Notice = i18n.Translate(language, "admin.web.notice."+notice)
		}
		view.Settings = map[string]any{}
		switch section {
		case "announcements":
			settings, err := readAnnouncementSettings(db)
			if err != nil {
				http.Error(w, "Announcements are unavailable", http.StatusInternalServerError)
				return
			}
			view.Settings = map[string]any{"enabled": settings.Enabled}
			view.Messages = append(settings.Messages, adminAnnouncement{})
		case "footer":
			html, err := readBrandingBody(cfg, "footer", language)
			if err != nil {
				http.Error(w, "Footer settings are unavailable", http.StatusInternalServerError)
				return
			}
			view.Settings = map[string]any{"html": html, "preview": sanitizeAdminFooter(html)}
		case "pages":
			view.PageName = name
			view.PageNames = []string{"about", "privacy", "contact", "help", "terms"}
			if name != "" {
				if !isAdminEditablePage(name) {
					http.NotFound(w, r)
					return
				}
				if err := readAdminWebJSON(db, "pages/"+name, &view.Settings); err != nil {
					http.Error(w, "Page content is unavailable", http.StatusInternalServerError)
					return
				}
				if view.Settings == nil {
					if name == "contact" {
						view.Settings = map[string]any{"enabled": cfg.Pages.Contact.Enabled, "recipient_email": cfg.Contact.General.Email, "captcha": cfg.Pages.Contact.Captcha, "success_message": cfg.Pages.Contact.SuccessMessage}
					} else {
						view.Settings = map[string]any{"format": "md", "body": ""}
					}
				}
			}
		default:
			key := section
			if err := readAdminWebJSON(db, key, &view.Settings); err != nil {
				http.Error(w, "Web settings are unavailable", http.StatusInternalServerError)
				return
			}
			if view.Settings == nil {
				view.Settings = adminWebSettingValue(cfg, section)
			}
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func saveAdminWebPage(r *http.Request, cfg *config.Config, db *gorm.DB, section, page string) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	switch section {
	case "announcements":
		ids, kinds := r.Form["id"], r.Form["type"]
		titles, bodies := r.Form["title"], r.Form["message"]
		starts, ends := r.Form["start"], r.Form["end"]
		dismissible := r.Form["dismissible"]
		count := len(ids)
		if len(kinds) < count || len(titles) < count || len(bodies) < count || len(starts) < count || len(ends) < count {
			return gorm.ErrInvalidData
		}
		settings := announcementsSettings{Enabled: r.FormValue("enabled") == "true", Messages: []adminAnnouncement{}}
		for index := 0; index < count; index++ {
			if strings.TrimSpace(ids[index]) == "" && strings.TrimSpace(titles[index]) == "" && strings.TrimSpace(bodies[index]) == "" {
				continue
			}
			settings.Messages = append(settings.Messages, adminAnnouncement{ID: ids[index], Type: kinds[index], Title: titles[index], Message: bodies[index], Start: starts[index], End: ends[index], Dismissible: index < len(dismissible) && dismissible[index] == "true"})
		}
		if err := validateAdminAnnouncements(settings); err != nil {
			return err
		}
		if err := writeAdminWebJSON(cfg, db, "announcements", settings); err != nil {
			return err
		}
		auditAdminWebChange(db, r, "announcements")
		return nil
	case "footer":
		value := struct {
			HTML string `json:"html"`
		}{HTML: r.FormValue("html")}
		if len(value.HTML) > 256*1024 {
			return gorm.ErrInvalidData
		}
		if err := config.WriteBrandingContent(cfg.ConfigDir, "footer", map[string]any{"format": "html", "body": value.HTML}); err != nil {
			return err
		}
		auditAdminWebChange(db, r, "footer")
		return nil
	case "pages":
		if !isAdminEditablePage(page) {
			return gorm.ErrRecordNotFound
		}
		value := map[string]any{}
		if page == "contact" {
			value["enabled"] = r.FormValue("enabled") == "true"
			value["recipient_email"] = strings.TrimSpace(r.FormValue("recipient_email"))
			value["captcha"] = r.FormValue("captcha")
			value["success_message"] = strings.TrimSpace(r.FormValue("success_message"))
		} else {
			value["format"], value["body"] = r.FormValue("format"), r.FormValue("body")
		}
		if err := validateAdminPage(page, value); err != nil {
			return err
		}
		if err := writeAdminWebJSON(cfg, db, "pages/"+page, value); err != nil {
			return err
		}
		auditAdminWebChange(db, r, "pages/"+page)
		return nil
	default:
		value := map[string]any{}
		for key, values := range r.Form {
			if key == "csrf_token" {
				continue
			}
			if len(values) == 1 {
				value[key] = strings.TrimSpace(values[0])
			} else {
				value[key] = values
			}
		}
		if err := validateWebSettings(strings.TrimPrefix(section, "web/"), value); err != nil {
			return err
		}
		if err := writeAdminWebJSON(cfg, db, section, value); err != nil {
			return err
		}
		auditAdminWebChange(db, r, section)
		return nil
	}
}

func redirectAdminWebPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, section, page, notice string) {
	path := "/server/" + cfg.Server.AdminPath
	switch section {
	case "announcements", "footer", "pages":
		path += "/" + section
		if section == "pages" && page != "" {
			path += "/" + page
		}
	default:
		path += "/" + section
	}
	path = pagePath(r, cfg, path)
	if notice != "" {
		path += "?notice=" + notice
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func adminWebSettingValue(cfg *config.Config, section string) map[string]any {
	value := map[string]any{}
	if section == "web/web" && cfg != nil {
		value["cors"] = cfg.Server.WebCORS
		value["healthz_root_enabled"] = cfg.Server.HealthzRootEnabled
	}
	return value
}
