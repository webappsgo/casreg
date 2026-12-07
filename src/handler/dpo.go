package handler

import (
	"html/template"
	"io/fs"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

type dpoPageView struct {
	ApplicationName string
	Name            string
	Email           string
	PrivacyURL      string
	Canonical       string
	Title           string
	Description     string
	HasEmail        bool
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
}

// DPOPage serves the public Data Protection Officer contact page and its API mirror.
func DPOPage(cfg *config.Config, assets fs.FS, api bool) http.HandlerFunc {
	var page *template.Template
	var parseErr error
	if !api {
		page, parseErr = parsePublicShellPage(assets, "dpo.tmpl")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.Error(w, "Contact information is unavailable", http.StatusInternalServerError)
			return
		}
		email := strings.TrimSpace(cfg.Contact.DPO.Email)
		if email == "" {
			email = strings.TrimSpace(cfg.Contact.General.Email)
		}
		name := strings.TrimSpace(cfg.Contact.DPO.Name)
		pages := &PublicPages{cfg: cfg}
		origin := pages.buildURL(r, "")
		privacyURL := any(nil)
		if origin != "" {
			privacyURL = pages.buildURL(r, "/server/privacy")
		}
		if api {
			writeSuccess(w, r, http.StatusOK, map[string]any{"name": name, "email": email, "privacy_url": privacyURL})
			return
		}
		if parseErr != nil {
			http.Error(w, "Contact page is unavailable", http.StatusInternalServerError)
			return
		}
		theme := validThemeCookie(r)
		language := accountLanguage(cfg, r)
		title := i18n.Translate(language, "dpo.title")
		description := i18n.Translate(language, "dpo.description")
		view := dpoPageView{ApplicationName: cfg.Application.Name, Name: name, Email: email, PrivacyURL: "/server/privacy", Canonical: pages.buildURL(r, "/server/dpo"), HasEmail: email != "", Language: language, Dir: languageDirection(language), Theme: theme, NextTheme: nextPublicTheme(theme), CSRF: middleware.CSRFTokenFromContext(r), Title: title, Description: description}
		data := publicShellTemplateData(view, cfg, r, title, description)
		data["Mode"] = "dpo"
		data["ApplicationName"] = cfg.Application.Name
		data["Canonical"] = view.Canonical
		data["Robots"] = "index,follow"
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		if err := executePageTemplate(w, page, data); err != nil {
			http.Error(w, "Contact page is unavailable", http.StatusInternalServerError)
		}
	}
}
