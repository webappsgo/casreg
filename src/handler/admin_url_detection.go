package handler

import (
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminURLDetectionPageView struct {
	adminPageView
	Learning     bool
	MinSamples   int
	SampleWindow string
	LogChanges   bool
	LiveReload   bool
	PublicOrigin string
	Domains      []string
	Wildcard     string
}

// AdminURLDetectionPage displays URL resolver settings and configured domains.
func AdminURLDetectionPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_url_detection.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			AdminURLDetectionWebAction(cfg).ServeHTTP(w, r)
			return
		}
		if templateErr != nil {
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.url_detection.error_page_unavailable"), http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.url_detection.error_configuration_unavailable"), http.StatusServiceUnavailable)
			return
		}
		language := accountLanguage(cfg, r)
		title := i18n.Translate(language, "admin.url_detection.title")
		configuredDomains := configuredPublicDomains(strings.TrimSpace(os.Getenv("DOMAIN")), isDevelopmentConfig(cfg))
		domains := append([]string(nil), configuredDomains...)
		var learned []model.LearnedOrigin
		if cfg.Server.URLDetection.Learning {
			var err error
			learned, err = model.ReadLearnedOrigins(db, time.Now().UTC())
			if err != nil {
				http.Error(w, i18n.Translate(language, "admin.url_detection.error_origins_unavailable"), http.StatusInternalServerError)
				return
			}
			for _, origin := range learned {
				domains = appendDomainOnce(domains, origin.Host)
			}
		}
		wildcard := inferredDomainWildcard(domains)
		if len(configuredDomains) <= 1 && cfg.Server.URLDetection.Learning {
			cutoff := time.Now().UTC().Add(-cfg.Server.URLDetection.SampleWindow).Unix()
			var samples []string
			for _, origin := range learned {
				if origin.ObservedAt >= cutoff {
					samples = appendDomainOnce(samples, origin.Host)
				}
			}
			if len(configuredDomains) == 1 {
				samples = appendDomainOnce(samples, configuredDomains[0])
			}
			wildcard = inferredDomainWildcardWithMinimum(samples, cfg.Server.URLDetection.MinSamples)
		}
		view := adminURLDetectionPageView{
			adminPageView: newAdminPageView(cfg, r, admin, title),
			Learning:      cfg.Server.URLDetection.Learning,
			MinSamples:    cfg.Server.URLDetection.MinSamples,
			SampleWindow:  cfg.Server.URLDetection.SampleWindow.String(),
			LogChanges:    cfg.Server.URLDetection.LogChanges,
			LiveReload:    cfg.Server.URLDetection.LiveReload,
			PublicOrigin:  cfg.Server.PublicOrigin,
			Domains:       domains,
			Wildcard:      wildcard,
		}
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "url"
		view.Description = i18n.Translate(language, "admin.url_detection.description")
		if notice := r.URL.Query().Get("notice"); notice == "saved" {
			view.Notice = i18n.Translate(language, "admin.metrics.notice_saved")
		} else if notice == "invalid" {
			view.Notice = i18n.Translate(language, "admin.metrics.notice_invalid")
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, i18n.Translate(language, "admin.url_detection.error_preferences_unavailable"), http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func appendDomainOnce(domains []string, candidate string) []string {
	for _, domain := range domains {
		if strings.EqualFold(domain, candidate) {
			return domains
		}
	}
	return append(domains, candidate)
}

func AdminURLDetectionWebAction(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.url_detection.error_method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.url_detection.error_configuration_unavailable"), http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/url?notice=invalid"), http.StatusSeeOther)
			return
		}
		if publicOrigin := strings.TrimSpace(r.Form.Get("public_origin")); publicOrigin != "" {
			if _, err := config.NormalizePublicOrigin(publicOrigin, isDevelopmentConfig(cfg)); err != nil {
				http.Error(w, i18n.Translate(requestLanguage(r), "admin.url_detection.error_invalid_origin"), http.StatusUnprocessableEntity)
				return
			}
		}
		if !saveURLDetectionSettings(cfg, r.Form) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/url?notice=invalid"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/url?notice=saved"), http.StatusSeeOther)
	}
}

func saveURLDetectionSettings(cfg *config.Config, values url.Values) bool {
	allowed := map[string]bool{"csrf_token": true, "learning": true, "min_samples": true, "sample_window": true, "log_changes": true, "live_reload": true, "public_origin": true}
	for key := range values {
		limit := 1
		if key == "learning" || key == "log_changes" || key == "live_reload" {
			limit = 2
		}
		if !allowed[key] || len(values[key]) > limit {
			return false
		}
	}
	learning, err := postedToggle(values["learning"])
	if err != nil {
		return false
	}
	minSamples, err := strconv.Atoi(strings.TrimSpace(values.Get("min_samples")))
	if err != nil || minSamples < 1 {
		return false
	}
	sampleWindow, err := time.ParseDuration(strings.TrimSpace(values.Get("sample_window")))
	if err != nil || sampleWindow <= 0 {
		return false
	}
	logChanges, err := postedToggle(values["log_changes"])
	if err != nil {
		return false
	}
	liveReload, err := postedToggle(values["live_reload"])
	if err != nil {
		return false
	}
	publicOrigin := strings.TrimSpace(values.Get("public_origin"))
	if publicOrigin != "" {
		publicOrigin, err = config.NormalizePublicOrigin(publicOrigin, isDevelopmentConfig(cfg))
		if err != nil {
			return false
		}
	}
	settings := map[string]any{
		"public_origin": publicOrigin,
		"url_detection": map[string]any{
			"learning": learning, "min_samples": minSamples, "sample_window": sampleWindow.String(),
			"log_changes": logChanges, "live_reload": liveReload,
		},
	}
	if err := config.WriteURLDetectionSettings(cfg.ConfigDir, settings); err != nil {
		return false
	}
	cfg.Server.PublicOrigin = publicOrigin
	cfg.Server.URLDetection = config.URLDetectionConfig{Learning: learning, MinSamples: minSamples, SampleWindow: sampleWindow, LogChanges: logChanges, LiveReload: liveReload}
	return true
}
