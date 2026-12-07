package handler

import (
	"io/fs"
	"net/http"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

type adminMetricsEndpointView struct {
	Name            string
	Path            string
	TokenConfigured bool
}

type adminMetricsPageView struct {
	adminPageView
	MetricsEnabled        bool
	RootAliasesEnabled    bool
	IncludeSystemMetrics  bool
	IncludeRuntimeMetrics bool
	AllowUnauthenticated  bool
	PrometheusTokenSet    bool
	GrafanaTokenSet       bool
	LokiTokenSet          bool
	Endpoints             []adminMetricsEndpointView
}

// AdminMetricsPage reports scrape endpoint availability without exposing tokens.
func AdminMetricsPage(cfg *config.Config, db *gorm.DB, templates fs.FS, stats *metrics.Stats, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_metrics.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			AdminMetricsWebAction(cfg).ServeHTTP(w, r)
			return
		}
		if templateErr != nil {
			http.Error(w, "Metrics page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Metrics configuration is unavailable", http.StatusServiceUnavailable)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminMetricsPageView{
			adminPageView:         newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.shell.statistics")),
			MetricsEnabled:        cfg.Server.Metrics.Enabled,
			RootAliasesEnabled:    cfg.Server.Metrics.RootEnabled,
			IncludeSystemMetrics:  cfg.Server.Metrics.IncludeSystem,
			IncludeRuntimeMetrics: cfg.Server.Metrics.IncludeRuntime,
			AllowUnauthenticated:  cfg.Server.Metrics.AllowUnauthenticated,
			PrometheusTokenSet:    cfg.Server.Metrics.PrometheusToken != "",
			GrafanaTokenSet:       cfg.Server.Metrics.GrafanaToken != "",
			LokiTokenSet:          cfg.Server.Metrics.LokiToken != "",
			Endpoints: []adminMetricsEndpointView{
				{Name: "Prometheus", Path: "/server/metrics", TokenConfigured: cfg.Server.Metrics.PrometheusToken != ""},
				{Name: "Grafana", Path: "/server/metrics/grafana", TokenConfigured: cfg.Server.Metrics.GrafanaToken != ""},
				{Name: "Loki", Path: "/server/metrics/loki", TokenConfigured: cfg.Server.Metrics.LokiToken != ""},
			},
		}
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "metrics"
		view.Description = i18n.Translate(language, "admin.stats.description")
		if noticeKey := map[string]string{"saved": "admin.metrics.notice_saved", "invalid": "admin.metrics.notice_invalid"}[r.URL.Query().Get("notice")]; noticeKey != "" {
			view.Notice = i18n.Translate(view.Language, noticeKey)
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if stats != nil {
			view.RequestStats = stats.Snapshot(time.Now().UTC())
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}
