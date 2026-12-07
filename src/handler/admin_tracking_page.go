package handler

import (
	"context"
	"fmt"
	"html"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminTrackingPageView struct {
	adminPageView
	Settings  config.TrackingConfig
	Preview   string
	Providers []trackingProvider
}

type trackingProvider struct {
	Type  string
	Label string
}

// AdminTrackingPage renders and saves the server-wide analytics configuration.
func AdminTrackingPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_tracking.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || pageErr != nil {
			http.Error(w, "Tracking settings are unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			if err := saveAdminTrackingSettings(w, r, cfg, db, admin); err != nil {
				redirectTrackingPage(w, r, cfg, "invalid")
				return
			}
			redirectTrackingPage(w, r, cfg, "saved")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminTrackingPageView{
			adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.tracking.title")),
			Settings:      cfg.Server.Tracking,
		}
		view.CurrentPage = "tracking"
		view.Description = i18n.Translate(language, "admin.tracking.description")
		view.Providers = []trackingProvider{
			{Type: "google", Label: i18n.Translate(language, "admin.tracking.provider.google")},
			{Type: "matomo", Label: i18n.Translate(language, "admin.tracking.provider.matomo")},
			{Type: "piwik", Label: i18n.Translate(language, "admin.tracking.provider.piwik")},
			{Type: "owa", Label: i18n.Translate(language, "admin.tracking.provider.owa")},
			{Type: "fathom", Label: i18n.Translate(language, "admin.tracking.provider.fathom")},
			{Type: "plausible", Label: i18n.Translate(language, "admin.tracking.provider.plausible")},
			{Type: "umami", Label: i18n.Translate(language, "admin.tracking.provider.umami")},
			{Type: "simple", Label: i18n.Translate(language, "admin.tracking.provider.simple")},
			{Type: "cloudflare", Label: i18n.Translate(language, "admin.tracking.provider.cloudflare")},
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.Preview = trackingPreview(view.Settings)
		switch r.URL.Query().Get("notice") {
		case "saved":
			view.Notice = i18n.Translate(language, "admin.tracking.saved")
		case "tested":
			view.Notice = i18n.Translate(language, "admin.tracking.tested")
		case "unavailable":
			view.Error = i18n.Translate(language, "admin.tracking.test_unavailable")
		case "invalid":
			view.Error = i18n.Translate(language, "admin.tracking.invalid")
		case "failed":
			view.Error = i18n.Translate(language, "admin.tracking.failed")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminTrackingTestWebAction checks only the saved self-hosted provider endpoint.
func AdminTrackingTestWebAction(cfg *config.Config) http.HandlerFunc {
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
		if cfg == nil || cfg.Server.Tracking.URL == "" || config.ValidateTracking(cfg.Server.Tracking) != nil {
			redirectTrackingPage(w, r, cfg, "unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := checkTrackingEndpoint(ctx, cfg.Server.Tracking.URL); err != nil {
			redirectTrackingPage(w, r, cfg, "failed")
			return
		}
		redirectTrackingPage(w, r, cfg, "tested")
	}
}

func saveAdminTrackingSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		return err
	}
	settings := config.TrackingConfig{Type: strings.ToLower(strings.TrimSpace(r.FormValue("type"))), ID: strings.TrimSpace(r.FormValue("site_id")), URL: strings.TrimSpace(r.FormValue("url"))}
	if err := config.ValidateTracking(settings); err != nil {
		return err
	}
	if err := config.WriteTrackingSettings(cfg.ConfigDir, settings); err != nil {
		return err
	}
	cfg.Server.Tracking = settings
	if db == nil {
		return nil
	}
	audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "config.tracking_updated", EntityType: "server_config", EntityName: "tracking", Description: "Analytics tracking configuration updated", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration}
	return db.Create(&audit).Error
}

func checkTrackingEndpoint(ctx context.Context, rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("tracking endpoint must use HTTPS")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("tracking endpoint port is invalid")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("tracking endpoint DNS lookup failed")
	}
	ips := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		ip, ok := netip.AddrFromSlice(address.IP)
		if !ok {
			return fmt.Errorf("tracking endpoint returned an invalid address")
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("tracking endpoint resolves to a non-public address")
		}
		ips = append(ips, ip)
	}
	transport := &http.Transport{DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return fmt.Errorf("tracking endpoint request could not be created")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("tracking endpoint could not be reached")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		return fmt.Errorf("tracking endpoint returned an unsuccessful response")
	}
	return nil
}

func trackingPreview(cfg config.TrackingConfig) string {
	id := url.QueryEscape(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return `<script async src="https://www.googletagmanager.com/gtag/js?id=` + id + `"></script>` + "\n" + `<script async src="/server/tracking.js"></script>`
		}
		return `<script async src="https://www.google-analytics.com/analytics.js"></script>` + "\n" + `<script async src="/server/tracking.js"></script>`
	case "matomo", "piwik", "owa":
		return `<script async src="/server/tracking.js"></script>`
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if cfg.URL != "" {
			src = base + "/tracker.js"
		}
		return `<script defer data-site="` + html.EscapeString(cfg.ID) + `" src="` + html.EscapeString(src) + `"></script>`
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if cfg.URL != "" {
			src = base + "/js/script.js"
		}
		return `<script defer data-domain="` + html.EscapeString(cfg.ID) + `" src="` + html.EscapeString(src) + `"></script>`
	case "umami":
		return `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + html.EscapeString(cfg.ID) + `"></script>`
	case "simple":
		return `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`
	case "cloudflare":
		return `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + html.EscapeString(cfg.ID) + `"}'></script>`
	default:
		return ""
	}
}

func redirectTrackingPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, notice string) {
	path := "/server/" + adminPathValue(r, cfg) + "/tracking?notice=" + url.QueryEscape(notice)
	http.Redirect(w, r, pagePath(r, cfg, path), http.StatusSeeOther)
}
