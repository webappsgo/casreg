package handler

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

type adminNetworkPageView struct {
	adminPageView
	Address          string
	Port             string
	HTTPSPort        string
	HTTPSListener    bool
	TrustedProxyList string
	ClientIPHeader   string
}

// AdminNetworkPage renders listener status and the trusted-proxy form.
func AdminNetworkPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_network.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Network settings are unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Network page is unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminNetworkPageView{
			adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.network_page.title")),
			Address:       cfg.Server.Host, Port: strconv.Itoa(cfg.Server.Port),
			HTTPSPort: strconv.Itoa(cfg.Server.HTTPSPort), HTTPSListener: cfg.Server.SSLEnabled,
			TrustedProxyList: strings.Join(cfg.Server.TrustedProxies.Additional, "\n"),
			ClientIPHeader:   cfg.Server.TrustedProxies.ClientIPHeader,
		}
		view.Description = i18n.Translate(language, "admin.network_page.description")
		view.CurrentPage = "network"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		switch r.URL.Query().Get("notice") {
		case "saved":
			view.Notice = i18n.Translate(language, "admin.network_page.notice.saved")
		case "saved-restart":
			view.Notice = i18n.Translate(language, "admin.network_page.notice.saved_restart")
		case "invalid":
			view.Error = i18n.Translate(language, "admin.network_page.notice.invalid")
		case "failed":
			view.Error = i18n.Translate(language, "admin.network_page.notice.failed")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminNetworkWebAction saves the listener and trusted-proxy settings from an HTML form.
func AdminNetworkWebAction(cfg *config.Config) http.HandlerFunc {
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
		if cfg == nil {
			http.Error(w, "Network settings are unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, adminNetworkBodyLimit)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Network settings form is invalid", http.StatusBadRequest)
			return
		}
		allowed := map[string]bool{
			"csrf_token": true, "address": true, "port": true,
			"trusted_proxies.additional": true, "trusted_proxies.client_ip_header": true,
		}
		for key := range r.Form {
			if !allowed[key] {
				http.Error(w, "Network settings form contains an unsupported field", http.StatusBadRequest)
				return
			}
		}
		address := strings.TrimSpace(r.FormValue("address"))
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
		if address == "" || len(address) > 255 || err != nil || port < 1 || port > 65535 || port == cfg.Server.HTTPSPort {
			networkPageRedirect(w, r, cfg, "invalid")
			return
		}
		proxies := make([]string, 0, 16)
		for _, line := range strings.Split(r.FormValue("trusted_proxies.additional"), "\n") {
			if value := strings.TrimSpace(line); value != "" {
				proxies = append(proxies, value)
			}
		}
		header := strings.TrimSpace(r.FormValue("trusted_proxies.client_ip_header"))
		if header == "" {
			header = "auto"
		}
		payload, err := json.Marshal(map[string]any{
			"address": address,
			"port":    port,
			"trusted_proxies": map[string]any{
				"additional": proxies, "client_ip_header": header,
			},
		})
		if err != nil {
			networkPageRedirect(w, r, cfg, "failed")
			return
		}
		apiRequest, err := http.NewRequestWithContext(r.Context(), http.MethodPatch, "/api/"+cfg.Server.APIVersion+"/server/"+url.PathEscape(cfg.Server.AdminPath)+"/network", bytes.NewReader(payload))
		if err != nil {
			networkPageRedirect(w, r, cfg, "failed")
			return
		}
		apiRequest.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		AdminNetworkAPI(cfg).ServeHTTP(response, apiRequest)
		if response.Code != http.StatusOK {
			code := "failed"
			if response.Code == http.StatusBadRequest || response.Code == http.StatusUnprocessableEntity {
				code = "invalid"
			}
			networkPageRedirect(w, r, cfg, code)
			return
		}
		var result struct {
			Data struct {
				RestartRequired bool `json:"restart_required"`
			} `json:"data"`
		}
		if json.Unmarshal(response.Body.Bytes(), &result) != nil {
			networkPageRedirect(w, r, cfg, "failed")
			return
		}
		code := "saved"
		if result.Data.RestartRequired {
			code = "saved-restart"
		}
		networkPageRedirect(w, r, cfg, code)
	}
}

func networkPageRedirect(w http.ResponseWriter, r *http.Request, cfg *config.Config, notice string) {
	location := "/server/" + url.PathEscape(cfg.Server.AdminPath) + "/network?notice=" + url.QueryEscape(notice)
	http.Redirect(w, r, pagePath(r, cfg, location), http.StatusSeeOther)
}
