package handler

import (
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminBlockedIPDetailPage struct {
	adminPageView
	Block       model.IPBlock
	TypeLabel   string
	AuditEvents []adminBlockedIPAuditEvent
	AuditURL    string
}

type adminBlockedIPAuditEvent struct {
	CreatedAt string
	Action    string
}

// AdminBlockedIPDetailPage serves the block detail and its no-JavaScript actions.
func AdminBlockedIPDetailPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_blocked_ip_detail.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Blocked IP information is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Blocked IP detail page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ipPathValue := strings.TrimSpace(chi.URLParam(r, "ip"))
		prefix, err := model.NormalizeIPNetwork(strings.ReplaceAll(ipPathValue, "_", "/"))
		if err != nil || !validBlockPath(ipPathValue, prefix) {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			status := applyIPSecurityPageAction(w, r, db, action)
			code := "updated"
			if status < 200 || status >= 300 {
				code = "failed"
				switch status {
				case http.StatusConflict:
					code = "conflict"
				case http.StatusBadRequest, http.StatusUnprocessableEntity:
					code = "invalid"
				case http.StatusNotFound:
					code = "missing"
				}
			}
			detailPath := r.URL.Path
			actionSuffix := map[string]string{"delete-block": "delete", "extend-block": "extend", "permanent-block": "permanent"}[action]
			if actionSuffix != "" {
				detailPath = strings.TrimSuffix(detailPath, "/"+actionSuffix)
			}
			location := pagePath(r, cfg, detailPath) + "?notice=" + url.QueryEscape(code)
			http.Redirect(w, r, location, http.StatusSeeOther)
			return
		}
		var block model.IPBlock
		if err := db.Where("network = ? AND released_at IS NULL", prefix.String()).Order("blocked_at DESC").First(&block).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Blocked IP information is unavailable", http.StatusInternalServerError)
			}
			return
		}
		language := accountLanguage(cfg, r)
		view := adminBlockedIPDetailPage{
			adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.ip_security.block_detail_title")),
			Block:         block,
			TypeLabel:     i18n.Translate(language, "admin.ip_security.type."+string(block.Type)),
			AuditEvents:   []adminBlockedIPAuditEvent{},
		}
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		var rows []model.AuditLog
		if err := db.Select("created_at", "action").
			Where("entity_type = ? AND entity_id = ? AND action IN ?", "ip_security", block.ID, []string{"security.ip_blocked", "security.ip_unblocked", "security.ip_block_extended"}).
			Order("created_at DESC").Limit(100).Find(&rows).Error; err != nil {
			http.Error(w, "Blocked IP audit events are unavailable", http.StatusInternalServerError)
			return
		}
		for _, row := range rows {
			key := map[string]string{
				"security.ip_blocked":        "admin.ip_security.event.blocked",
				"security.ip_unblocked":      "admin.ip_security.event.unblocked",
				"security.ip_block_extended": "admin.ip_security.event.extended",
			}[row.Action]
			if key == "" {
				continue
			}
			view.AuditEvents = append(view.AuditEvents, adminBlockedIPAuditEvent{
				CreatedAt: formatTimeInZoneForRequest(r, row.CreatedAt, language, i18n.ResolveTimeZone(displayTimezone(cfg, ""), middleware.IsTorRequest(r))),
				Action:    i18n.Translate(language, key),
			})
		}
		view.AuditURL = pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/logs/audit") + "?" + url.Values{"q": []string{prefix.String()}}.Encode()
		view.Notice = ipSecurityPageNotice(r.URL.Query().Get("notice"), language)
		view.Error = ipSecurityPageError(r.URL.Query().Get("notice"), language)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func validBlockPath(value string, prefix netip.Prefix) bool {
	if strings.Contains(value, "_") {
		return strings.ReplaceAll(prefix.String(), "/", "_") == value
	}
	address, err := netip.ParseAddr(value)
	return err == nil && address.Unmap() == prefix.Addr() && prefix.Bits() == prefix.Addr().BitLen()
}
