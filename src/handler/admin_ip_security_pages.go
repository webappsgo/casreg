package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminBlockedIPsPage struct {
	adminPageView
	Blocks  []model.IPBlock
	Expired int
}

type adminAllowlistPage struct {
	adminPageView
	Entries []model.IPAllowlistEntry
}

type adminLockedAccountsPage struct {
	adminPageView
	Accounts []lockedAccountSummary
}

// AdminBlockedIPsPage serves the blocked-IP list and its no-JavaScript forms.
func AdminBlockedIPsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_blocked_ips.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if db == nil || cfg == nil {
			http.Error(w, "Blocked IP information is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Blocked IP page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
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
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice="+code, http.StatusSeeOther)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminBlockedIPsPage{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.ip_security.blocked_title")), Blocks: []model.IPBlock{}}
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if err := db.Where("released_at IS NULL").Order("blocked_at DESC").Find(&view.Blocks).Error; err != nil {
			http.Error(w, "Blocked IP information is unavailable", http.StatusInternalServerError)
			return
		}
		now := time.Now().UTC()
		for _, block := range view.Blocks {
			if block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
				view.Expired++
			}
		}
		view.Notice = ipSecurityPageNotice(r.URL.Query().Get("notice"), language)
		view.Error = ipSecurityPageError(r.URL.Query().Get("notice"), language)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminAllowlistPage serves trusted-network management and its forms.
func AdminAllowlistPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_allowlist.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Allowlist information is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Allowlist page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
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
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice="+code, http.StatusSeeOther)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminAllowlistPage{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.ip_security.allowlist_title")), Entries: []model.IPAllowlistEntry{}}
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if err := db.Order("added_at DESC").Find(&view.Entries).Error; err != nil {
			http.Error(w, "Allowlist information is unavailable", http.StatusInternalServerError)
			return
		}
		view.Notice = ipSecurityPageNotice(r.URL.Query().Get("notice"), language)
		view.Error = ipSecurityPageError(r.URL.Query().Get("notice"), language)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminLockedAccountsPage lists active locks without revealing account names.
func AdminLockedAccountsPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_locked_accounts.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Locked account information is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Locked accounts page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodPost {
			status := applyIPSecurityPageAction(w, r, db, action)
			code := "updated"
			if status < 200 || status >= 300 {
				code = "failed"
				switch status {
				case http.StatusBadRequest, http.StatusUnprocessableEntity:
					code = "invalid"
				case http.StatusNotFound:
					code = "missing"
				}
			}
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice="+code, http.StatusSeeOther)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminLockedAccountsPage{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.ip_security.locked_title")), Accounts: []lockedAccountSummary{}}
		view.CurrentPage = "security"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		now := time.Now().UTC()
		var users []model.User
		if err := db.Select("id", "locked_until").Find(&users).Error; err != nil {
			http.Error(w, "Locked account information is unavailable", http.StatusInternalServerError)
			return
		}
		for _, user := range users {
			if user.LockedUntil != nil && user.LockedUntil.After(now) {
				view.Accounts = append(view.Accounts, lockedAccountSummary{Kind: "user", ID: user.ID, LockedUntil: user.LockedUntil.UTC()})
			}
		}
		var admins []model.ServerAdmin
		if err := db.Select("id", "locked_until").Find(&admins).Error; err != nil {
			http.Error(w, "Locked account information is unavailable", http.StatusInternalServerError)
			return
		}
		for _, account := range admins {
			if account.LockedUntil != nil && account.LockedUntil.After(now) {
				view.Accounts = append(view.Accounts, lockedAccountSummary{Kind: "admin", ID: account.ID, LockedUntil: account.LockedUntil.UTC()})
			}
		}
		view.Notice = ipSecurityPageNotice(r.URL.Query().Get("notice"), language)
		view.Error = ipSecurityPageError(r.URL.Query().Get("notice"), language)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func applyIPSecurityPageAction(w http.ResponseWriter, r *http.Request, db *gorm.DB, action string) int {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		return http.StatusBadRequest
	}
	var body any
	method, target := http.MethodPost, ""
	var api http.HandlerFunc
	params := map[string]string{}
	switch action {
	case "create-block":
		target, api = "/security/blocked-ips", AdminBlockedIPsAPI(db, "create")
		body = adminBlockRequest{IP: r.FormValue("ip"), Reason: r.FormValue("reason"), Duration: r.FormValue("duration")}
	case "delete-block":
		method, target, api = http.MethodDelete, "/security/blocked-ips/{ip}", AdminBlockedIPsAPI(db, "delete")
		params["ip"] = strings.ReplaceAll(chi.URLParam(r, "ip"), "/", "_")
	case "extend-block":
		method, target, api = http.MethodPatch, "/security/blocked-ips/{ip}", AdminBlockedIPsAPI(db, "patch")
		params["ip"] = strings.ReplaceAll(chi.URLParam(r, "ip"), "/", "_")
		body = adminBlockPatch{Extend: r.FormValue("duration")}
	case "permanent-block":
		method, target, api = http.MethodPatch, "/security/blocked-ips/{ip}", AdminBlockedIPsAPI(db, "patch")
		params["ip"] = strings.ReplaceAll(chi.URLParam(r, "ip"), "/", "_")
		body = adminBlockPatch{Permanent: ipSecurityBoolPointer(true)}
	case "bulk-unblock":
		target, api = "/security/blocked-ips/bulk", AdminBlockedIPsAPI(db, "bulk")
		body = adminBlockBulk{Action: r.FormValue("action"), IPs: r.Form["ip"]}
	case "purge-expired":
		method, target, api = http.MethodDelete, "/security/blocked-ips/expired", AdminBlockedIPsAPI(db, "expired")
	case "create-allowlist":
		target, api = "/security/allowlist", AdminAllowlistAPI(db, "create")
		body = adminAllowlistRequest{CIDR: r.FormValue("cidr"), Description: r.FormValue("note")}
	case "delete-allowlist":
		method, target, api = http.MethodDelete, "/security/allowlist/{id}", AdminAllowlistAPI(db, "delete")
		params["id"] = chi.URLParam(r, "id")
	case "unlock-account":
		method, target, api = http.MethodDelete, "/security/locked-accounts/{kind}/{id}", AdminLockedAccountsAPI(db)
		params["kind"], params["id"] = chi.URLParam(r, "kind"), chi.URLParam(r, "id")
	default:
		return http.StatusMethodNotAllowed
	}
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return http.StatusInternalServerError
		}
	}
	request := r.Clone(r.Context())
	request.Method = method
	request.URL.Path = target
	request.Body = io.NopCloser(bytes.NewReader(encoded))
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	for key, value := range params {
		request.SetPathValue(key, value)
	}
	routeContext := chi.NewRouteContext()
	for key, value := range params {
		routeContext.URLParams.Add(key, value)
	}
	request = request.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	api(response, request)
	return response.Code
}

func ipSecurityBoolPointer(value bool) *bool { return &value }

func ipSecurityPageNotice(code, language string) string {
	key := map[string]string{"updated": "admin.ip_security.notice.updated"}[code]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, key)
}

func ipSecurityPageError(code, language string) string {
	key := map[string]string{"conflict": "admin.ip_security.notice.conflict", "invalid": "admin.ip_security.notice.invalid", "missing": "admin.ip_security.notice.missing", "failed": "admin.ip_security.notice.failed"}[code]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, key)
}
