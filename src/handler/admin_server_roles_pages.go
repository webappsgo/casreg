package handler

import (
	"errors"
	"io/fs"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminServerRolesView struct {
	adminPageView
	Roles         []model.ServerRole
	Role          model.ServerRole
	Edit          bool
	PermissionMap map[string]bool
}

// AdminServerRolesPage renders the role list and handles no-JavaScript role creation.
func AdminServerRolesPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_roles.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, "Role page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPost {
			if err := parseAdminRoleForm(w, r); err != nil {
				http.Error(w, "Role could not be created", http.StatusBadRequest)
				return
			}
			if _, err := model.CreateServerRole(db, r.FormValue("name"), r.Form["permissions"]); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice=invalid", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice=created", http.StatusSeeOther)
			return
		}
		view, ok := newAdminServerRolesView(w, r, cfg, db, admin, branding)
		if !ok {
			return
		}
		if err := db.Order("id ASC").Find(&view.Roles).Error; err != nil {
			http.Error(w, "Role records are unavailable", http.StatusInternalServerError)
			return
		}
		view.Notice = serverRoleNotice(r.URL.Query().Get("notice"), view.Language)
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminServerRolePage renders a role and handles updates to custom roles.
func AdminServerRolePage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_roles_detail.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, "Role page unavailable", http.StatusInternalServerError)
			return
		}
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
		if err != nil || id == 0 {
			http.NotFound(w, r)
			return
		}
		var role model.ServerRole
		if err := db.First(&role, uint(id)).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Role records are unavailable", http.StatusInternalServerError)
			}
			return
		}
		if r.Method == http.MethodPost {
			if role.Builtin {
				http.Error(w, "Built-in roles cannot be changed", http.StatusForbidden)
				return
			}
			if err := parseAdminRoleForm(w, r); err != nil {
				http.Error(w, "Role could not be updated", http.StatusBadRequest)
				return
			}
			if _, err := model.UpdateServerRole(db, uint(id), r.FormValue("name"), r.Form["permissions"]); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice=invalid", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice=saved", http.StatusSeeOther)
			return
		}
		view, ok := newAdminServerRolesView(w, r, cfg, db, admin, branding)
		if !ok {
			return
		}
		view.Role, view.Edit = role, true
		view.PermissionMap = make(map[string]bool, len(role.Permissions))
		for _, permission := range role.Permissions {
			view.PermissionMap[permission] = true
		}
		if err := db.Order("id ASC").Find(&view.Roles).Error; err != nil {
			http.Error(w, "Role records are unavailable", http.StatusInternalServerError)
			return
		}
		view.Notice = serverRoleNotice(r.URL.Query().Get("notice"), view.Language)
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminDeleteServerRolePage confirms and deletes a custom role after reassignment.
func AdminDeleteServerRolePage(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
		if err != nil || id == 0 {
			http.NotFound(w, r)
			return
		}
		if err := parseAdminRoleForm(w, r); err != nil {
			http.Error(w, "Role could not be deleted", http.StatusBadRequest)
			return
		}
		var role model.ServerRole
		if err := db.First(&role, uint(id)).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Role records are unavailable", http.StatusInternalServerError)
			}
			return
		}
		replacement, err := strconv.ParseUint(r.FormValue("replacement_role_id"), 10, 32)
		if role.Builtin || err != nil || r.FormValue("confirm") != role.Name {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/users/roles/"+strconv.FormatUint(id, 10))+"?notice=invalid", http.StatusSeeOther)
			return
		}
		if err := model.DeleteServerRole(db, uint(id), uint(replacement)); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/users/roles/"+strconv.FormatUint(id, 10))+"?notice=invalid", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/users/roles")+"?notice=deleted", http.StatusSeeOther)
	}
}

func newAdminServerRolesView(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin, branding []string) (adminServerRolesView, bool) {
	view := adminServerRolesView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.server_roles.title"))}
	applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
	view.CurrentPage = "roles"
	view.Description = i18n.Translate(view.Language, "admin.server_roles.description")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
		http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
		return view, false
	}
	return view, true
}

func parseAdminRoleForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	if err := r.ParseForm(); err != nil {
		return err
	}
	return nil
}

func serverRoleNotice(code, language string) string {
	key := map[string]string{"created": "created", "saved": "saved", "deleted": "deleted", "invalid": "invalid"}[code]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, "admin.server_roles.notice."+key)
}
