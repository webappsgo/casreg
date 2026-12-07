package handler

import (
	"io/fs"
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

type adminInfo struct {
	Application  string `json:"application"`
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	BuildDate    string `json:"build_date"`
	Mode         string `json:"mode"`
	GoVersion    string `json:"go_version"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Database     string `json:"database"`
	Storage      string `json:"storage"`
}

func currentAdminInfo(cfg *config.Config) adminInfo {
	info := adminInfo{BuildDate: "N/A", GoVersion: runtime.Version(), OS: runtime.GOOS, Architecture: runtime.GOARCH}
	if cfg == nil {
		return info
	}
	info.Application = cfg.Application.Name
	info.Version = cfg.Version
	info.Commit = cfg.CommitID
	info.Mode = cfg.Server.Mode
	info.Database = cfg.Database.Type
	info.Storage = cfg.Storage.Backend
	if epoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64); err == nil && epoch > 0 {
		info.BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
	return info
}

// AdminInfoAPI returns build and runtime information to authenticated server administrators.
func AdminInfoAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, currentAdminInfo(cfg))
	}
}

// AdminInfoPage renders the authenticated server information page without exposing host secrets.
func AdminInfoPage(cfg *config.Config, db *gorm.DB, assets fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_info.tmpl")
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
		if templateErr != nil {
			http.Error(w, "Server information page unavailable", http.StatusInternalServerError)
			return
		}
		view := newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.shell.server_information"))
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "info"
		view.Description = i18n.Translate(view.Language, "admin.info.description")
		view.Info = currentAdminInfo(cfg)
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}
