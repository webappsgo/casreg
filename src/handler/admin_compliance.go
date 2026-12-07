package handler

import (
	"io/fs"
	"net/http"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type privacyAdminRequestView struct {
	ID        string
	Kind      string
	Status    string
	Created   string
	CreatedAt string
	Attempts  int
	Error     string
}

// AdminCompliancePage lists safe metadata for account data requests.
func AdminCompliancePage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_compliance.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		language := accountLanguage(cfg, r)
		if templateErr != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		view := newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.compliance.title"))
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "compliance"
		view.Description = i18n.Translate(language, "admin.compliance.description")
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		var requests []model.PrivacyDataRequest
		if err := db.Select("id", "kind", "status", "created_at", "attempts", "error_code").Where("status IN ?", []string{model.PrivacyRequestQueued, model.PrivacyRequestProcess, model.PrivacyRequestFailed}).Order("created_at DESC").Limit(100).Find(&requests).Error; err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		for _, request := range requests {
			view.PrivacyRequests = append(view.PrivacyRequests, privacyAdminRequestView{ID: request.ID, Kind: request.Kind, Status: request.Status, Created: formatTimeForRequest(r, request.CreatedAt, language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), CreatedAt: request.CreatedAt.UTC().Format(time.RFC3339), Attempts: request.Attempts, Error: request.ErrorCode})
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}
