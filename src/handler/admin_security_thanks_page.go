package handler

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminSecurityThanksPageView struct {
	adminPageView
	Entries []model.SecurityThanks
	Sort    string
}

// AdminSecurityThanksPage lists and edits the public security acknowledgments.
func AdminSecurityThanksPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_security_thanks.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || pageErr != nil {
			http.Error(w, "Security acknowledgments are unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			if err := updateAdminSecurityThanks(w, r, db, admin); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/thanks?notice=invalid"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/thanks?notice=saved"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminSecurityThanksPageView{
			adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.security_thanks.title")),
			Sort:          "disclosed_on",
			Entries:       []model.SecurityThanks{},
		}
		view.CurrentPage = "security"
		view.Description = i18n.Translate(language, "admin.security_thanks.description")
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		order := "disclosed_on DESC, tracking_id DESC"
		if r.URL.Query().Get("sort") == "severity" {
			view.Sort = "severity"
			order = "severity ASC, disclosed_on DESC, tracking_id DESC"
		}
		if err := db.Order(order).Find(&view.Entries).Error; err != nil {
			http.Error(w, "Security acknowledgments are unavailable", http.StatusInternalServerError)
			return
		}
		switch r.URL.Query().Get("notice") {
		case "saved":
			view.Notice = i18n.Translate(language, "admin.security_thanks.saved")
		case "invalid":
			view.Error = i18n.Translate(language, "admin.security_thanks.invalid")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func updateAdminSecurityThanks(w http.ResponseWriter, r *http.Request, db *gorm.DB, admin *model.ServerAdmin) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		return err
	}
	trackingID := strings.TrimSpace(r.FormValue("tracking_id"))
	credit := strings.TrimSpace(r.FormValue("credit"))
	handle := strings.TrimSpace(r.FormValue("handle"))
	if trackingID == "" || credit == "" || len([]rune(credit)) > 120 || len([]rune(handle)) > 120 {
		return gorm.ErrInvalidData
	}
	var entry model.SecurityThanks
	if err := db.First(&entry, "tracking_id = ?", trackingID).Error; err != nil {
		return err
	}
	updates := map[string]any{"credit": credit, "handle": nil, "visible": formBool(r, "visible")}
	if handle != "" {
		updates["handle"] = handle
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&model.SecurityThanks{}).Where("tracking_id = ?", trackingID).Updates(updates).Error; err != nil {
			return err
		}
		audit := model.AuditLog{
			ActorKind: "admin", ActorID: admin.ID, Action: "security.thanks_updated",
			EntityType: "security_thanks", EntityName: trackingID,
			Description: "Security acknowledgment visibility and public credit updated",
			IPAddress:   middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path,
			Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity,
		}
		return tx.Create(&audit).Error
	})
}
