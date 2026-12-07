package handler

import (
	"io/fs"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type emailTemplatePageView struct {
	adminPageView
	Templates      []emailTemplateResponse
	Template       emailTemplateResponse
	Variables      map[string]string
	PreviewSubject string
	PreviewBody    string
	Recipient      string
}

// AdminEmailTemplatesPage renders the list and editor pages. Mount it on GET
// /server/{admin_path}/email/templates and GET /server/{admin_path}/email/templates/{name}.
func AdminEmailTemplatesPage(cfg *config.Config, db *gorm.DB, assets fs.FS, detail bool) http.HandlerFunc {
	pageName := "server/template/page/admin_email_templates.tmpl"
	if detail {
		pageName = "server/template/page/admin_email_template_edit.tmpl"
	}
	page, parseErr := parseAdminShellPage(assets, pageName)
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
		if parseErr != nil {
			http.Error(w, "Email templates page unavailable", http.StatusInternalServerError)
			return
		}
		lang := accountLanguage(cfg, r)
		view := emailTemplatePageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(lang, "admin.email_templates.title")), Recipient: admin.Email}
		view.CurrentPage = "email-templates"
		view.Description = i18n.Translate(lang, "admin.email_templates.description")
		if notice := r.URL.Query().Get("notice"); notice != "" {
			view.Notice = i18n.Translate(lang, "admin.email_templates.notice."+notice)
		}
		view.Error = strings.TrimSpace(r.URL.Query().Get("error"))
		if view.Error != "" {
			view.Error = i18n.Translate(lang, "admin.email_templates.error."+view.Error)
			if message := strings.TrimSpace(r.URL.Query().Get("message")); message != "" {
				view.Error += ": " + message
			}
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if detail {
			name := chi.URLParam(r, "name")
			if !model.IsEmailTemplateName(name) {
				http.NotFound(w, r)
				return
			}
			content, state, err := loadAdminEmailTemplate(cfg, name)
			if err != nil {
				http.Error(w, "Email template unavailable", http.StatusInternalServerError)
				return
			}
			definition, _ := model.EmailTemplateDefinitionFor(name)
			view.Template = emailTemplateResponse{Name: name, Status: state, Description: definition.Description, Subject: content.Subject, Body: content.Body, Variables: definition.Variables}
			view.Variables = sampleEmailTemplateValues(cfg, r)
		} else {
			view.Templates = listAdminEmailTemplates(cfg)
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminEmailTemplateWebAction handles no-JavaScript email-template form posts.
func AdminEmailTemplateWebAction(cfg *config.Config, db *gorm.DB, action string, assets ...fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := chi.URLParam(r, "name")
		if !model.IsEmailTemplateName(name) {
			http.NotFound(w, r)
			return
		}
		base := pagePath(r, cfg, "/server/"+url.PathEscape(adminPathValue(r, cfg))+"/email/templates/"+url.PathEscape(name))
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
			return
		}
		content := emailTemplateRequest{Subject: r.FormValue("subject"), Body: r.FormValue("body")}
		switch action {
		case "save":
			if err := model.ValidateEmailTemplate(name, model.EmailTemplateContent{Subject: content.Subject, Body: content.Body}); err != nil {
				http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
				return
			}
			if err := saveAdminEmailTemplate(cfg, name, content); err != nil {
				http.Redirect(w, r, base+"?error=save", http.StatusSeeOther)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_updated", name); err != nil {
				http.Redirect(w, r, base+"?error=audit", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, base+"?notice=saved", http.StatusSeeOther)
		case "reset":
			if r.FormValue("confirm") != name {
				http.Redirect(w, r, base+"?error=confirm", http.StatusSeeOther)
				return
			}
			if err := resetAdminEmailTemplate(cfg, name); err != nil {
				http.Redirect(w, r, base+"?error=reset", http.StatusSeeOther)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_reset", name); err != nil {
				http.Redirect(w, r, base+"?error=audit", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, base+"?notice=reset", http.StatusSeeOther)
		case "preview":
			if err := model.ValidateEmailTemplate(name, model.EmailTemplateContent{Subject: content.Subject, Body: content.Body}); err != nil {
				http.Redirect(w, r, base+"?error=invalid&message="+url.QueryEscape(err.Error()), http.StatusSeeOther)
				return
			}
			if len(assets) == 0 {
				http.Error(w, "Email template preview is unavailable", http.StatusInternalServerError)
				return
			}
			page, err := parseAdminShellPage(assets[0], "server/template/page/admin_email_template_edit.tmpl")
			if err != nil {
				http.Error(w, "Email template preview is unavailable", http.StatusInternalServerError)
				return
			}
			view, err := emailTemplateEditorView(cfg, db, r, admin, name, content, "preview")
			if err != nil {
				http.Error(w, "Email template preview is unavailable", http.StatusInternalServerError)
				return
			}
			renderAdminTemplate(w, page, view, r, cfg)
		case "test":
			if content.Subject == "" && content.Body == "" {
				saved, _, err := loadAdminEmailTemplate(cfg, name)
				if err != nil {
					http.Redirect(w, r, base+"?error=load", http.StatusSeeOther)
					return
				}
				content = emailTemplateRequest{Subject: saved.Subject, Body: saved.Body}
			}
			if err := model.ValidateEmailTemplate(name, model.EmailTemplateContent{Subject: content.Subject, Body: content.Body}); err != nil {
				http.Redirect(w, r, base+"?error=invalid&message="+url.QueryEscape(err.Error()), http.StatusSeeOther)
				return
			}
			recipient := strings.TrimSpace(r.FormValue("to"))
			if recipient == "" {
				recipient = strings.TrimSpace(admin.NotificationEmail)
				if recipient == "" {
					recipient = admin.Email
				}
			}
			if !validEmailAddress(recipient) {
				http.Redirect(w, r, base+"?error=recipient", http.StatusSeeOther)
				return
			}
			if cfg == nil || !cfg.SMTP.Enabled {
				http.Redirect(w, r, base+"?error=smtp", http.StatusSeeOther)
				return
			}
			rendered := model.RenderEmailTemplate(model.EmailTemplateContent{Subject: content.Subject, Body: content.Body}, sampleEmailTemplateValues(cfg, r))
			if err := sendAdminEmailTemplateTest(cfg, recipient, "[TEST] "+rendered.Subject, rendered.Body); err != nil {
				http.Redirect(w, r, base+"?error=test", http.StatusSeeOther)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_test", name); err != nil {
				http.Redirect(w, r, base+"?error=audit", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, base+"?notice=test", http.StatusSeeOther)
		default:
			http.NotFound(w, r)
		}
	}
}

func emailTemplateEditorView(cfg *config.Config, db *gorm.DB, r *http.Request, admin *model.ServerAdmin, name string, content emailTemplateRequest, preview string) (emailTemplatePageView, error) {
	language := accountLanguage(cfg, r)
	view := emailTemplatePageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.email_templates.title")), Recipient: admin.Email}
	view.CurrentPage = "email-templates"
	view.Description = i18n.Translate(language, "admin.email_templates.description")
	if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
		return view, err
	}
	_, state, err := loadAdminEmailTemplate(cfg, name)
	if err != nil {
		return view, err
	}
	definition, _ := model.EmailTemplateDefinitionFor(name)
	view.Template = emailTemplateResponse{Name: name, Status: state, Description: definition.Description, Subject: content.Subject, Body: content.Body, Variables: definition.Variables}
	view.Variables = sampleEmailTemplateValues(cfg, r)
	if preview != "" {
		rendered := renderEmailTemplatePreview(cfg, r, model.EmailTemplateContent{Subject: content.Subject, Body: content.Body})
		view.PreviewSubject = rendered.Subject
		view.PreviewBody = rendered.Body
		view.Notice = i18n.Translate(language, "admin.email_templates.notice.preview")
	}
	return view, nil
}

func renderEmailTemplatePreview(cfg *config.Config, request *http.Request, content model.EmailTemplateContent) model.EmailTemplateContent {
	return model.RenderEmailTemplate(content, sampleEmailTemplateValues(cfg, request))
}

func adminPathValue(r *http.Request, cfg *config.Config) string {
	if cfg != nil && cfg.Server.AdminPath != "" {
		return cfg.Server.AdminPath
	}
	if value := chi.URLParam(r, "admin_path"); value != "" {
		return value
	}
	return r.PathValue("admin_path")
}
