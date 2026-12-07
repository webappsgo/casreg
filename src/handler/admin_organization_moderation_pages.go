package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type adminOrganizationModerationPageView struct {
	adminPageView
	Section        string
	CanCreate      bool
	CanManageCodes bool
	Search         string
	StatusFilter   string
	Cursor         string
	NextCursor     string
	Organizations  []moderatedOrganization
	Organization   *moderatedOrganization
	Codes          []adminOrganizationCreationCodeView
	CreationCode   string
	NoticeKey      string
	ErrorKey       string
}

type adminOrganizationCreationCodeView struct {
	ID        uint
	Label     string
	CreatedAt time.Time
	ExpiresAt time.Time
	Status    string
}

type organizationModerationEnvelope struct {
	Data json.RawMessage `json:"data"`
}

// AdminOrganizationModerationPage renders the organization moderation pages.
// Section values are list, detail, new, and invites.
func AdminOrganizationModerationPage(cfg *config.Config, db *gorm.DB, assets fs.FS, section string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_organization_moderation.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if !organizationModerationSectionEnabled(cfg, section) {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Organization moderation is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Organization moderation page is unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminOrganizationModerationPageView{
			adminPageView:  newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.org_moderation.title")),
			Section:        section,
			CanCreate:      cfg.Organizations.CreationMode != "disabled",
			CanManageCodes: cfg.Organizations.CreationMode == "invite",
			Search:         strings.TrimSpace(r.URL.Query().Get("q")),
			StatusFilter:   r.URL.Query().Get("status"),
			Cursor:         r.URL.Query().Get("cursor"),
		}
		view.Description = i18n.Translate(language, "admin.org_moderation.description")
		view.CurrentPage = "organization-moderation"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		switch r.URL.Query().Get("notice") {
		case "created":
			view.NoticeKey = "admin.org_moderation.notice.created"
		case "updated":
			view.NoticeKey = "admin.org_moderation.notice.updated"
		case "deleted":
			view.NoticeKey = "admin.org_moderation.notice.deleted"
		case "revoked":
			view.NoticeKey = "admin.org_moderation.notice.revoked"
		case "failed":
			view.ErrorKey = "admin.org_moderation.error.action"
		case "invalid":
			view.ErrorKey = "admin.org_moderation.error.invalid"
		}
		if err := loadOrganizationModerationPage(r, cfg, db, section, &view); err != nil {
			view.ErrorKey = "admin.org_moderation.error.load"
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminOrganizationModerationWebAction applies one CSRF-protected browser action.
// Action values are create, disable, enable, delete, issue-code, and revoke-code.
func AdminOrganizationModerationWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(server.Assets, "server/template/page/admin_organization_moderation.tmpl")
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
		if cfg == nil || db == nil || !organizationModerationActionEnabled(cfg, action) {
			http.NotFound(w, r)
			return
		}
		if pageErr != nil {
			http.Error(w, "Organization moderation page is unavailable", http.StatusInternalServerError)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			organizationModerationRedirect(w, r, cfg, "invalid")
			return
		}
		switch action {
		case "create":
			if !organizationFormFieldsAllowed(r, "csrf_token", "slug", "name", "owner") {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			body, err := json.Marshal(map[string]string{"slug": r.FormValue("slug"), "name": r.FormValue("name"), "owner": r.FormValue("owner")})
			if err != nil {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			response := invokeOrganizationModerationAPI(r, cfg, http.MethodPost, "/moderation/orgs", body, nil, AdminCreateOrganization(cfg, db))
			if response.Code != http.StatusCreated {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			organizationModerationRedirect(w, r, cfg, "created")
		case "disable", "enable":
			if !organizationFormFieldsAllowed(r, "csrf_token") {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			slug := chi.URLParam(r, "slug")
			apiPath := "/moderation/orgs/" + url.PathEscape(slug) + "/" + action
			api := AdminSetOrganizationStatus(db, action == "enable")
			response := invokeOrganizationModerationAPI(r, cfg, http.MethodPost, apiPath, nil, map[string]string{"slug": slug}, api)
			if response.Code != http.StatusOK {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			organizationModerationRedirectTo(w, r, cfg, slug, "updated")
		case "delete":
			if !organizationFormFieldsAllowed(r, "csrf_token", "confirm", "reason") {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			slug := chi.URLParam(r, "slug")
			confirm, reason := r.FormValue("confirm"), strings.TrimSpace(r.FormValue("reason"))
			reasonLength := utf8.RuneCountInString(reason)
			if confirm != slug || reasonLength < 10 || reasonLength > 500 {
				organizationModerationRedirectTo(w, r, cfg, slug, "invalid")
				return
			}
			body, err := json.Marshal(map[string]any{"confirm": true, "slug": confirm, "reason": reason})
			if err != nil {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			response := invokeOrganizationModerationAPI(r, cfg, http.MethodDelete, "/moderation/orgs/"+url.PathEscape(slug), body, map[string]string{"slug": slug}, AdminDeleteOrganization(db))
			if response.Code != http.StatusAccepted {
				organizationModerationRedirectTo(w, r, cfg, slug, "invalid")
				return
			}
			organizationModerationRedirect(w, r, cfg, "deleted")
		case "issue-code":
			if !organizationFormFieldsAllowed(r, "csrf_token", "label", "expires_in_days") {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			days := 0
			if raw := strings.TrimSpace(r.FormValue("expires_in_days")); raw != "" {
				parsed, err := strconv.Atoi(raw)
				if err != nil {
					organizationModerationRedirect(w, r, cfg, "invalid")
					return
				}
				days = parsed
			}
			body, err := json.Marshal(map[string]any{"label": strings.TrimSpace(r.FormValue("label")), "expires_in_days": days})
			if err != nil {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			response := invokeOrganizationModerationAPI(r, cfg, http.MethodPost, "/moderation/orgs/invites", body, nil, AdminIssueOrganizationCreationCode(cfg, db))
			if response.Code != http.StatusCreated {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			var envelope organizationModerationEnvelope
			var issued struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || json.Unmarshal(envelope.Data, &issued) != nil || issued.Code == "" {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			view := adminOrganizationModerationPageView{
				adminPageView:  newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.org_moderation.title")),
				Section:        "invites",
				CanCreate:      cfg.Organizations.CreationMode != "disabled",
				CanManageCodes: cfg.Organizations.CreationMode == "invite",
				CreationCode:   issued.Code,
			}
			view.Description = i18n.Translate(view.Language, "admin.org_moderation.description")
			view.CurrentPage = "organization-moderation"
			if loadAdminPreferences(db, admin, &view.adminPageView) != nil || pageErr != nil || loadOrganizationModerationPage(r, cfg, db, "invites", &view) != nil {
				http.Error(w, "Organization creation codes are unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			renderAdminTemplate(w, page, view, r, cfg)
		case "revoke-code":
			if !organizationFormFieldsAllowed(r, "csrf_token") {
				organizationModerationRedirect(w, r, cfg, "invalid")
				return
			}
			id := chi.URLParam(r, "invite_id")
			response := invokeOrganizationModerationAPI(r, cfg, http.MethodDelete, "/moderation/orgs/invites/"+url.PathEscape(id), nil, map[string]string{"invite_id": id}, AdminRevokeOrganizationCreationCode(db))
			if response.Code != http.StatusOK {
				organizationModerationRedirect(w, r, cfg, "failed")
				return
			}
			organizationModerationRedirect(w, r, cfg, "revoked")
		default:
			http.NotFound(w, r)
		}
	}
}

func organizationModerationSectionEnabled(cfg *config.Config, section string) bool {
	if cfg == nil || !cfg.Organizations.Enabled {
		return false
	}
	switch section {
	case "list", "detail":
		return true
	case "new":
		return cfg.Organizations.CreationMode != "disabled"
	case "invites":
		return cfg.Organizations.CreationMode == "invite"
	default:
		return false
	}
}

func organizationModerationActionEnabled(cfg *config.Config, action string) bool {
	if cfg == nil || !cfg.Organizations.Enabled {
		return false
	}
	switch action {
	case "create":
		return cfg.Organizations.CreationMode != "disabled"
	case "disable", "enable", "delete":
		return true
	case "issue-code", "revoke-code":
		return cfg.Organizations.CreationMode == "invite"
	default:
		return false
	}
}

func loadOrganizationModerationPage(r *http.Request, cfg *config.Config, db *gorm.DB, section string, view *adminOrganizationModerationPageView) error {
	switch section {
	case "list":
		query := url.Values{"limit": {"100"}}
		if view.Search != "" {
			query.Set("q", view.Search)
		}
		if view.StatusFilter != "" {
			query.Set("status", view.StatusFilter)
		}
		if view.Cursor != "" {
			query.Set("cursor", view.Cursor)
		}
		response := invokeOrganizationModerationAPI(r, cfg, http.MethodGet, "/moderation/orgs?"+query.Encode(), nil, nil, AdminModeratedOrganizations(db))
		if response.Code != http.StatusOK {
			return fmt.Errorf("organization list returned %d", response.Code)
		}
		var envelope struct {
			Data struct {
				Items      []moderatedOrganization `json:"items"`
				NextCursor *string                 `json:"next_cursor"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			return err
		}
		view.Organizations = envelope.Data.Items
		if envelope.Data.NextCursor != nil {
			view.NextCursor = *envelope.Data.NextCursor
		}
	case "detail":
		slug := chi.URLParam(r, "slug")
		response := invokeOrganizationModerationAPI(r, cfg, http.MethodGet, "/moderation/orgs/"+url.PathEscape(slug), nil, map[string]string{"slug": slug}, AdminModeratedOrganization(db))
		if response.Code != http.StatusOK {
			return fmt.Errorf("organization details returned %d", response.Code)
		}
		var envelope struct {
			Data moderatedOrganization `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			return err
		}
		view.Organization = &envelope.Data
	case "invites":
		response := invokeOrganizationModerationAPI(r, cfg, http.MethodGet, "/moderation/orgs/invites", nil, nil, AdminOrganizationCreationCodes(cfg, db))
		if response.Code != http.StatusOK {
			return fmt.Errorf("organization creation codes returned %d", response.Code)
		}
		var envelope struct {
			Data struct {
				Items []adminOrganizationCreationCodeView `json:"items"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			return err
		}
		view.Codes = envelope.Data.Items
	}
	return nil
}

func invokeOrganizationModerationAPI(r *http.Request, cfg *config.Config, method, target string, body []byte, params map[string]string, api http.HandlerFunc) *httptest.ResponseRecorder {
	version := cfg.Server.APIVersion
	if version == "" {
		version = "v1"
	}
	apiPath := "/api/" + version + "/server/" + url.PathEscape(cfg.Server.AdminPath) + target
	request := httptest.NewRequest(method, apiPath, bytes.NewReader(body)).WithContext(r.Context())
	if len(params) > 0 {
		route := chi.NewRouteContext()
		for key, value := range params {
			route.URLParams.Add(key, value)
		}
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
	}
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	return response
}

func organizationFormFieldsAllowed(r *http.Request, allowed ...string) bool {
	fields := make(map[string]bool, len(allowed))
	for _, field := range allowed {
		fields[field] = true
	}
	for field := range r.PostForm {
		if !fields[field] {
			return false
		}
	}
	return true
}

func organizationModerationPath(r *http.Request, cfg *config.Config) string {
	return pagePath(r, cfg, "/server/"+url.PathEscape(cfg.Server.AdminPath)+"/moderation/orgs")
}

func organizationModerationRedirect(w http.ResponseWriter, r *http.Request, cfg *config.Config, notice string) {
	http.Redirect(w, r, organizationModerationPath(r, cfg)+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
}

func organizationModerationRedirectTo(w http.ResponseWriter, r *http.Request, cfg *config.Config, slug, notice string) {
	http.Redirect(w, r, organizationModerationPath(r, cfg)+"/"+url.PathEscape(slug)+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
}
