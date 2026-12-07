package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type organizationPageToken struct {
	ID        uint
	Name      string
	Prefix    string
	Scope     string
	CreatedAt string
	ExpiresAt string
	Status    string
}

type organizationPageMember struct {
	ID       uint
	UserID   uint
	Username string
	Email    string
	Role     string
	JoinedAt string
}

type organizationPageItem struct {
	Slug        string
	Name        string
	Role        string
	MemberCount int64
}

type organizationPageUser struct {
	ID       uint
	Username string
}

type organizationPageData struct {
	ApplicationName string
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
	Section         string
	Title           string
	Description     string
	Slug            string
	CurrentUserID   uint
	Role            string
	CanManage       bool
	CanInvite       bool
	CanGrantAdmin   bool
	CanCreate       bool
	CreationMode    string
	Notice          string
	Error           string
	OneTimeToken    string
	Organizations   []organizationPageItem
	Organization    model.Organization
	Preferences     model.OrganizationPreference
	Members         []organizationPageMember
	Users           []organizationPageUser
	Tokens          []organizationPageToken
	Invites         []model.OrganizationInvite
	Sessions        []organizationSessionResponse
	Export          model.OrganizationAuditExport
	CanDownload     bool
}

type organizationPageTokenContextKey struct{}

// OrganizationManagementPage renders the authenticated organization pages.
// Sections are list, new, settings, members, invite, tokens, security, sessions,
// and audit_export. The organization dashboard remains PublicOrganizationProfile.
func OrganizationManagementPage(cfg *config.Config, db *gorm.DB, assets fs.FS, section string) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "user_organization_management.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Organization page is unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := organizationPageData{
			ApplicationName: config.InternalName,
			Language:        language,
			Dir:             languageDirection(language),
			Theme:           accountTheme(r, user),
			NextTheme:       nextPublicTheme(accountTheme(r, user)),
			CSRF:            middleware.CSRFTokenFromContext(r),
			Section:         section,
			CurrentUserID:   user.ID,
			Notice:          organizationPageNotice(language, r.URL.Query().Get("notice")),
		}
		if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
			view.ApplicationName = cfg.Application.Name
		}
		view.CanCreate = cfg != nil && cfg.Organizations.Enabled && (cfg.Organizations.CreationMode == "open" || cfg.Organizations.CreationMode == "invite")
		if cfg != nil {
			view.CreationMode = cfg.Organizations.CreationMode
		}
		view.Error = organizationPageError(language, r.URL.Query().Get("error"))
		if token, ok := r.Context().Value(organizationPageTokenContextKey{}).(string); ok {
			view.OneTimeToken = token
		}
		if section == "list" || section == "new" {
			if section == "list" {
				view.Title = i18n.Translate(language, "organization_management.title")
				view.Description = i18n.Translate(language, "organization_management.list_description")
				if err := loadOrganizationPageList(db, user.ID, &view); err != nil {
					http.Error(w, "Unable to load organizations", http.StatusInternalServerError)
					return
				}
			} else {
				if cfg == nil || !cfg.Organizations.Enabled || cfg.Organizations.CreationMode == "disabled" || cfg.Organizations.CreationMode == "admin_only" {
					http.NotFound(w, r)
					return
				}
				view.Title = i18n.Translate(language, "organization_management.new_title")
				view.Description = i18n.Translate(language, "organization_management.new_description")
			}
			organizationPageHeaders(w)
			_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
			return
		}

		slug := model.NormalizePublicName(chi.URLParam(r, "slug"))
		org, found := findOrganizationSlug(db, slug)
		if !found || !organizationActive(db, org.ID) {
			http.NotFound(w, r)
			return
		}
		var membership model.OrganizationMember
		memberErr := db.Where("organization_id = ? AND user_id = ?", org.ID, user.ID).First(&membership).Error
		if memberErr != nil {
			if errors.Is(memberErr, gorm.ErrRecordNotFound) {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Unable to load organization membership", http.StatusInternalServerError)
			}
			return
		}
		view.Slug, view.Organization, view.Role = org.Name, org, membership.Role
		view.CanManage = membership.Role == model.OrgRoleOwner || membership.Role == model.OrgRoleAdmin
		view.CanGrantAdmin = membership.Role == model.OrgRoleOwner
		view.CanInvite = view.CanManage
		if section != "members" && !view.CanManage {
			http.NotFound(w, r)
			return
		}
		if section == "members" && !view.CanManage && !organizationPublic(org) {
			http.NotFound(w, r)
			return
		}
		view.Title, view.Description = organizationPageTitle(language, section), i18n.Translate(language, "organization_management.description")
		if err := loadOrganizationPageSection(db, cfg, r, user.ID, section, &view); err != nil {
			http.Error(w, "Unable to load organization details", http.StatusInternalServerError)
			return
		}
		organizationPageHeaders(w)
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description)); err != nil {
			return
		}
	}
}

// OrganizationManagementWebAction dispatches CSRF-protected HTML forms to the
// same authorization and validation handlers as their API twins.
func OrganizationManagementWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		redirectSection := organizationPageActionSection(action)
		switch action {
		case "create":
			redirectSection = "new"
		}
		if err := r.ParseForm(); err != nil || !organizationFormFieldsAllowed(r, organizationPageActionFields(action)...) {
			organizationPageRedirectTo(w, r, cfg, redirectSection, "invalid")
			return
		}
		slug := model.NormalizePublicName(chi.URLParam(r, "slug"))
		var path string
		method := http.MethodPost
		var body []byte
		var params = map[string]string{}
		var api http.HandlerFunc
		var tokenResponse bool
		var redirectSlug = slug
		params["slug"], params["name"] = slug, slug
		switch action {
		case "create":
			if cfg == nil {
				organizationPageRedirectTo(w, r, cfg, "new", "invalid")
				return
			}
			values := map[string]any{"name": strings.TrimSpace(r.FormValue("slug")), "display_name": strings.TrimSpace(r.FormValue("name")), "description": strings.TrimSpace(r.FormValue("description")), "website": strings.TrimSpace(r.FormValue("website")), "location": strings.TrimSpace(r.FormValue("location")), "visibility": r.FormValue("visibility"), "creation_code": strings.TrimSpace(r.FormValue("creation_code"))}
			body, _ = json.Marshal(values)
			path, api = "/orgs", CreateOrganization(db, cfg)
		case "settings":
			values := map[string]any{"name": r.FormValue("name"), "description": r.FormValue("description"), "website": r.FormValue("website"), "location": r.FormValue("location"), "visibility": r.FormValue("visibility"), "default_member_role": r.FormValue("default_member_role"), "require_2fa": r.FormValue("require_2fa") == "on", "allow_invites": r.FormValue("allow_invites") == "on", "show_members": r.FormValue("show_members") == "on", "show_activity": r.FormValue("show_activity") == "on"}
			body, _ = json.Marshal(values)
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/settings", http.MethodPatch, UpdateOrganizationSettings(db)
		case "member-add":
			id, err := strconv.ParseUint(r.FormValue("user_id"), 10, 64)
			if err != nil || id == 0 {
				organizationPageRedirectTo(w, r, cfg, slug+"/members", "invalid")
				return
			}
			body, _ = json.Marshal(map[string]any{"user_id": id, "role": r.FormValue("role")})
			path, api = "/orgs/"+url.PathEscape(slug)+"/members", AddOrgMember(db)
		case "member-role":
			body, _ = json.Marshal(map[string]string{"role": r.FormValue("role")})
			params["member_id"] = chi.URLParam(r, "member_id")
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/members/"+url.PathEscape(params["member_id"]), http.MethodPatch, UpdateOrganizationMember(db)
		case "member-remove":
			body, _ = json.Marshal(map[string]string{"reason": strings.TrimSpace(r.FormValue("reason"))})
			params["member_id"] = chi.URLParam(r, "member_id")
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/members/"+url.PathEscape(params["member_id"]), http.MethodDelete, RemoveOrganizationMember(db)
		case "leave":
			params["slug"] = slug
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/members/me", http.MethodDelete, LeaveOrganization(db)
		case "invite":
			body, _ = json.Marshal(map[string]string{"email": strings.TrimSpace(r.FormValue("email")), "role": r.FormValue("role"), "expires_at": r.FormValue("expires_at")})
			path, api = "/orgs/"+url.PathEscape(slug)+"/invites", CreateOrganizationInvite(cfg, db)
		case "invite-revoke":
			params["invite_id"] = chi.URLParam(r, "invite_id")
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/invites/"+url.PathEscape(params["invite_id"]), http.MethodDelete, RevokeOrganizationInvite(db)
		case "transfer":
			id, err := strconv.ParseUint(r.FormValue("member_id"), 10, 64)
			if err != nil || id == 0 {
				organizationPageRedirectTo(w, r, cfg, slug+"/settings#danger", "invalid")
				return
			}
			body, _ = json.Marshal(map[string]any{"member_id": id, "password": r.FormValue("password"), "confirm": r.FormValue("confirm")})
			path, api = "/orgs/"+url.PathEscape(slug)+"/transfer", TransferOrganizationOwnership(db)
		case "delete":
			actor := middleware.GetUserFromContext(r.Context())
			org, found := findOrganizationSlug(db, slug)
			var membership model.OrganizationMember
			if actor == nil || !found || r.FormValue("confirm") != slug || db.Where("organization_id = ? AND user_id = ?", org.ID, actor.ID).First(&membership).Error != nil || membership.Role != model.OrgRoleOwner {
				organizationPageRedirectTo(w, r, cfg, slug+"/settings#danger", "invalid")
				return
			}
			var owner model.User
			if db.First(&owner, actor.ID).Error != nil || owner.CheckPassword(r.FormValue("password")) != nil {
				organizationPageRedirectTo(w, r, cfg, slug+"/settings#danger", "invalid")
				return
			}
			body, _ = json.Marshal(map[string]string{"password": r.FormValue("password"), "confirm": r.FormValue("confirm")})
			path, method, api = "/orgs/"+url.PathEscape(slug), http.MethodDelete, DeleteOrganization(db)
		case "token-create":
			body, _ = json.Marshal(map[string]any{"name": strings.TrimSpace(r.FormValue("name")), "scope": r.FormValue("scope"), "expires_in": r.FormValue("expires_in"), "expires_at": r.FormValue("expires_at")})
			path, api, tokenResponse = "/orgs/"+url.PathEscape(slug)+"/tokens", CreateOrganizationToken(cfg, db), true
		case "token-revoke":
			params["token_id"] = chi.URLParam(r, "token_id")
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/tokens/"+url.PathEscape(params["token_id"]), http.MethodDelete, RevokeOrganizationToken(db)
		case "token-rotate":
			params["token_id"] = chi.URLParam(r, "token_id")
			path, api, tokenResponse = "/orgs/"+url.PathEscape(slug)+"/tokens/"+url.PathEscape(params["token_id"])+"/rotate", RotateOrganizationToken(db), true
		case "session-revoke":
			params["session_id"] = chi.URLParam(r, "session_id")
			path, method, api = "/orgs/"+url.PathEscape(slug)+"/security/sessions/"+url.PathEscape(params["session_id"]), http.MethodDelete, RevokeOrganizationSession(db)
		case "audit-export":
			OrganizationAuditExportWebAction(cfg, db).ServeHTTP(w, r)
			return
		default:
			http.NotFound(w, r)
			return
		}
		response := invokeOrganizationManagementAPI(r, cfg, method, path, body, params, api)
		if response.Code < 200 || response.Code >= 300 {
			target := redirectSection
			switch action {
			case "create":
				target = "new"
			}
			organizationPageRedirectTo(w, r, cfg, target, "failed")
			return
		}
		if tokenResponse {
			var envelope struct {
				Data struct {
					Token string `json:"token"`
				} `json:"data"`
			}
			if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.Data.Token == "" {
				organizationPageRedirectTo(w, r, cfg, slug+"/tokens", "failed")
				return
			}
			ctx := context.WithValue(r.Context(), organizationPageTokenContextKey{}, envelope.Data.Token)
			r = r.WithContext(ctx)
			organizationPageRedirectRender(w, r, cfg, db, "tokens", "created")
			return
		}
		if action == "create" {
			var envelope struct {
				Data model.Organization `json:"data"`
			}
			if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.Data.Name == "" {
				organizationPageRedirectTo(w, r, cfg, "", "failed")
				return
			}
			redirectSlug = envelope.Data.Name
		}
		target := redirectSection
		notice := "saved"
		switch action {
		case "create":
			target, notice = redirectSlug, "created"
		case "leave":
			target, notice = "", "left"
		case "invite":
			notice = "invited"
		case "token-revoke", "invite-revoke", "session-revoke", "member-remove":
			notice = "removed"
		}
		organizationPageRedirectTo(w, r, cfg, target+"?notice="+notice, "")
	}
}

func organizationPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func organizationPageTitle(language, section string) string {
	key := map[string]string{"settings": "settings_title", "members": "members_title", "invite": "invite_title", "tokens": "tokens_title", "security": "security_title", "sessions": "sessions_title", "audit_export": "export_title"}[section]
	if key == "" {
		key = "title"
	}
	return i18n.Translate(language, "organization_management."+key)
}

func organizationPageNotice(language, value string) string {
	if value == "" {
		return ""
	}
	key := map[string]string{"created": "created", "saved": "saved", "removed": "removed", "left": "left", "invited": "invited", "revoked": "revoked", "exported": "exported"}[value]
	if key == "" {
		key = "saved"
	}
	return i18n.Translate(language, "organization_management.notice_"+key)
}

func organizationPageError(language, value string) string {
	if value == "" {
		return ""
	}
	return i18n.Translate(language, "organization_management.action_failed")
}

func organizationPageActionFields(action string) []string {
	fields := map[string][]string{
		"create":     {"csrf_token", "slug", "name", "description", "website", "location", "visibility", "creation_code"},
		"settings":   {"csrf_token", "name", "description", "website", "location", "visibility", "default_member_role", "require_2fa", "allow_invites", "show_members", "show_activity"},
		"member-add": {"csrf_token", "user_id", "role"}, "member-role": {"csrf_token", "role"},
		"member-remove": {"csrf_token", "reason"}, "leave": {"csrf_token"},
		"invite": {"csrf_token", "email", "role", "expires_at"}, "invite-revoke": {"csrf_token"},
		"transfer": {"csrf_token", "member_id", "password", "confirm"}, "delete": {"csrf_token", "password", "confirm"},
		"token-create": {"csrf_token", "name", "scope", "expires_in", "expires_at"},
		"token-revoke": {"csrf_token"}, "token-rotate": {"csrf_token"},
		"session-revoke": {"csrf_token"}, "audit-export": {"csrf_token", "format", "from", "to"},
	}
	return fields[action]
}

func organizationPageActionSection(action string) string {
	return map[string]string{"settings": "settings", "member-add": "members", "member-role": "members", "member-remove": "members", "leave": "", "invite": "invite", "invite-revoke": "invite", "transfer": "settings#danger", "delete": "settings#danger", "token-create": "tokens", "token-revoke": "tokens", "token-rotate": "tokens", "session-revoke": "sessions", "audit-export": "audit_export"}[action]
}

func organizationPageRedirectTo(w http.ResponseWriter, r *http.Request, cfg *config.Config, target, notice string) {
	path := "/orgs"
	if target != "" {
		path += "/" + strings.TrimPrefix(target, "/")
	}
	query := ""
	if notice != "" {
		query = "?notice=" + url.QueryEscape(notice)
	}
	http.Redirect(w, r, pagePath(r, cfg, path+query), http.StatusSeeOther)
}

func organizationPageRedirectRender(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, section, notice string) {
	if notice != "" {
		query := r.URL.Query()
		query.Set("notice", notice)
		r.URL.RawQuery = query.Encode()
	}
	OrganizationManagementPage(cfg, db, server.Assets, section).ServeHTTP(w, r)
}

func loadOrganizationPageList(db *gorm.DB, userID uint, view *organizationPageData) error {
	var organizations []model.Organization
	if err := db.Joins("JOIN organization_members ON organization_members.organization_id = organizations.id AND organization_members.deleted_at IS NULL").Where("organization_members.user_id = ?", userID).Order("organizations.display_name ASC, organizations.name ASC").Find(&organizations).Error; err != nil {
		return err
	}
	for _, org := range organizations {
		var member model.OrganizationMember
		if err := db.Where("organization_id = ? AND user_id = ?", org.ID, userID).First(&member).Error; err != nil {
			return err
		}
		var count int64
		if err := db.Model(&model.OrganizationMember{}).Where("organization_id = ?", org.ID).Count(&count).Error; err != nil {
			return err
		}
		name := org.DisplayName
		if name == "" {
			name = org.Name
		}
		view.Organizations = append(view.Organizations, organizationPageItem{Slug: org.Name, Name: name, Role: member.Role, MemberCount: count})
	}
	return nil
}

func loadOrganizationPageSection(db *gorm.DB, cfg *config.Config, r *http.Request, userID uint, section string, view *organizationPageData) error {
	org := view.Organization
	if section == "settings" || section == "security" {
		preferences := model.OrganizationPreference{OrganizationID: org.ID, DefaultMemberRole: model.OrgRoleMember, AllowInvites: true, ShowMembers: true, ShowActivity: true, NotifyNewMember: true, NotifyMemberLeave: true, NotifyRoleChange: true, NotifyTokenActivity: true, NotifyBilling: true}
		if err := db.Where("organization_id = ?", org.ID).FirstOrCreate(&preferences).Error; err != nil {
			return err
		}
		view.Preferences = preferences
	}
	switch section {
	case "settings":
	case "members":
		var members []model.OrganizationMember
		if err := db.Preload("User").Where("organization_id = ?", org.ID).Order("created_at ASC, id ASC").Find(&members).Error; err != nil {
			return err
		}
		for _, member := range members {
			name := member.User.Username
			if member.User.DisplayName != "" {
				name = member.User.DisplayName
			}
			item := organizationPageMember{ID: member.ID, UserID: member.UserID, Username: name, Role: member.Role, JoinedAt: member.CreatedAt.UTC().Format(time.RFC3339)}
			if view.CanManage {
				item.Email = member.User.Email
			}
			view.Members = append(view.Members, item)
		}
		if view.CanManage {
			var users []model.User
			query := db.Where("is_active = ? AND status = ?", true, "active").Where("id NOT IN (?)", db.Model(&model.OrganizationMember{}).Select("user_id").Where("organization_id = ?", org.ID)).Order("username ASC").Limit(500)
			if err := query.Find(&users).Error; err != nil {
				return err
			}
			for _, user := range users {
				view.Users = append(view.Users, organizationPageUser{ID: user.ID, Username: user.Username})
			}
		}
	case "invite":
		if err := db.Where("organization_id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?", org.ID, time.Now().UTC()).Order("created_at DESC, id DESC").Find(&view.Invites).Error; err != nil {
			return err
		}
	case "tokens":
		var tokens []model.OrganizationToken
		if err := db.Where("organization_id = ?", org.ID).Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, token := range tokens {
			status := "active"
			if token.RevokedAt != nil {
				status = "revoked"
			} else if token.ExpiresAt != nil && !token.ExpiresAt.After(now) {
				status = "expired"
			}
			view.Tokens = append(view.Tokens, organizationPageToken{ID: token.ID, Name: token.Name, Prefix: token.Prefix + "…", Scope: token.Scope, CreatedAt: token.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: formatOptionalUTC(token.ExpiresAt), Status: status})
		}
	case "security":
	case "sessions":
		response := invokeOrganizationManagementAPI(r, cfg, http.MethodGet, "/orgs/"+url.PathEscape(org.Name)+"/security/sessions", nil, map[string]string{"slug": org.Name}, ListOrganizationSessions(db))
		if response.Code != http.StatusOK {
			return fmt.Errorf("organization sessions returned %d", response.Code)
		}
		var envelope struct {
			Data []organizationSessionResponse `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			return err
		}
		view.Sessions = envelope.Data
	case "audit_export":
		if err := db.Where("organization_id = ?", org.ID).Order("created_at DESC").First(&view.Export).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		view.CanDownload = view.Export.Status == "ready" && (view.Export.RequestedByID == userID || view.Role == model.OrgRoleOwner)
	default:
		return fmt.Errorf("unknown organization page section %q", section)
	}
	return nil
}

func invokeOrganizationManagementAPI(r *http.Request, cfg *config.Config, method, target string, body []byte, params map[string]string, api http.HandlerFunc) *httptest.ResponseRecorder {
	version := "v1"
	if cfg != nil && strings.TrimSpace(cfg.Server.APIVersion) != "" {
		version = strings.TrimSpace(cfg.Server.APIVersion)
	}
	request := httptest.NewRequest(method, "/api/"+url.PathEscape(version)+target, bytes.NewReader(body)).WithContext(r.Context())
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

func formatOptionalUTC(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}
