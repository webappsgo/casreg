package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminOrganizationModerationPagesRenderCurrentState(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Organizations.Enabled = true
	cfg.Organizations.CreationMode = "invite"
	if err := db.AutoMigrate(&model.OrganizationModerationState{}, &model.OrganizationCreationCode{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "team-alpha", DisplayName: "Team Alpha", Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationModerationState{OrganizationID: organization.ID, Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	user := createAdminPageFlowUser(t, db, "owner", "owner@example.test")
	if err := db.Create(&model.OrganizationMember{OrganizationID: organization.ID, UserID: user.ID, Role: model.OrgRoleOwner}).Error; err != nil {
		t.Fatal(err)
	}
	assets := os.DirFS("..")
	for _, test := range []struct {
		name, path, section string
		params              map[string]string
		contains            []string
	}{
		{name: "list", path: "/server/administration/moderation/orgs", section: "list", contains: []string{"Team Alpha", "team-alpha"}},
		{name: "detail", path: "/server/administration/moderation/orgs/team-alpha", section: "detail", params: map[string]string{"slug": "team-alpha"}, contains: []string{"Team Alpha", "Schedule organization deletion", `name="confirm"`, `name="reason"`}},
		{name: "new", path: "/server/administration/moderation/orgs/new", section: "new", contains: []string{`name="slug"`, `name="owner"`, `method="post"`}},
		{name: "creation codes", path: "/server/administration/moderation/orgs/invites", section: "invites", contains: []string{"No creation codes have been issued.", `name="expires_in_days"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
			request = organizationModerationRequestParams(request, test.params)
			response := httptest.NewRecorder()
			protectedAdminPage(cfg, db, AdminOrganizationModerationPage(cfg, db, assets, test.section)).ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("page response status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
			}
			for _, expected := range test.contains {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("page omitted %q: %s", expected, response.Body.String())
				}
			}
			if test.section == "list" && strings.Contains(response.Body.String(), "owner@example.test") {
				t.Fatal("organization list exposed owner email")
			}
		})
	}
}

func TestAdminOrganizationModerationCreateActionUsesSessionAndCSRF(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Organizations.Enabled = true
	cfg.Organizations.CreationMode = "admin_only"
	if err := db.AutoMigrate(&model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	createAdminPageFlowUser(t, db, "owner", "owner@example.test")
	request, csrf := organizationModerationPost(t, cfg, session, "/server/administration/moderation/orgs", url.Values{
		"slug": {"team-beta"}, "name": {"Team Beta"}, "owner": {"owner"},
	})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminOrganizationModerationWebAction(cfg, db, "create")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/moderation/orgs?notice=created" {
		t.Fatalf("create response status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var organization model.Organization
	if err := db.Where("name = ?", "team-beta").First(&organization).Error; err != nil {
		t.Fatal(err)
	}
	var owner model.OrganizationMember
	if err := db.Where("organization_id = ? AND role = ?", organization.ID, model.OrgRoleOwner).First(&owner).Error; err != nil {
		t.Fatal(err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ?", "org.created").First(&audit).Error; err != nil || audit.ActorKind != "server_admin" {
		t.Fatalf("organization creation audit=%+v error=%v csrf=%t", audit, err, csrf != "")
	}
}

func TestAdminOrganizationModerationActionsRejectInvalidCSRFAndConfirmation(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Organizations.Enabled = true
	cfg.Organizations.CreationMode = "open"
	if err := db.AutoMigrate(&model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "team-gamma", DisplayName: "Team Gamma", Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationModerationState{OrganizationID: organization.ID, Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	badCSRF := httptest.NewRequest(http.MethodPost, "/server/administration/moderation/orgs", strings.NewReader("slug=bad&name=Bad&owner=missing"))
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRF.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminOrganizationModerationWebAction(cfg, db, "create")).ServeHTTP(response, badCSRF)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF response status=%d body=%s", response.Code, response.Body.String())
	}
	request, _ := organizationModerationPost(t, cfg, session, "/server/administration/moderation/orgs/team-gamma/delete", url.Values{
		"confirm": {"team-wrong"}, "reason": {"requested by the organization owner"},
	})
	request = organizationModerationRequestParams(request, map[string]string{"slug": "team-gamma"})
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminOrganizationModerationWebAction(cfg, db, "delete")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "/team-gamma?notice=invalid") {
		t.Fatalf("bad confirmation response status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var saved model.Organization
	if err := db.Where("name = ?", "team-gamma").First(&saved).Error; err != nil || saved.Status == "deleted" {
		t.Fatalf("bad confirmation changed organization: %+v error=%v", saved, err)
	}
}

func TestAdminOrganizationCreationCodeAppearsOnceAndIsNeverListed(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Organizations.Enabled = true
	cfg.Organizations.CreationMode = "invite"
	if err := db.AutoMigrate(&model.OrganizationCreationCode{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	request, _ := organizationModerationPost(t, cfg, session, "/server/administration/moderation/orgs/invites", url.Values{
		"label": {"Partner onboarding"}, "expires_in_days": {"7"},
	})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminOrganizationModerationWebAction(cfg, db, "issue-code")).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Location") != "" || response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("issue response status=%d headers=%v", response.Code, response.Header())
	}
	secret := regexp.MustCompile(`ocr_[A-Za-z0-9_-]+`).FindString(response.Body.String())
	if secret == "" {
		t.Fatalf("one-time code was not shown: %s", response.Body.String())
	}
	var saved model.OrganizationCreationCode
	if err := db.First(&saved).Error; err != nil || saved.CodeHash == secret || saved.CodeHash != model.HashOrganizationCreationCode(secret) {
		t.Fatalf("creation code storage exposed secret: code=%+v error=%v", saved, err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/orgs/invites", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	list := httptest.NewRecorder()
	assets := os.DirFS("..")
	protectedAdminPage(cfg, db, AdminOrganizationModerationPage(cfg, db, assets, "invites")).ServeHTTP(list, get)
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), secret) || !strings.Contains(list.Body.String(), "Partner onboarding") {
		t.Fatalf("creation-code list leaked code or omitted metadata: status=%d body=%s", list.Code, list.Body.String())
	}
}

func organizationModerationPost(t *testing.T, cfg *config.Config, session, path string, values url.Values) (*http.Request, string) {
	t.Helper()
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values.Set("csrf_token", csrf)
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	return request, csrf
}

func organizationModerationRequestParams(request *http.Request, params map[string]string) *http.Request {
	if len(params) == 0 {
		return request
	}
	route := chi.NewRouteContext()
	for key, value := range params {
		route.URLParams.Add(key, value)
	}
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}
