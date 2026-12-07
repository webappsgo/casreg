package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminDeleteOrganizationSoftDeletesAndSchedulesPurge(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Organization{}, &model.OrganizationMember{}, &model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "test-org", DisplayName: "Test Organization", Visibility: model.VisibilityPublic}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("slug", organization.Name)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/moderation/orgs/test-org", strings.NewReader(`{"confirm":true,"slug":"test-org","reason":"Requested by the organization owner"}`))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	AdminDeleteOrganization(db).ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		Data struct {
			Slug       string `json:"slug"`
			Status     string `json:"status"`
			PurgeAfter string `json:"purge_after"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Slug != organization.Name || body.Data.Status != "deleted" || body.Data.PurgeAfter == "" {
		t.Fatalf("unexpected delete response: %+v", body.Data)
	}
	var state model.OrganizationModerationState
	if err := db.Where("organization_id = ?", organization.ID).First(&state).Error; err != nil {
		t.Fatal(err)
	}
	if state.Status != "deleted" || state.DeletedAt == nil || state.PurgeAfter == nil {
		t.Fatalf("soft-delete state was not persisted: %+v", state)
	}
}

func TestAdminCreateOrganizationRequiresActiveOwner(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.User{Username: "inactive", Email: "inactive@example.test", PasswordHash: "hash", IsActive: false, Status: "disabled"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "admin_only"}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/orgs", strings.NewReader(`{"slug":"new-org","name":"New Org","owner":"inactive"}`))
	response := httptest.NewRecorder()
	AdminCreateOrganization(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.Organization{}).Where("name = ?", "new-org").Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("organization was created for an inactive owner")
	}
}

func TestAdminCreateOrganizationPersistsOwnerStateAndAudit(t *testing.T) {
	db := organizationModerationTestDB(t)
	owner := model.User{Username: "owner", Email: "owner@example.test", PasswordHash: "hash", IsActive: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "open"}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/orgs", strings.NewReader(`{"slug":" New-Team ","name":"New Team","owner":"OWNER"}`))
	response := httptest.NewRecorder()
	AdminCreateOrganization(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"slug": "new-team"`) {
		t.Fatalf("organization create status=%d body=%s", response.Code, response.Body.String())
	}
	var organization model.Organization
	if err := db.Where("name = ?", "new-team").First(&organization).Error; err != nil {
		t.Fatal(err)
	}
	var membership model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ? AND role = ?", organization.ID, owner.ID, model.OrgRoleOwner).First(&membership).Error; err != nil {
		t.Fatalf("owner membership missing: %v", err)
	}
	var state model.OrganizationModerationState
	if err := db.Where("organization_id = ?", organization.ID).First(&state).Error; err != nil || state.Status != "active" {
		t.Fatalf("initial moderation state=%+v error=%v", state, err)
	}
	var audits int64
	if err := db.Model(&model.AuditLog{}).Where("action = ?", "org.created").Count(&audits).Error; err != nil || audits != 1 {
		t.Fatalf("creation audit count=%d error=%v", audits, err)
	}
}

func TestAdminModeratedOrganizationListCursorDetailAndStatus(t *testing.T) {
	db := organizationModerationTestDB(t)
	first := model.Organization{Name: "alpha", DisplayName: "Alpha", Visibility: model.VisibilityPublic, Description: "First team"}
	second := model.Organization{Name: "beta", DisplayName: "Beta", Visibility: model.VisibilityPublic, Description: "Second team"}
	if err := db.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "team-owner", Email: "owner@example.test", PasswordHash: "hash", IsActive: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: first.ID, UserID: owner.ID, Role: model.OrgRoleOwner}).Error; err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/orgs?limit=1", nil)
	response := httptest.NewRecorder()
	AdminModeratedOrganizations(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	var page struct {
		Data struct {
			Items      []moderatedOrganization `json:"items"`
			NextCursor *string                 `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Data.Items) != 1 || page.Data.Items[0].Slug != "alpha" || page.Data.Items[0].MemberCount != 1 || page.Data.NextCursor == nil {
		t.Fatalf("first moderation page=%+v", page.Data)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/orgs?cursor="+*page.Data.NextCursor, nil)
	response = httptest.NewRecorder()
	AdminModeratedOrganizations(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"slug": "beta"`) {
		t.Fatalf("cursor page status=%d body=%s", response.Code, response.Body.String())
	}

	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("slug", "alpha")
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/orgs/alpha", nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response = httptest.NewRecorder()
	AdminModeratedOrganization(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "First team") || !strings.Contains(response.Body.String(), `"owner_id"`) {
		t.Fatalf("detail status=%d body=%s", response.Code, response.Body.String())
	}

	routeContext = chi.NewRouteContext()
	routeContext.URLParams.Add("slug", "alpha")
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/moderation/orgs/alpha/status", nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response = httptest.NewRecorder()
	AdminSetOrganizationStatus(db, false).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status": "disabled"`) {
		t.Fatalf("disable status=%d body=%s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	AdminSetOrganizationStatus(db, true).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status": "active"`) {
		t.Fatalf("enable status=%d body=%s", response.Code, response.Body.String())
	}
	var audits int64
	if err := db.Model(&model.AuditLog{}).Where("action IN ?", []string{"org.disabled", "org.active"}).Count(&audits).Error; err != nil || audits != 2 {
		t.Fatalf("status audit count=%d error=%v", audits, err)
	}
}

func organizationModerationTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestOrganizationCreationCodesIssueListAndRevokeOneTimeSecret(t *testing.T) {
	db := organizationModerationTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.OrganizationCreationCode{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "primary", PasswordHash: "unused", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	const operatorToken = "adm_test_operator_token"
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{OperatorToken: operatorToken}, Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "invite"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Get("/api/v1/server/administration/organizations/codes", AdminOrganizationCreationCodes(cfg, db))
	router.Post("/api/v1/server/administration/organizations/codes", AdminIssueOrganizationCreationCode(cfg, db))
	router.Delete("/api/v1/server/administration/organizations/codes/{invite_id}", AdminRevokeOrganizationCreationCode(db))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/organizations/codes", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("empty code list status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/organizations/codes", strings.NewReader(`{"label":"Review invite","expires_in_days":3}`))
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("issue code status=%d body=%s", response.Code, response.Body.String())
	}
	var issued struct {
		Data struct {
			ID   uint   `json:"id"`
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if issued.Data.ID == 0 || !strings.HasPrefix(issued.Data.Code, "ocr_") {
		t.Fatalf("issued code response=%+v", issued.Data)
	}
	var saved model.OrganizationCreationCode
	if err := db.First(&saved, issued.Data.ID).Error; err != nil || saved.CodeHash != model.HashOrganizationCreationCode(issued.Data.Code) || saved.CodeHash == issued.Data.Code {
		t.Fatalf("one-time code persistence=%+v error=%v", saved, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/organizations/codes", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), issued.Data.Code) || !strings.Contains(response.Body.String(), "Review invite") {
		t.Fatalf("code list exposed its secret: status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/organizations/codes/"+strconv.FormatUint(uint64(issued.Data.ID), 10), nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status": "revoked"`) {
		t.Fatalf("revoke code status=%d body=%s", response.Code, response.Body.String())
	}
}
