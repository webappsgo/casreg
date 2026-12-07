package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func TestPublicOrganizationProfileAndMemberPrivacy(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}, &model.Organization{}, &model.OrganizationMember{}, &model.OrganizationModerationState{}, &model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	publicMember := model.User{Username: "visible-member", Email: "visible@example.test", PasswordHash: "private", Role: model.RoleUser, IsActive: true, Visibility: model.VisibilityPublic}
	privateMember := model.User{Username: "private-member", Email: "hidden@example.test", PasswordHash: "secret", Role: model.RoleUser, IsActive: true, Visibility: model.VisibilityPrivate, OrgVisibility: false}
	for _, user := range []*model.User{&publicMember, &privateMember} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Model(&model.User{}).Where("id = ?", privateMember.ID).Update("org_visibility", false).Error; err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "public-team", DisplayName: "Public team", Description: "Public description", Website: "https://team.example.com", Location: "Remote", Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	for _, member := range []model.OrganizationMember{{OrganizationID: organization.ID, UserID: publicMember.ID, Role: model.OrgRoleOwner}, {OrganizationID: organization.ID, UserID: privateMember.ID, Role: model.OrgRoleMember}} {
		if err := db.Create(&member).Error; err != nil {
			t.Fatal(err)
		}
	}
	registry := model.Registry{Name: "team-images", OwnerType: "organization", OwnerID: organization.ID, IsPublic: true, Visibility: model.VisibilityPublic}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Repository{RegistryID: registry.ID, Name: "featured-image", Visibility: "inherit"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "open"}}
	router := chi.NewRouter()
	router.Get("/orgs/{slug}", PublicOrganizationProfile(cfg, db, server.Assets, false))
	router.Get("/api/orgs/{slug}", PublicOrganizationProfile(cfg, db, nil, true))
	router.Get("/api/orgs/{slug}/members", PublicOrganizationMembers(db))
	router.Get("/{username}", PublicVanityProfile(cfg, db, server.Assets))
	page := httptest.NewRecorder()
	router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/orgs/public-team", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Public team") || !strings.Contains(page.Body.String(), "2 members") || !strings.Contains(page.Body.String(), "featured-image") || !strings.Contains(page.Body.String(), `class="theme-dark"`) || !strings.Contains(page.Body.String(), `lang="en"`) || !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatalf("profile page status=%d body=%s", page.Code, page.Body.String())
	}
	spanish := httptest.NewRecorder()
	router.ServeHTTP(spanish, httptest.NewRequest(http.MethodGet, "/orgs/public-team?lang=es", nil))
	for _, expected := range []string{`lang="es"`, "2 miembros", "Registros e imágenes públicos", "Navegación principal", ">Español</a>"} {
		if spanish.Code != http.StatusOK || !strings.Contains(spanish.Body.String(), expected) {
			t.Errorf("Spanish organization profile page status=%d is missing %q", spanish.Code, expected)
		}
	}
	vanity := httptest.NewRecorder()
	router.ServeHTTP(vanity, httptest.NewRequest(http.MethodGet, "/public-team", nil))
	if vanity.Code != http.StatusOK || !strings.Contains(vanity.Body.String(), "Public team") || !strings.Contains(vanity.Body.String(), "featured-image") {
		t.Fatalf("organization vanity profile status=%d body=%s", vanity.Code, vanity.Body.String())
	}
	api := httptest.NewRecorder()
	router.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/orgs/public-team", nil))
	if api.Code != http.StatusOK || strings.Contains(api.Body.String(), "quota") || strings.Contains(api.Body.String(), "owner_id") {
		t.Fatalf("filtered profile API status=%d body=%s", api.Code, api.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data["member_count"] != float64(2) || envelope.Data["slug"] != organization.Name || envelope.Data["website"] != organization.Website || envelope.Data["location"] != organization.Location {
		t.Fatalf("profile data=%#v", envelope.Data)
	}
	members := httptest.NewRecorder()
	router.ServeHTTP(members, httptest.NewRequest(http.MethodGet, "/api/orgs/public-team/members", nil))
	if members.Code != http.StatusOK || !strings.Contains(members.Body.String(), "visible-member") || strings.Contains(members.Body.String(), "private-member") || strings.Contains(members.Body.String(), "hidden@example.test") || strings.Contains(members.Body.String(), "password_hash") {
		t.Fatalf("member list leaked private data: status=%d body=%s", members.Code, members.Body.String())
	}
}

func TestVanityProfileDoesNotResolveOrganizationWhenDisabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Organization{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Organization{Name: "hidden-team", DisplayName: "Hidden team", Visibility: model.VisibilityPublic, IsPublic: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: false, CreationMode: "open"}}
	router := chi.NewRouter()
	router.Get("/{username}", PublicVanityProfile(cfg, db, server.Assets))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/hidden-team", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled organization vanity route returned %d; want 404", response.Code)
	}
}
