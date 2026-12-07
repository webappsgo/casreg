package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestRegistryHandlersEnforceVisibilityAndOwnership(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:registry-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.Registry{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "registry-owner", Email: "owner@example.test", Role: model.RoleUser, IsActive: true}
	other := model.User{Username: "registry-other", Email: "other@example.test", Role: model.RoleUser, IsActive: true}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	router := chi.NewRouter()
	router.Get("/registries", ListRegistries(db))
	router.Post("/registries", CreateRegistry(db, nil))
	router.Get("/registries/{registry}", GetRegistry(db))
	router.Put("/registries/{registry}", UpdateRegistry(db))
	router.Delete("/registries/{registry}", DeleteRegistry(db, nil))

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/registries", strings.NewReader(`{"name":"public-images","visibility":"public"}`)).WithContext(ownerContext))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	incusCreate := httptest.NewRecorder()
	router.ServeHTTP(incusCreate, httptest.NewRequest(http.MethodPost, "/registries", strings.NewReader(`{"name":"incus-images","image_type":"incus"}`)).WithContext(ownerContext))
	if incusCreate.Code != http.StatusCreated || !strings.Contains(incusCreate.Body.String(), `"image_type": "incus"`) {
		t.Fatalf("Incus registry create status=%d body=%s", incusCreate.Code, incusCreate.Body.String())
	}

	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/registries", nil).WithContext(otherContext))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "public-images") {
		t.Fatalf("public registry missing from list: status=%d body=%s", list.Code, list.Body.String())
	}

	if err := db.Create(&model.Registry{Name: "private-images", Visibility: model.VisibilityPrivate, OwnerType: "user", OwnerID: owner.ID}).Error; err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		method  string
		path    string
		context context.Context
		want    int
	}{
		{name: "other cannot view private registry", method: http.MethodGet, path: "/registries/private-images", context: otherContext, want: http.StatusNotFound},
		{name: "other cannot update owner registry", method: http.MethodPut, path: "/registries/public-images", context: otherContext, want: http.StatusForbidden},
		{name: "owner can update", method: http.MethodPut, path: "/registries/public-images", context: ownerContext, want: http.StatusOK},
		{name: "owner can delete", method: http.MethodDelete, path: "/registries/public-images", context: ownerContext, want: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(`{"description":"updated"}`)).WithContext(test.context)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.want, recorder.Body.String())
			}
		})
	}
}

func TestRegistryHandlersRejectInvalidNamesAndVisibility(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:registry-invalid-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Registry{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Base: model.Base{ID: 9001}}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	for _, body := range []string{`{"name":"bad/name"}`, `{"name":"valid","visibility":"internal"}`, `{"name":"valid","image_type":"invalid"}`} {
		recorder := httptest.NewRecorder()
		CreateRegistry(db, nil).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/registries", strings.NewReader(body)).WithContext(ctx))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("body=%s status=%d response=%s", body, recorder.Code, recorder.Body.String())
		}
	}
	for _, name := range []string{"api", "ＡＰＩ", "admin2"} {
		recorder := httptest.NewRecorder()
		body := strings.NewReader(`{"name":"` + name + `"}`)
		CreateRegistry(db, nil).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/registries", body).WithContext(ctx))
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "REGISTRY_EXISTS") {
			t.Fatalf("reserved registry name %q status=%d response=%s", name, recorder.Code, recorder.Body.String())
		}
	}
}

func TestOrganizationRegistryOwnershipAndMemberVisibility(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:organization-registry-access?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "registry-org-owner", Email: "owner@example.test", Role: model.RoleUser, IsActive: true}
	member := model.User{Username: "registry-org-member", Email: "member@example.test", Role: model.RoleUser, IsActive: true}
	for _, user := range []*model.User{&owner, &member} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	organization := model.Organization{Name: "registry-team", Visibility: model.VisibilityPublic}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	for _, role := range []model.OrganizationMember{{OrganizationID: organization.ID, UserID: owner.ID, Role: model.OrgRoleOwner}, {OrganizationID: organization.ID, UserID: member.ID, Role: model.OrgRoleMember}} {
		if err := db.Create(&role).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	router.Post("/orgs/{slug}/registries", CreateRegistry(db, nil))
	router.Get("/orgs/{slug}/registries", ListOrganizationRegistries(db))
	router.Get("/registries/{registry}", GetRegistry(db))
	router.Post("/registries/{registry}/repositories", CreateRepository(db))
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	create := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/orgs/registry-team/registries", strings.NewReader(`{"name":"shared","visibility":"private"}`)).WithContext(ownerContext)
	router.ServeHTTP(create, request)
	if create.Code != http.StatusCreated || !strings.Contains(create.Body.String(), `"owner_type": "organization"`) {
		t.Fatalf("organization registry create status=%d body=%s", create.Code, create.Body.String())
	}
	memberContext := context.WithValue(context.Background(), middleware.UserContextKey, &member)
	read := httptest.NewRecorder()
	router.ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/registries/shared", nil).WithContext(memberContext))
	if read.Code != http.StatusOK {
		t.Fatalf("organization member could not read private registry: status=%d body=%s", read.Code, read.Body.String())
	}
	write := httptest.NewRecorder()
	router.ServeHTTP(write, httptest.NewRequest(http.MethodPost, "/registries/shared/repositories", strings.NewReader(`{"name":"blocked"}`)).WithContext(memberContext))
	if write.Code != http.StatusForbidden {
		t.Fatalf("regular organization member created repository: status=%d body=%s", write.Code, write.Body.String())
	}
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/orgs/registry-team/registries", nil))
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), `"name": "shared"`) {
		t.Fatalf("anonymous listing exposed private registry: status=%d body=%s", list.Code, list.Body.String())
	}
}
