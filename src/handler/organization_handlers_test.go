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
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestOrganizationHandlersCreateManageMembersAndProtectOwner(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:organization-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "org-owner", Email: "org-owner@example.test", Role: model.RoleUser}
	member := model.User{Username: "org-member", Email: "org-member@example.test", Role: model.RoleUser}
	other := model.User{Username: "org-other", Email: "org-other@example.test", Role: model.RoleUser}
	for _, user := range []*model.User{&owner, &member, &other} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	router := chi.NewRouter()
	router.Get("/organizations", ListOrganizations(db))
	router.Post("/organizations", CreateOrganization(db))
	router.Get("/organizations/{name}", GetOrganization(db))
	router.Put("/organizations/{name}", UpdateOrganization(db))
	router.Delete("/organizations/{name}", DeleteOrganization(db))
	router.Post("/organizations/{name}/members", AddOrgMember(db))
	router.Get("/organizations/{name}/members", ListOrgMembers(db))
	router.Delete("/organizations/{name}/members/{username}", RemoveOrgMember(db))

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/organizations", strings.NewReader(`{"name":"acme","visibility":"private"}`)).WithContext(ownerContext))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	var created struct {
		Data model.Organization `json:"data"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !created.Data.IsOwner(db, owner.ID) {
		t.Fatal("organization creator was not assigned as owner")
	}
	defaultVisibility := httptest.NewRecorder()
	router.ServeHTTP(defaultVisibility, httptest.NewRequest(http.MethodPost, "/organizations", strings.NewReader(`{"name":"open-team","website":"https://example.test","location":"Remote"}`)).WithContext(ownerContext))
	if defaultVisibility.Code != http.StatusCreated || !strings.Contains(defaultVisibility.Body.String(), `"visibility": "public"`) || !strings.Contains(defaultVisibility.Body.String(), `"website": "https://example.test"`) {
		t.Fatalf("default public organization profile status=%d body=%s", defaultVisibility.Code, defaultVisibility.Body.String())
	}
	nameCollision := httptest.NewRecorder()
	router.ServeHTTP(nameCollision, httptest.NewRequest(http.MethodPost, "/organizations", strings.NewReader(`{"name":"org-owner"}`)).WithContext(ownerContext))
	if nameCollision.Code != http.StatusConflict || !strings.Contains(nameCollision.Body.String(), `"error": "ORGANIZATION_EXISTS"`) {
		t.Fatalf("organization accepted a username collision: status=%d body=%s", nameCollision.Code, nameCollision.Body.String())
	}

	add := httptest.NewRecorder()
	body := `{"user_id":` + strconvFormat(member.ID) + `,"role":"member"}`
	router.ServeHTTP(add, httptest.NewRequest(http.MethodPost, "/organizations/acme/members", strings.NewReader(body)).WithContext(ownerContext))
	if add.Code != http.StatusCreated {
		t.Fatalf("add member status=%d body=%s", add.Code, add.Body.String())
	}
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/organizations/acme/members", nil).WithContext(ownerContext))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "org-member") {
		t.Fatalf("list members status=%d body=%s", list.Code, list.Body.String())
	}

	for _, test := range []struct {
		name    string
		method  string
		path    string
		context context.Context
		body    string
		want    int
	}{
		{name: "private organization hidden", method: http.MethodGet, path: "/organizations/acme", context: otherContext, want: http.StatusNotFound},
		{name: "non-member cannot edit", method: http.MethodPut, path: "/organizations/acme", context: otherContext, body: `{"description":"no"}`, want: http.StatusForbidden},
		{name: "last owner remains", method: http.MethodDelete, path: "/organizations/acme/members/org-owner", context: ownerContext, want: http.StatusConflict},
		{name: "owner deletes organization", method: http.MethodDelete, path: "/organizations/acme", context: ownerContext, want: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(test.method, test.path, strings.NewReader(test.body)).WithContext(test.context))
			if recorder.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.want, recorder.Body.String())
			}
		})
	}
}

func strconvFormat(value uint) string {
	return strconv.FormatUint(uint64(value), 10)
}
