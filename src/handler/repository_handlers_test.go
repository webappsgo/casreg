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

func TestRepositoryHandlersRespectVisibilityAndOwnership(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:repository-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "repo-owner", Email: "repo-owner@example.test", Role: model.RoleUser, IsActive: true}
	other := model.User{Username: "repo-other", Email: "repo-other@example.test", Role: model.RoleUser, IsActive: true}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "public-images", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: owner.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	router := chi.NewRouter()
	router.Get("/registries/{registry}/repositories", ListRepositories(db))
	router.Post("/registries/{registry}/repositories", CreateRepository(db))
	router.Get("/registries/{registry}/repositories/{repository}", GetRepository(db))
	router.Put("/registries/{registry}/repositories/{repository}", UpdateRepository(db))
	router.Delete("/registries/{registry}/repositories/{repository}", DeleteRepository(db, nil))

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/registries/public-images/repositories", strings.NewReader(`{"name":"alpine-base","visibility":"inherit"}`)).WithContext(ownerContext))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	if err := db.Create(&model.Repository{RegistryID: registry.ID, Name: "hidden", Visibility: model.VisibilityPrivate}).Error; err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/registries/public-images/repositories", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "alpine-base") || strings.Contains(list.Body.String(), "hidden") {
		t.Fatalf("public repository missing: status=%d body=%s", list.Code, list.Body.String())
	}
	privateGet := httptest.NewRecorder()
	router.ServeHTTP(privateGet, httptest.NewRequest(http.MethodGet, "/registries/public-images/repositories/hidden", nil))
	if privateGet.Code != http.StatusNotFound {
		t.Fatalf("private repository leaked under public registry: status=%d body=%s", privateGet.Code, privateGet.Body.String())
	}
	update := httptest.NewRecorder()
	router.ServeHTTP(update, httptest.NewRequest(http.MethodPut, "/registries/public-images/repositories/alpine-base", strings.NewReader(`{"description":"updated"}`)).WithContext(otherContext))
	if update.Code != http.StatusForbidden {
		t.Fatalf("non-owner update status=%d body=%s", update.Code, update.Body.String())
	}
	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/registries/public-images/repositories/alpine-base", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("public repository read status=%d body=%s", get.Code, get.Body.String())
	}
	remove := httptest.NewRecorder()
	router.ServeHTTP(remove, httptest.NewRequest(http.MethodDelete, "/registries/public-images/repositories/alpine-base", nil).WithContext(ownerContext))
	if remove.Code != http.StatusOK {
		t.Fatalf("owner delete status=%d body=%s", remove.Code, remove.Body.String())
	}
}

func TestRepositoryHandlersRejectInvalidNamesAndHiddenContent(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:repository-invalid-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "repo-invalid", Email: "repo-invalid@example.test", Role: model.RoleUser}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "private", Visibility: model.VisibilityPrivate, OwnerType: "user", OwnerID: user.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	createRouter := chi.NewRouter()
	createRouter.Post("/registries/{registry}/repositories", CreateRepository(db))
	for _, name := range []string{"bad/name"} {
		recorder := httptest.NewRecorder()
		body := strings.NewReader(`{"name":"` + name + `"}`)
		createRouter.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/registries/private/repositories", body).WithContext(ctx))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("invalid repository name %q status=%d body=%s", name, recorder.Code, recorder.Body.String())
		}
	}
	for _, name := range []string{"api", "ＡＰＩ", "admin2", "favicon.ico"} {
		recorder := httptest.NewRecorder()
		body := strings.NewReader(`{"name":"` + name + `"}`)
		createRouter.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/registries/private/repositories", body).WithContext(ctx))
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "REPOSITORY_EXISTS") {
			t.Fatalf("reserved repository name %q status=%d body=%s", name, recorder.Code, recorder.Body.String())
		}
	}

	other := model.User{Username: "repo-visitor", Email: "repo-visitor@example.test", Role: model.RoleUser}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	privateRepo := model.Repository{RegistryID: registry.ID, Name: "hidden", Visibility: model.VisibilityPrivate}
	if err := db.Create(&privateRepo).Error; err != nil {
		t.Fatal(err)
	}
	readRouter := chi.NewRouter()
	readRouter.Get("/registries/{registry}/repositories/{repository}", GetRepository(db))
	hidden := httptest.NewRecorder()
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	readRouter.ServeHTTP(hidden, httptest.NewRequest(http.MethodGet, "/registries/private/repositories/hidden", nil).WithContext(otherContext))
	if hidden.Code != http.StatusNotFound {
		t.Fatalf("private repository leaked with status=%d body=%s", hidden.Code, hidden.Body.String())
	}
}
