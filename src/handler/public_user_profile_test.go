package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func TestPublicUserProfileFiltersPrivateFieldsAndContent(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}, &model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	owner := model.User{Base: model.Base{CreatedAt: createdAt}, Username: "profile-owner", Email: "owner@example.test", PasswordHash: "private-hash", Role: model.RoleUser, IsActive: true, Visibility: model.VisibilityPublic, AvatarType: "gravatar", Bio: "Public biography", Location: "Public location", Website: "https://example.test"}
	private := model.User{Username: "profile-private", Email: "private@example.test", PasswordHash: "another-secret", Role: model.RoleAdmin, IsActive: true, Visibility: model.VisibilityPrivate, AvatarType: "gravatar"}
	noPreferences := model.User{Username: "profile-no-preferences", Email: "no-preferences@example.test", IsActive: true, Visibility: model.VisibilityPublic, AvatarType: "gravatar"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&private).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&noPreferences).Error; err != nil {
		t.Fatal(err)
	}
	preference := model.UserPreference{UserID: owner.ID, ShowEmail: true}
	if err := db.Create(&preference).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "owner-images", DisplayName: "Owner images", Description: "Public registry", OwnerType: "user", OwnerID: owner.ID, IsPublic: true, Visibility: model.VisibilityPublic}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	for _, repository := range []model.Repository{
		{RegistryID: registry.ID, Name: "featured", Visibility: "inherit"},
		{RegistryID: registry.ID, Name: "private", Visibility: model.VisibilityPrivate},
	} {
		if err := db.Create(&repository).Error; err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Server: config.ServerConfig{Timezone: "Asia/Tokyo"}}
	api := chi.NewRouter()
	api.Get("/users/{username}", PublicUserProfile(cfg, db, server.Assets, true))
	response := httptest.NewRecorder()
	api.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/users/profile-owner", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("public API status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data["username"] != owner.Username || envelope.Data["email"] != owner.Email || envelope.Data["bio"] != owner.Bio {
		t.Fatalf("public profile fields missing: %#v", envelope.Data)
	}
	response = httptest.NewRecorder()
	api.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/users/profile-no-preferences", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("profile without preferences status=%d body=%s", response.Code, response.Body.String())
	}
	var preferenceCount int64
	if err := db.Model(&model.UserPreference{}).Where("user_id = ?", noPreferences.ID).Count(&preferenceCount).Error; err != nil {
		t.Fatal(err)
	}
	if preferenceCount != 0 {
		t.Fatal("public profile query created a user preference row")
	}
	for _, field := range []string{"id", "role", "password_hash", "email_verified", "last_login", "visibility"} {
		if _, exists := envelope.Data[field]; exists {
			t.Errorf("public profile exposed private field %q", field)
		}
	}

	if err := db.Model(&model.UserPreference{}).Where("user_id = ?", owner.ID).Update("show_email", false).Error; err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	api.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/users/profile-owner", nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), owner.Email) {
		t.Fatalf("email was not kept private: status=%d body=%s", response.Code, response.Body.String())
	}
	privateRequest := httptest.NewRequest(http.MethodGet, "/users/profile-private", nil)
	privateResponse := httptest.NewRecorder()
	api.ServeHTTP(privateResponse, privateRequest)
	if privateResponse.Code != http.StatusNotFound {
		t.Fatalf("private profile status=%d body=%s", privateResponse.Code, privateResponse.Body.String())
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &private)
	privateRequest = httptest.NewRequest(http.MethodGet, "/users/profile-private", nil).WithContext(ownerContext)
	privateResponse = httptest.NewRecorder()
	api.ServeHTTP(privateResponse, privateRequest)
	if privateResponse.Code != http.StatusOK {
		t.Fatalf("owner could not view private profile: status=%d body=%s", privateResponse.Code, privateResponse.Body.String())
	}

	page := chi.NewRouter()
	page.Get("/users/{username}", PublicUserProfile(cfg, db, server.Assets, false))
	pageResponse := httptest.NewRecorder()
	page.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "/users/profile-owner", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "owner-images") || !strings.Contains(pageResponse.Body.String(), "featured") || strings.Contains(pageResponse.Body.String(), "private") || !strings.Contains(pageResponse.Body.String(), i18n.FormatDateForRequest(createdAt, "en", cfg.Server.Timezone, false)) || !strings.Contains(pageResponse.Body.String(), `class="theme-dark" data-theme="dark"`) || !strings.Contains(pageResponse.Body.String(), `lang="en"`) || !strings.Contains(pageResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("public profile page content status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	autoRequest := httptest.NewRequest(http.MethodGet, "/users/profile-owner", nil)
	autoRequest.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	pageResponse = httptest.NewRecorder()
	page.ServeHTTP(pageResponse, autoRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `class="theme-auto"`) || strings.Contains(pageResponse.Body.String(), `data-theme=`) {
		t.Fatalf("automatic theme should defer to color-scheme media queries: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	pageResponse = httptest.NewRecorder()
	page.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "/users/profile-owner?lang=es", nil))
	for _, expected := range []string{`lang="es"`, "Navegación principal", "Registros e imágenes públicos", "Ubicación", ">Español</a>"} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), expected) {
			t.Errorf("Spanish user profile page status=%d is missing %q", pageResponse.Code, expected)
		}
	}
}

func TestPublicVanityProfileDoesNotResolveReservedNames(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}, &model.Organization{}); err != nil {
		t.Fatal(err)
	}
	reservedUser := model.User{Username: "support", IsActive: true, Visibility: model.VisibilityPublic}
	if err := db.Create(&reservedUser).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/{username}", PublicVanityProfile(&config.Config{}, db, server.Assets))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/support", nil))
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "<html") || !strings.Contains(response.Body.String(), "404") {
		t.Fatalf("reserved vanity route status=%d body=%s", response.Code, response.Body.String())
	}
}
