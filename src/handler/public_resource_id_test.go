package handler

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestPublicRepositoryResourceIDUsesStablePublicPrimaryKey(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}); err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "library", IsGlobal: true, Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "system"}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	publicRepo := model.Repository{RegistryID: registry.ID, Name: "public-image", Visibility: "inherit"}
	privateRepo := model.Repository{RegistryID: registry.ID, Name: "private-image", Visibility: model.VisibilityPrivate}
	if err := db.Create(&publicRepo).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&privateRepo).Error; err != nil {
		t.Fatal(err)
	}
	resolver := PublicRepositoryResourceID(db)
	for _, test := range []struct {
		name       string
		repository string
		want       string
	}{
		{name: "public repository", repository: publicRepo.Name, want: "repository:1"},
		{name: "private repository", repository: privateRepo.Name},
	} {
		t.Run(test.name, func(t *testing.T) {
			routeContext := chi.NewRouteContext()
			routeContext.URLParams.Add("registry", registry.Name)
			routeContext.URLParams.Add("repository", test.repository)
			req := httptest.NewRequest("GET", "/api/v1/registries/library/repositories/"+test.repository, nil)
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, routeContext))
			if got := resolver(req); got != test.want {
				t.Fatalf("resource ID = %q, want %q", got, test.want)
			}
		})
	}
}
