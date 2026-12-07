package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestImageStarsAPIIsUniqueAndLimitedToPublicImages(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.Star{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "star-user", Email: "star@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "public", ImageType: "oci", IsPublic: true, Visibility: model.VisibilityPublic, OwnerType: "user", OwnerID: user.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: registry.ID, Name: "alpine", IsPublic: true, Visibility: model.VisibilityPublic}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	router := chi.NewRouter()
	router.Post("/images/{image}/stars", ImageStarsAPI(db, false))
	router.Delete("/images/{image}/stars", ImageStarsAPI(db, true))
	request := func(method string, image string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(method, "/images/"+image+"/stars", nil).WithContext(ctx))
		return recorder
	}
	path := "oci_repo:" + strconv.FormatUint(uint64(repository.ID), 10)
	first := request(http.MethodPost, path)
	if first.Code != http.StatusCreated || !strings.Contains(first.Body.String(), `"starred": true`) || !strings.Contains(first.Body.String(), `"star_count": 1`) {
		t.Fatalf("first star response = %d %s", first.Code, first.Body.String())
	}
	second := request(http.MethodPost, path)
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"star_count": 1`) {
		t.Fatalf("duplicate star response = %d %s", second.Code, second.Body.String())
	}
	var count int64
	if err := db.Model(&model.Star{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("star rows = %d, error = %v", count, err)
	}
	private := model.Repository{RegistryID: registry.ID, Name: "private", Visibility: model.VisibilityPrivate}
	if err := db.Create(&private).Error; err != nil {
		t.Fatal(err)
	}
	denied := request(http.MethodPost, "oci_repo:"+strconv.FormatUint(uint64(private.ID), 10))
	if denied.Code != http.StatusNotFound {
		t.Fatalf("private image star status = %d, want 404", denied.Code)
	}
	removed := request(http.MethodDelete, path)
	if removed.Code != http.StatusOK || !strings.Contains(removed.Body.String(), `"starred": false`) || !strings.Contains(removed.Body.String(), `"star_count": 0`) {
		t.Fatalf("remove response = %d %s", removed.Code, removed.Body.String())
	}
}
