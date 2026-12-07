package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestImagePullStatsAPIRequiresOwnershipAndReturnsCompleteRanges(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.PullStat{}, &model.IncusImage{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "pull-owner", Email: "pull-owner@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	outsider := model.User{Username: "pull-outsider", Email: "pull-outsider@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "pull-registry", OwnerType: "user", OwnerID: owner.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{Name: "image", RegistryID: registry.ID}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	now := utcDay(time.Now().UTC())
	if err := db.Create(&model.PullStat{ResourceType: model.PullResourceOCIRepository, ResourceID: repository.ID, Date: now, PullCount: 7}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/images/{resource_type}/{image_id}/pull-stats", ImagePullStatsAPI(db))
	call := func(user *model.User, path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		if user != nil {
			request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if got := call(nil, "/api/v1/images/oci_repo/"+strconvUint(uint64(repository.ID))+"/pull-stats"); got.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous stats status=%d", got.Code)
	}
	if got := call(&owner, "/api/v1/images/unknown/"+strconvUint(uint64(repository.ID))+"/pull-stats"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid resource type status=%d", got.Code)
	}
	if got := call(&owner, "/api/v1/images/oci_repo/not-a-number/pull-stats"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid image ID status=%d", got.Code)
	}
	if got := call(&owner, "/api/v1/images/oci_repo/999/pull-stats"); got.Code != http.StatusNotFound {
		t.Fatalf("missing repository status=%d", got.Code)
	}
	if got := call(&outsider, "/api/v1/images/oci_repo/"+strconvUint(uint64(repository.ID))+"/pull-stats"); got.Code != http.StatusForbidden {
		t.Fatalf("non-owner stats status=%d", got.Code)
	}
	if got := call(&owner, "/api/v1/images/oci_repo/"+strconvUint(uint64(repository.ID))+"/pull-stats?range=invalid"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid range status=%d", got.Code)
	}
	weekly := call(&owner, "/api/v1/images/oci_repo/"+strconvUint(uint64(repository.ID))+"/pull-stats?range=weekly")
	if weekly.Code != http.StatusOK {
		t.Fatalf("weekly stats status=%d body=%s", weekly.Code, weekly.Body.String())
	}
	var weeklyEnvelope struct {
		Data []PullStatsBucket `json:"data"`
	}
	if err := json.Unmarshal(weekly.Body.Bytes(), &weeklyEnvelope); err != nil {
		t.Fatal(err)
	}
	if len(weeklyEnvelope.Data) != 7 || weeklyEnvelope.Data[len(weeklyEnvelope.Data)-1].PullCount != 7 {
		t.Fatalf("weekly buckets = %+v", weeklyEnvelope.Data)
	}
	monthly := call(&owner, "/api/v1/images/oci_repo/"+strconvUint(uint64(repository.ID))+"/pull-stats?range=monthly")
	if monthly.Code != http.StatusOK || !strings.Contains(monthly.Body.String(), `"date"`) {
		t.Fatalf("monthly stats status=%d body=%s", monthly.Code, monthly.Body.String())
	}
}
