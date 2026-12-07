package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminServerRolesAPIValidatesAndManagesRoles(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ServerRole{}); err != nil {
		t.Fatal(err)
	}
	if err := model.SeedBuiltInServerRoles(db); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/server/roles", AdminServerRolesAPI(db))
	router.Post("/api/v1/server/roles", AdminServerRolesAPI(db))
	router.Get("/api/v1/server/roles/{id}", AdminServerRolesAPI(db))
	router.Patch("/api/v1/server/roles/{id}", AdminServerRolesAPI(db))
	router.Delete("/api/v1/server/roles/{id}", AdminServerRolesAPI(db))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		protected.ServeHTTP(res, req)
		return res
	}
	if got := request(http.MethodGet, "/api/v1/server/roles", "", false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d", got.Code)
	}
	listed := request(http.MethodGet, "/api/v1/server/roles", "", true)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"name": "moderator"`) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/server/roles", `{"name":"bad","unknown":true}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", got.Code, got.Body.String())
	}
	created := request(http.MethodPost, "/api/v1/server/roles", `{"name":"auditor","permissions":["read","moderate"]}`, true)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"name": "auditor"`) {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var role model.ServerRole
	if err := db.Where("name = ?", "auditor").First(&role).Error; err != nil {
		t.Fatal(err)
	}
	if got := request(http.MethodGet, "/api/v1/server/roles/not-a-number", "", true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid identifier status=%d", got.Code)
	}
	if got := request(http.MethodGet, "/api/v1/server/roles/999", "", true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing role status=%d", got.Code)
	}
	if got := request(http.MethodPatch, "/api/v1/server/roles/"+strconvUint(uint64(role.ID)), `{"name":"auditor","permissions":["write"]}`, true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"write"`) {
		t.Fatalf("update status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPatch, "/api/v1/server/roles/"+strconvUint(uint64(role.ID)), `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("incomplete update status=%d", got.Code)
	}
	if got := request(http.MethodPatch, "/api/v1/server/roles/3", `{"name":"root","permissions":["read"]}`, true); got.Code != http.StatusForbidden {
		t.Fatalf("built-in update status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodDelete, "/api/v1/server/roles/"+strconvUint(uint64(role.ID)), `{"replacement_role_id":3}`, true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"deleted"`) {
		t.Fatalf("delete status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodDelete, "/api/v1/server/roles/3", `{"replacement_role_id":2}`, true); got.Code != http.StatusForbidden {
		t.Fatalf("built-in delete status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPut, "/api/v1/server/roles", `{}`, true); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status=%d", got.Code)
	}
}
