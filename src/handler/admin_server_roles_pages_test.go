package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminServerRolePagesCreateEditAndDelete(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ServerRole{}); err != nil {
		t.Fatal(err)
	}
	if err := model.SeedBuiltInServerRoles(db); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/users/roles", AdminServerRolesPage(cfg, db, os.DirFS("..")))
	router.Post("/server/administration/users/roles", AdminServerRolesPage(cfg, db, os.DirFS("..")))
	router.Get("/server/administration/users/roles/{id}", AdminServerRolePage(cfg, db, os.DirFS("..")))
	router.Post("/server/administration/users/roles/{id}", AdminServerRolePage(cfg, db, os.DirFS("..")))
	router.Post("/server/administration/users/roles/{id}/delete", AdminDeleteServerRolePage(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
		w := httptest.NewRecorder()
		page.ServeHTTP(w, r)
		return w
	}
	list := get("/server/administration/users/roles")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Server roles") || !strings.Contains(list.Body.String(), `name="permissions" value="moderate"`) || !strings.Contains(list.Body.String(), `name="csrf_token"`) {
		t.Fatalf("role list status=%d body=%s", list.Code, list.Body.String())
	}
	post := func(path, form string) *httptest.ResponseRecorder {
		csrf, err := middleware.GenerateCSRFToken(cfg)
		if err != nil {
			t.Fatal(err)
		}
		form += "&csrf_token=" + url.QueryEscape(csrf)
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		w := httptest.NewRecorder()
		page.ServeHTTP(w, r)
		return w
	}
	created := post("/server/administration/users/roles", "name=content-reviewer&permissions=read&permissions=moderate")
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "notice=created") {
		t.Fatalf("role create status=%d location=%q", created.Code, created.Header().Get("Location"))
	}
	var role model.ServerRole
	if err := db.Where("name = ?", "content-reviewer").First(&role).Error; err != nil {
		t.Fatal(err)
	}
	detail := get("/server/administration/users/roles/" + strconv.FormatUint(uint64(role.ID), 10))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `value="read" checked`) || !strings.Contains(detail.Body.String(), `name="replacement_role_id"`) || !strings.Contains(detail.Body.String(), `/users/roles/`+strconv.FormatUint(uint64(role.ID), 10)+`/delete`) {
		t.Fatalf("role detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	updated := post("/server/administration/users/roles/"+strconv.FormatUint(uint64(role.ID), 10), "name=content-reviewer&permissions=write")
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("role update status=%d", updated.Code)
	}
	user := createAdminPageFlowUser(t, db, "role-assigned", "role-assigned@example.test")
	if err := db.Model(&user).Update("role_id", role.ID).Error; err != nil {
		t.Fatal(err)
	}
	deleted := post("/server/administration/users/roles/"+strconv.FormatUint(uint64(role.ID), 10)+"/delete", "confirm=content-reviewer&replacement_role_id=3")
	if deleted.Code != http.StatusSeeOther || !strings.Contains(deleted.Header().Get("Location"), "notice=deleted") {
		t.Fatalf("role delete status=%d location=%q", deleted.Code, deleted.Header().Get("Location"))
	}
	var assigned model.User
	if err := db.First(&assigned, user.ID).Error; err != nil || assigned.RoleID != 3 {
		t.Fatalf("role assignment was not replaced: role_id=%d err=%v", assigned.RoleID, err)
	}
}

func TestAdminServerRolePagesProtectBuiltinsAndRequireExactDeleteConfirmation(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.ServerRole{}); err != nil {
		t.Fatal(err)
	}
	if err := model.SeedBuiltInServerRoles(db); err != nil {
		t.Fatal(err)
	}
	role, err := model.CreateServerRole(db, "temporary", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/users/roles/{id}", AdminServerRolePage(cfg, db, os.DirFS("..")))
	router.Post("/server/administration/users/roles/{id}", AdminServerRolePage(cfg, db, os.DirFS("..")))
	router.Post("/server/administration/users/roles/{id}/delete", AdminDeleteServerRolePage(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/users/roles/1", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Built-in roles cannot be changed") || strings.Contains(response.Body.String(), `method="post" action="/server/administration/users/roles/1"`) {
		t.Fatalf("built-in role page status=%d body=%s", response.Code, response.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := "confirm=wrong&replacement_role_id=3&csrf_token=" + url.QueryEscape(csrf)
	request = httptest.NewRequest(http.MethodPost, "/server/administration/users/roles/"+strconv.FormatUint(uint64(role.ID), 10)+"/delete", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("wrong delete confirmation status=%d", response.Code)
	}
	var retained model.ServerRole
	if err := db.First(&retained, role.ID).Error; err != nil {
		t.Fatalf("wrong confirmation deleted role: %v", err)
	}
}
