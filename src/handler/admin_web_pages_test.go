package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminWebEditorPagesRenderWithPrivateCaching(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.WebAdminSetting{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	routes := []struct {
		path    string
		handler http.HandlerFunc
		text    string
	}{
		{path: "/server/administration/web/announcements", handler: AdminAnnouncementsPage(cfg, db, server.Assets), text: "Announcements"},
		{path: "/server/administration/web/footer", handler: AdminFooterPage(cfg, db, server.Assets), text: "Footer"},
		{path: "/server/administration/web/pages", handler: AdminPagesPage(cfg, db, server.Assets), text: "Public pages"},
		{path: "/server/administration/web/robots", handler: AdminWebSettingsPage(cfg, db, server.Assets, "robots"), text: "Robots"},
	}
	for _, route := range routes {
		router.Get(route.path, route.handler)
	}
	page := protectedAdminPage(cfg, db, router)
	for _, route := range routes {
		request := httptest.NewRequest(http.MethodGet, route.path, nil)
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response := httptest.NewRecorder()
		page.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(response.Body.String(), `class="site-header"`) || !strings.Contains(response.Body.String(), route.text) {
			t.Fatalf("admin page GET %s status=%d headers=%v body=%s", route.path, response.Code, response.Header(), response.Body.String())
		}
	}
}
