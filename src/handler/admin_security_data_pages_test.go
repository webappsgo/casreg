package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/securitydata"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminSecurityDataPagesRenderWithConfiguredAndUnavailableData(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	blocklists, err := securitydata.NewBlocklistManager(t.TempDir(), cfg.Security.Blocklists, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GeoIP = config.GeoIPConfig{Presets: map[string][]string{"restricted": {"US", "CA"}}}
	router := chi.NewRouter()
	router.Get("/server/administration/network/blocklists", AdminBlocklistsPage(cfg, db, server.Assets, blocklists, ""))
	router.Get("/server/administration/network/geoip", AdminGeoIPPage(cfg, db, server.Assets, nil, ""))
	page := protectedAdminPage(cfg, db, router)
	for _, test := range []struct {
		path string
		text string
	}{
		{path: "/server/administration/network/blocklists", text: "Network blocklists"},
		{path: "/server/administration/network/geoip", text: "GeoIP policy"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response := httptest.NewRecorder()
		page.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.text) || !strings.Contains(response.Body.String(), `class="site-header"`) {
			t.Fatalf("admin GET %s status=%d body=%s", test.path, response.Code, response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/blocklists?check_ip=not-an-ip", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "not-an-ip</code>") {
		t.Fatalf("invalid blocklist IP was reflected: status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/network/geoip?preset=restricted&source=allow", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "US, CA") {
		t.Fatalf("GeoIP preset selection status=%d body=%s", response.Code, response.Body.String())
	}
}
