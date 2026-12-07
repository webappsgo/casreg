package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminServerSettingsAPIReadsAndPartiallyPersistsSettings(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := "adm_server_settings_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "administration", Port: 8080, Mode: "production", Host: "0.0.0.0", FQDN: "registry.example.com"}}
	router := chi.NewRouter()
	const path = "/api/v1/server/administration/settings"
	router.Get(path, AdminServerSettingsAPI(cfg))
	router.Patch(path, AdminServerSettingsAPI(cfg))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+credential)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, req)
		return response
	}
	initial := request(http.MethodGet, "")
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"port": 8080`) || strings.Contains(initial.Body.String(), "token") {
		t.Fatalf("settings GET status=%d body=%s", initial.Code, initial.Body.String())
	}
	updated := request(http.MethodPatch, `{"server":{"port":"8081,8444","fqdn":"new.example.com"}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"restart_required": true`) || cfg.Server.Port != 8081 || cfg.Server.HTTPSPort != 8444 || cfg.Server.FQDN != "new.example.com" {
		t.Fatalf("settings PATCH status=%d cfg=%+v body=%s", updated.Code, cfg.Server, updated.Body.String())
	}
	unknown := request(http.MethodPatch, `{"server":{"unknown":true}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown setting status=%d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestAdminServerSettingsAPIRequiresAdministrator(t *testing.T) {
	cfg := &config.Config{}
	response := httptest.NewRecorder()
	AdminServerSettingsAPI(cfg).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
}
