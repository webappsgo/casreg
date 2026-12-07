package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestSecurityPolicyAdminAPIUpdatesAndResetsPolicy(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir(), Application: config.ApplicationConfig{Name: "casreg"}}
	handler := SecurityPolicyAdminAPI(cfg, db)

	put := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/security/policy", strings.NewReader(`{"policy":"## Custom\n\nPolicy for {fqdn}."}`))
	put.Header.Set("Content-Type", "application/json")
	putResponse := httptest.NewRecorder()
	handler.ServeHTTP(putResponse, put)
	if putResponse.Code != http.StatusOK || !strings.Contains(putResponse.Body.String(), `"is_default": false`) {
		t.Fatalf("PUT status=%d body=%s", putResponse.Code, putResponse.Body.String())
	}
	if cfg.Web.Security.Policy != "## Custom\n\nPolicy for {fqdn}." {
		t.Fatalf("config policy=%q", cfg.Web.Security.Policy)
	}
	stored, err := model.ReadWebAdminSetting(db, securityPolicySettingKey, "")
	if err != nil || stored != cfg.Web.Security.Policy {
		t.Fatalf("stored policy=%q err=%v", stored, err)
	}

	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/policy", nil)
	deleteResponse := httptest.NewRecorder()
	handler.ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusOK || !strings.Contains(deleteResponse.Body.String(), `"is_default": true`) {
		t.Fatalf("DELETE status=%d body=%s", deleteResponse.Code, deleteResponse.Body.String())
	}
	if cfg.Web.Security.Policy != "" {
		t.Fatalf("policy was not reset: %q", cfg.Web.Security.Policy)
	}
}

func TestSecurityPolicyAdminPageUsesResolvedLanguage(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	page := protectedAdminPage(cfg, db, SecurityPolicyAdminPage(cfg, db, os.DirFS("..")))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/policy?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Politique de divulgation de sécurité") || !strings.Contains(response.Body.String(), "Enregistrer la politique") {
		t.Fatalf("security policy page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSecurityPolicyAPIRejectsOversizeAndRendersSafely(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	oversized := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/security/policy", strings.NewReader(`{"policy":"`+strings.Repeat("x", securityPolicyLimit+1)+`"}`))
	oversizedResponse := httptest.NewRecorder()
	SecurityPolicyAdminAPI(&config.Config{ConfigDir: t.TempDir()}, db).ServeHTTP(oversizedResponse, oversized)
	if oversizedResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversize status=%d body=%s", oversizedResponse.Code, oversizedResponse.Body.String())
	}

	rendered := string(renderDisclosurePolicyMarkdown("## Policy\n\n<script>alert(1)</script> [outside](https://example.test) [local](/server/security)"))
	if strings.Contains(rendered, "<script>") || strings.Contains(rendered, `href="https://example.test"`) || !strings.Contains(rendered, "outside (https://example.test)") || !strings.Contains(rendered, `href="/server/security"`) {
		t.Fatalf("unsafe policy rendering: %s", rendered)
	}
}
