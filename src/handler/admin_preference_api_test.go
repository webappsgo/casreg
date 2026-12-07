package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminPreferencesAPIOwnershipAndPartialUpdate(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-preference-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(token), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Get("/api/v1/server/administration/{username}/preferences", AdminPreferencesAPI(db))
	router.Patch("/api/v1/server/administration/{username}/preferences", AdminPreferencesAPI(db))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, body, username string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/server/administration/"+username+"/preferences", strings.NewReader(body))
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, request)
		return response
	}
	initial := request(http.MethodGet, "", "operator")
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"theme": "dark"`) || !strings.Contains(initial.Body.String(), `"notifications"`) {
		t.Fatalf("initial preferences status=%d body=%s", initial.Code, initial.Body.String())
	}
	updated := request(http.MethodPatch, `{"theme":"light","notifications":{"webui":{"backup_failed":false}}}`, "operator")
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"theme": "light"`) || !strings.Contains(updated.Body.String(), `"backup_failed": false`) {
		t.Fatalf("updated preferences status=%d body=%s", updated.Code, updated.Body.String())
	}
	invalid := request(http.MethodPatch, `{"font_size":"huge"}`, "operator")
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid preferences status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	foreign := request(http.MethodGet, "", "other-admin")
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign preferences status=%d body=%s", foreign.Code, foreign.Body.String())
	}
}
