package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/middleware"
)

func TestAdminInfoPageAndAPI(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Application.Name = "casreg"
	cfg.Version = "1.2.3"
	cfg.CommitID = "abc123"
	cfg.BuildEpoch = "1796169600"
	cfg.Server.Mode = "production"
	cfg.Database.Type = "sqlite"
	cfg.Storage.Backend = "local"

	page := protectedAdminPage(cfg, db, AdminInfoPage(cfg, db, os.DirFS("..")))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/info?lang=es", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	for _, want := range []string{`lang="es" dir="ltr"`, "Información del servidor", "Información de compilación", "1.2.3", "abc123", "production", "sqlite", "local", "csrf_token", `id="navigation"`, `class="admin-footer site-footer"`, `href="/server/administration/info" aria-current="page"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Errorf("info page status=%d lacks %q: %s", response.Code, want, response.Body.String())
		}
	}

	apiResponse := httptest.NewRecorder()
	AdminInfoAPI(cfg)(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/info", nil))
	if apiResponse.Code != http.StatusOK {
		t.Fatalf("info API status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	var envelope struct {
		OK   bool      `json:"ok"`
		Data adminInfo `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Version != "1.2.3" || envelope.Data.Commit != "abc123" || envelope.Data.Mode != "production" || envelope.Data.Database != "sqlite" || envelope.Data.Storage != "local" || envelope.Data.BuildDate == "N/A" {
		t.Fatalf("unexpected info API response: %+v", envelope)
	}
}
