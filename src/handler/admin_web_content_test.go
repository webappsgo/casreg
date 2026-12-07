package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminAnnouncementsAPIValidatesAndPersistsReplacement(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.WebAdminSetting{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/announcements", AdminAnnouncementsAPI(cfg, db))
	router.Patch("/api/announcements", AdminAnnouncementsAPI(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	body := `{"web":{"announcements":{"enabled":true,"messages":[{"id":"maintenance","type":"warning","title":"Maintenance","message":"Scheduled maintenance","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","dismissible":true}]}}}`
	request := httptest.NewRequest(http.MethodPatch, "/api/announcements", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"id": "maintenance"`) {
		t.Fatalf("announcement update status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "config.updated").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("announcement audit count=%d err=%v", count, err)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/announcements", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	get.Header.Set("Authorization", "Bearer "+token)
	getResponse := httptest.NewRecorder()
	page.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `"enabled": true`) {
		t.Fatalf("announcement read status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}

	invalid := strings.Replace(body, `"end":"2026-01-02T00:00:00Z"`, `"end":"2025-12-31T00:00:00Z"`, 1)
	request = httptest.NewRequest(http.MethodPatch, "/api/announcements", strings.NewReader(invalid))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid announcement interval status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminFooterAPIReturnsSanitizedPreviewAndRejectsUnsafeSchemes(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/footer", AdminFooterAPI(cfg, db))
	router.Patch("/api/footer", AdminFooterAPI(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodPatch, "/api/footer", strings.NewReader(`{"html":"<p>Safe <strong>footer</strong></p><script>alert(1)</script><a href=\"javascript:alert(1)\">bad</a>"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	var result struct {
		Data struct {
			Preview string `json:"preview"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !strings.Contains(result.Data.Preview, "<strong>footer</strong>") || strings.Contains(result.Data.Preview, "<script") || strings.Contains(result.Data.Preview, "javascript:") {
		t.Fatalf("unsafe footer preview status=%d body=%s", response.Code, response.Body.String())
	}
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, "/api/footer", nil)
	getRequest.Header.Set("Authorization", "Bearer "+token)
	page.ServeHTTP(get, getRequest)
	var persisted struct {
		Data struct {
			HTML string `json:"html"`
		} `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &persisted); err != nil {
		t.Fatal(err)
	}
	if get.Code != http.StatusOK || persisted.Data.HTML != `<p>Safe <strong>footer</strong></p><script>alert(1)</script><a href="javascript:alert(1)">bad</a>` {
		t.Fatalf("footer did not persist raw source: status=%d body=%s", get.Code, get.Body.String())
	}
}

func TestAdminPagesAPIResetAndNotFound(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/pages", AdminPagesAPI(cfg, db))
	router.Get("/api/pages/{page}", AdminPagesAPI(cfg, db))
	router.Patch("/api/pages/{page}", AdminPagesAPI(cfg, db))
	router.Delete("/api/pages/{page}", AdminPagesAPI(cfg, db))
	page := protectedAdminPage(cfg, db, router)
	form := `{"format":"md","body":"Custom about content"}`
	request := httptest.NewRequest(http.MethodPatch, "/api/pages/about", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Custom about content") {
		t.Fatalf("page update status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/pages/about", nil)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"reset": true`) {
		t.Fatalf("page reset status=%d body=%s", response.Code, response.Body.String())
	}
	unknown := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/pages/header", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.Header.Set("Authorization", "Bearer "+token)
	page.ServeHTTP(unknown, request)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unsupported page status=%d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestWebAdminSettingModelUpsertsConcurrentValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:web-admin-setting-upsert?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"first", "second"} {
		if err := model.WriteWebAdminSetting(db, "web/robots", value); err != nil {
			t.Fatal(err)
		}
	}
	value, err := model.ReadWebAdminSetting(db, "web/robots", "missing")
	if err != nil || value != "second" {
		t.Fatalf("stored setting=%q err=%v", value, err)
	}
}

func TestAdminWebSettingsAcceptOnlyDeclaredSectionFields(t *testing.T) {
	if err := validateWebSettings("robots", map[string]any{"allow": []any{"/"}}); err != nil {
		t.Fatal(err)
	}
	if err := validateWebSettings("robots", map[string]any{"ai_bots": true}); err == nil {
		t.Fatal("unknown robots field was accepted")
	}
}
