package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminTrackingPageSavesSettingsAndShowsSafePreview(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/tracking"
	router := chi.NewRouter()
	page := AdminTrackingPage(cfg, db, server.Assets)
	router.Get(path, page)
	router.Head(path, page)
	router.Post(path, page)
	app := protectedAdminPage(cfg, db, router)
	request := func(method, target string, values url.Values, csrf string) *httptest.ResponseRecorder {
		var body *strings.Reader
		if values == nil {
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(values.Encode())
		}
		req := httptest.NewRequest(method, target, body)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		if csrf != "" {
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.ServeHTTP(response, req)
		return response
	}
	get := request(http.MethodGet, path, nil, "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Analytics tracking") || !strings.Contains(get.Body.String(), `name="type"`) || !strings.Contains(get.Body.String(), `name="csrf_token"`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrf}, "type": {"matomo"}, "site_id": {"7"}, "url": {"https://metrics.example.com"}}
	post := request(http.MethodPost, path, values, csrf)
	if post.Code != http.StatusSeeOther || !strings.Contains(post.Header().Get("Location"), "notice=saved") {
		t.Fatalf("POST status=%d location=%q body=%s", post.Code, post.Header().Get("Location"), post.Body.String())
	}
	if cfg.Server.Tracking.Type != "matomo" || cfg.Server.Tracking.ID != "7" || cfg.Server.Tracking.URL != "https://metrics.example.com" {
		t.Fatalf("tracking config not updated: %+v", cfg.Server.Tracking)
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "config.tracking_updated").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("tracking configuration audit count=%d err=%v", auditCount, err)
	}
	preview := request(http.MethodGet, path, nil, "")
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), `src=&#34;/server/tracking.js&#34;`) || strings.Contains(preview.Body.String(), `src="/server/tracking.js"`) {
		t.Fatalf("tracking preview was not safely text escaped: status=%d body=%s", preview.Code, preview.Body.String())
	}
}

func TestAdminTrackingTestRejectsPrivateAddress(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Server.Tracking.Type = "umami"
	cfg.Server.Tracking.ID = "d9428888-122b-4c7b-8f39-2e9e4c1259ee"
	cfg.Server.Tracking.URL = "https://127.0.0.1"
	path := "/server/administration/tracking/test"
	router := chi.NewRouter()
	router.Post(path, AdminTrackingTestWebAction(cfg))
	app := protectedAdminPage(cfg, db, router)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrf}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	app.ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=failed") {
		t.Fatalf("private endpoint test status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
}
