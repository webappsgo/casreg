package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminURLDetectionSettingsAPIGetAndPatch(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.Server.URLDetection = config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	t.Setenv("DOMAIN", "registry.example.com")
	handler := adminURLDetectionAPIRouter(cfg, db)
	getRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/url/settings", nil)
	getRequest.Header.Set("Authorization", "Bearer "+token)
	getResponse := httptest.NewRecorder()
	handler.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Settings["public_origin"] != cfg.Server.PublicOrigin || envelope.Data.Settings["inferred_wildcard"] != "" {
		t.Fatalf("GET settings = %+v", envelope)
	}

	patchRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"url_detection":{"learning":false,"min_samples":5,"sample_window":"2m"},"public_origin":"http://127.0.0.1:8080"}`))
	patchRequest.Header.Set("Content-Type", "application/json")
	patchRequest.Header.Set("Authorization", "Bearer "+token)
	patchResponse := httptest.NewRecorder()
	handler.ServeHTTP(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusOK || cfg.Server.PublicOrigin != "http://127.0.0.1:8080" || cfg.Server.URLDetection != (config.URLDetectionConfig{Learning: false, MinSamples: 5, SampleWindow: 2 * time.Minute, LogChanges: true, LiveReload: true}) {
		t.Fatalf("PATCH status=%d origin=%q settings=%+v body=%s", patchResponse.Code, cfg.Server.PublicOrigin, cfg.Server.URLDetection, patchResponse.Body.String())
	}
	var events int64
	if err := db.Model(&model.AuditLog{}).Where("actor_id = ? AND action = ?", admin.ID, "config.updated").Count(&events).Error; err != nil || events != 1 {
		t.Fatalf("config.updated events = %d, err=%v", events, err)
	}
}

func TestAdminURLDetectionSettingsAPIRejectsUnknownReadonlyAndInvalidValues(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	handler := adminURLDetectionAPIRouter(cfg, db)
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "unknown key", body: `{"url_detection":{"unknown":true}}`, want: http.StatusBadRequest},
		{name: "readonly key", body: `{"detected_domains":["evil.example.com"]}`, want: http.StatusBadRequest},
		{name: "invalid origin", body: `{"public_origin":"http://registry.example.com"}`, want: http.StatusUnprocessableEntity},
		{name: "invalid sample count", body: `{"url_detection":{"min_samples":0}}`, want: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func adminURLDetectionAPIRouter(cfg *config.Config, db *gorm.DB) http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	path := "/api/v1/server/administration/url/settings"
	router.Get(path, AdminURLDetectionSettingsAPI(cfg, db))
	router.Patch(path, AdminURLDetectionSettingsAPI(cfg, db))
	return router
}
