package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminSecuritySettingsAPIGetPatchAndValidation(t *testing.T) {
	cfg, db, protected := adminSecuritySettingsFixture(t)
	router := chi.NewRouter()
	router.Get("/api/v1/server/administration/security/settings", AdminSecuritySettingsAPI(cfg))
	router.Patch("/api/v1/server/administration/security/settings", AdminSecuritySettingsAPI(cfg))
	page := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/security/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+protected)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}
	get := request(http.MethodGet, "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"settings"`) || !strings.Contains(get.Body.String(), `"soft_lock_attempts": 5`) {
		t.Fatalf("security settings GET status=%d body=%s", get.Code, get.Body.String())
	}
	updated := request(http.MethodPatch, `{"rate_limit":{"read":{"requests":240,"window":300}},"security":{"account_lockout":{"soft_lock_attempts":6}},"ip_block":{"max_duration":"14d"}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"requests": 240`) || cfg.RateLimit.Read.Requests != 240 || cfg.RateLimit.Read.Window != 5*time.Minute || cfg.Security.AccountLockout.SoftLockAttempts != 6 || cfg.Security.IPBlock.MaxDuration != 14*24*time.Hour {
		t.Fatalf("security settings PATCH status=%d body=%s config=%+v", updated.Code, updated.Body.String(), cfg)
	}
	if response := request(http.MethodPatch, `{"rate_limit":{"strict":{"requests":12}}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("security settings accepted a key outside its page contract: status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, `{"rate_limit":{"read":{"requests":0}}}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("security settings accepted an invalid value: status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, `{"unlisted":true}`); response.Code != http.StatusBadRequest {
		t.Fatalf("security settings accepted an unknown key: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminRateLimitAPIGetPatchAndPersist(t *testing.T) {
	cfg, db, token := adminSecuritySettingsFixture(t)
	router := chi.NewRouter()
	router.Get("/api/v1/server/administration/security/ratelimit", AdminRateLimitAPI(cfg))
	router.Patch("/api/v1/server/administration/security/ratelimit", AdminRateLimitAPI(cfg))
	page := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/security/ratelimit", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		page.ServeHTTP(response, req)
		return response
	}
	get := request(http.MethodGet, "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"global_burst": 240`) || !strings.Contains(get.Body.String(), `"auth_failures"`) {
		t.Fatalf("rate limit GET status=%d body=%s", get.Code, get.Body.String())
	}
	patch := request(http.MethodPatch, `{"write":{"requests":15,"window":60},"auth_failures":{"prefix_requests":24}}`)
	if patch.Code != http.StatusOK || cfg.RateLimit.Write.Requests != 15 || cfg.RateLimit.AuthFailures.PrefixRequests != 24 {
		t.Fatalf("rate limit PATCH status=%d body=%s", patch.Code, patch.Body.String())
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(contents), "prefix_requests: 24") || !strings.Contains(string(contents), "requests: 15") {
		t.Fatalf("rate limit settings were not persisted: contents=%s error=%v", contents, err)
	}
	var envelope struct {
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(patch.Body.Bytes(), &envelope); err != nil || envelope.Data.Settings["write"] == nil {
		t.Fatalf("rate limit PATCH did not return settings: %s error=%v", patch.Body.String(), err)
	}
	if response := request(http.MethodPatch, `{"read":{"window":86401}}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rate limit accepted an out-of-range window: status=%d body=%s", response.Code, response.Body.String())
	}
}

func adminSecuritySettingsFixture(t *testing.T) (*config.Config, *gorm.DB, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "security-operator", PasswordHash: "unused", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := "admin_security_settings_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(token), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ConfigDir: t.TempDir(),
		Server:    config.ServerConfig{APIVersion: "v1", AdminPath: "administration"},
		Security: config.SecurityConfig{
			CSPEnabled: true, HSTSEnabled: true, HSTSMaxAge: 365 * 24 * time.Hour,
			AccountLockout: config.AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: 15 * time.Minute, SoftLockDuration: 15 * time.Minute, HardLockAttempts: 10, HardLockWindow: time.Hour, HardLockDuration: time.Hour, PermanentLockAttempts: 15, PermanentLockWindow: 24 * time.Hour},
			IPBlock:        config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour},
		},
		RateLimit: config.RateLimitConfig{
			Read: config.RateLimitClassConfig{Requests: 120, Window: time.Minute}, Write: config.RateLimitClassConfig{Requests: 10, Window: time.Minute}, Health: config.RateLimitClassConfig{Requests: 120, Window: time.Minute}, Strict: config.RateLimitClassConfig{Requests: 10, Window: 15 * time.Minute},
			AuthFailures: config.AuthFailureRateLimitConfig{Requests: 5, Window: 15 * time.Minute, PrefixRequests: 20, GlobalRequests: 1000}, FileUpload: config.RateLimitClassConfig{Requests: 10, Window: time.Hour}, GlobalBurst: 240,
			Auth: config.AuthRateLimitConfig{Login: config.RateLimitClassConfig{Requests: 5, Window: 15 * time.Minute}, PasswordReset: config.RateLimitClassConfig{Requests: 3, Window: time.Hour}, Registration: config.RateLimitClassConfig{Requests: 5, Window: time.Hour}},
		},
	}
	return cfg, db, token
}
