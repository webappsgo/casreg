package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestUserPasskeyManagementAPIRegistrationAndRevocationContracts(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "passkey-user", Email: "passkey@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword("passkey-test-password"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}, Security: config.SecurityConfig{PasskeysEnabled: true}}
	router := chi.NewRouter()
	router.Get("/api/v1/users/passkeys", UserPasskeyManagement(cfg, db, "list"))
	router.Post("/api/v1/users/passkeys/start", UserPasskeyManagement(cfg, db, "start"))
	router.Post("/api/v1/users/passkeys/complete", UserPasskeyManagement(cfg, db, "complete"))
	router.Post("/api/v1/users/passkeys/{passkey_id}/revoke", UserPasskeyManagement(cfg, db, "revoke"))
	router.Post("/api/v1/users/passkeys/unknown", UserPasskeyManagement(cfg, db, "unknown"))
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticated {
			req = req.WithContext(ctx)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}

	if got := request(http.MethodGet, "/api/v1/users/passkeys", "", false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d body=%s", got.Code, got.Body.String())
	}
	listed := request(http.MethodGet, "/api/v1/users/passkeys", "", true)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"enabled": true`) || !strings.Contains(listed.Body.String(), `"passkeys": []`) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/start", `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("missing current password status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/start", `{"password":"wrong"}`, true); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password status=%d body=%s", got.Code, got.Body.String())
	}
	started := request(http.MethodPost, "/api/v1/users/passkeys/start", `{"password":"passkey-test-password"}`, true)
	if started.Code != http.StatusOK {
		t.Fatalf("registration start status=%d body=%s", started.Code, started.Body.String())
	}
	var startEnvelope struct {
		Data struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   struct {
				Challenge string `json:"challenge"`
			} `json:"public_key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &startEnvelope); err != nil {
		t.Fatal(err)
	}
	if startEnvelope.Data.ChallengeID == "" || startEnvelope.Data.PublicKey.Challenge == "" {
		t.Fatalf("registration response is missing challenge data: %s", started.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/complete", `{"challenge_id":"invalid","credential":{}}`, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid credential status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/complete", `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("missing registration data status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/passkey-id/revoke", `{"current_password":"wrong"}`, true); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong revoke password status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/passkey-id/revoke", `{"current_password":"passkey-test-password"}`, true); got.Code != http.StatusNotFound {
		t.Fatalf("missing passkey revoke status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/api/v1/users/passkeys/unknown", `{}`, true); got.Code != http.StatusNotFound {
		t.Fatalf("unknown action status=%d body=%s", got.Code, got.Body.String())
	}

	disabled := *cfg
	disabled.Security.PasskeysEnabled = false
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/passkeys/start", strings.NewReader(`{"password":"passkey-test-password"}`)).WithContext(ctx)
	response := httptest.NewRecorder()
	UserPasskeyManagement(&disabled, db, "start").ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("disabled registration status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserPasskeysPageAuthenticationAndSafeRendering(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "passkey-page-user", Email: "passkey-page@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword("passkey-test-password"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Passkey Registry", Tagline: "Private registry"}, Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}, Security: config.SecurityConfig{PasskeysEnabled: true}}
	handler := UserPasskeysPage(cfg, db, server.Assets, "")
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil))
	if unauthenticated.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated page status=%d", unauthenticated.Code)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	request := httptest.NewRequest(http.MethodGet, "/users/security/passkeys", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), "Passkey Registry") || !strings.Contains(response.Body.String(), "passkey-page-user") {
		t.Fatalf("authenticated page status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	post := httptest.NewRequest(http.MethodPost, "/users/security/passkeys", strings.NewReader("current_password=wrong"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(ctx)
	response = httptest.NewRecorder()
	UserPasskeysPage(cfg, db, server.Assets, "start").ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Current password is invalid.") {
		t.Fatalf("invalid-password page status=%d body=%s", response.Code, response.Body.String())
	}
}
