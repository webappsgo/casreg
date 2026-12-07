package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestAdminPasskeyManagementStatusRegistrationAndOwnership(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.Passkey{}, &model.PasskeyChallenge{}, &model.WebAuthnChallenge{}, &model.PendingPasskey{}, &model.TOTPSecret{}, &model.TOTPEnrollment{}, &model.TOTPRecoveryKey{}, &model.RecoveryKey{}, &model.RecoveryAcknowledgement{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := admin.SetPassword("admin-passkey-password"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&admin).Update("password_hash", admin.PasswordHash).Error; err != nil {
		t.Fatal(err)
	}
	cfg.Server.PublicOrigin = "https://registry.example.com"
	cfg.Security.PasskeysEnabled = true
	base := "/api/v1/server/admins/" + admin.Username + "/passkeys"
	pattern := "/api/v1/server/admins/{username}/passkeys"
	router := chi.NewRouter()
	router.Get(pattern+"/status", AdminPasskeyManagement(cfg, db, "status"))
	router.Post(pattern+"/start", AdminPasskeyManagement(cfg, db, "start"))
	router.Post(pattern+"/complete", AdminPasskeyManagement(cfg, db, "complete"))
	router.Post(pattern+"/{id}/rename", AdminPasskeyManagement(cfg, db, "rename"))
	router.Post(pattern+"/{id}/revoke", AdminPasskeyManagement(cfg, db, "revoke"))
	router.Post(pattern+"/unknown", AdminPasskeyManagement(cfg, db, "unknown"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		protected.ServeHTTP(res, req)
		return res
	}

	if got := request(http.MethodGet, base+"/status", "", false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status request=%d body=%s", got.Code, got.Body.String())
	}
	status := request(http.MethodGet, base+"/status", "", true)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled": false`) || !strings.Contains(status.Body.String(), `"recovery_keys_remaining": 0`) {
		t.Fatalf("status code=%d body=%s", status.Code, status.Body.String())
	}
	if got := request(http.MethodGet, "/api/v1/server/admins/foreign/passkeys/status", "", true); got.Code != http.StatusNotFound {
		t.Fatalf("foreign administrator status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/start", `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("missing password start status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/start", `{"current_password":"wrong"}`, true); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password start status=%d body=%s", got.Code, got.Body.String())
	}
	started := request(http.MethodPost, base+"/start", `{"current_password":"admin-passkey-password"}`, true)
	if started.Code != http.StatusOK || !strings.Contains(started.Body.String(), `"challenge_id"`) || !strings.Contains(started.Body.String(), `"public_key"`) {
		t.Fatalf("registration start status=%d body=%s", started.Code, started.Body.String())
	}
	if got := request(http.MethodPost, base+"/complete", `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("missing registration data status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/complete", `{"challenge_id":"missing","credential":{}}`, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid registration status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/missing/rename", `{}`, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid rename request status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/missing/revoke", `{}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("missing revoke password status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/missing/revoke", `{"current_password":"wrong"}`, true); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong revoke password status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/missing/revoke", `{"current_password":"admin-passkey-password"}`, true); got.Code != http.StatusNotFound {
		t.Fatalf("missing passkey revoke status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, base+"/unknown", `{}`, true); got.Code != http.StatusNotFound {
		t.Fatalf("unknown action status=%d body=%s", got.Code, got.Body.String())
	}

	cfg.Security.PasskeysEnabled = false
	if got := request(http.MethodPost, base+"/start", `{"current_password":"admin-passkey-password"}`, true); got.Code != http.StatusForbidden {
		t.Fatalf("disabled registration status=%d body=%s", got.Code, got.Body.String())
	}
}
