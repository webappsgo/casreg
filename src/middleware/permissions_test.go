package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/model"
)

func TestRequireUserPermissionRouteContracts(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&model.ServerRole{}); err != nil {
		t.Fatal(err)
	}
	if err := model.SeedBuiltInServerRoles(db); err != nil {
		t.Fatal(err)
	}
	var userRole model.ServerRole
	if err := db.Where("name = ?", model.RoleUser).First(&userRole).Error; err != nil {
		t.Fatal(err)
	}
	user := &model.User{Role: model.RoleUser, RoleID: userRole.ID}

	tests := []struct {
		name     string
		method   string
		path     string
		status   int
		apiError bool
	}{
		{name: "read requires read", method: http.MethodGet, path: "/api/v1/support/tickets", status: http.StatusNoContent},
		{name: "write denied without write", method: http.MethodPost, path: "/api/v1/support/tickets", status: http.StatusForbidden, apiError: true},
		{name: "delete denied without delete", method: http.MethodDelete, path: "/api/v1/images/example/stars", status: http.StatusForbidden, apiError: true},
		{name: "profile self service overrides write", method: http.MethodPatch, path: "/api/v1/users", status: http.StatusNoContent},
		{name: "settings self service overrides write", method: http.MethodPatch, path: "/api/v1/users/settings", status: http.StatusNoContent},
		{name: "session revocation self service overrides delete", method: http.MethodDelete, path: "/api/v1/users/security/sessions/session-id", status: http.StatusNoContent},
		{name: "passkey revocation self service overrides delete", method: http.MethodDelete, path: "/api/v1/users/security/passkeys/passkey-id", status: http.StatusNoContent},
		{name: "consent self service overrides write", method: http.MethodPatch, path: "/api/v1/users/consents", status: http.StatusNoContent},
		{name: "data export self service overrides write", method: http.MethodPost, path: "/api/v1/users/data/export", status: http.StatusNoContent},
		{name: "data deletion self service overrides write", method: http.MethodPost, path: "/api/v1/users/data/delete", status: http.StatusNoContent},
		{name: "notification preference self service overrides write", method: http.MethodPatch, path: "/api/v1/users/me/notification-preferences", status: http.StatusNoContent},
		{name: "notification list self service overrides read", method: http.MethodGet, path: "/api/v1/notifications", status: http.StatusNoContent},
		{name: "notification update self service overrides write", method: http.MethodPatch, path: "/api/v1/notifications/notification-id", status: http.StatusNoContent},
		{name: "token self service overrides write", method: http.MethodPost, path: "/api/v1/users/tokens", status: http.StatusNoContent},
		{name: "organization role governs org routes", method: http.MethodDelete, path: "/api/v1/orgs/demo", status: http.StatusNoContent},
		{name: "organization role governs member mutations", method: http.MethodPatch, path: "/api/v1/orgs/demo/members/member-id", status: http.StatusNoContent},
		{name: "organization listing requires read", method: http.MethodGet, path: "/api/v1/orgs", status: http.StatusNoContent},
		{name: "organization creation is self service", method: http.MethodPost, path: "/api/v1/orgs", status: http.StatusNoContent},
		{name: "organization invite acceptance requires write", method: http.MethodPost, path: "/api/v1/orgs/invite/accept/token", status: http.StatusForbidden, apiError: true},
		{name: "unsupported methods pass to router", method: http.MethodOptions, path: "/api/v1/support/tickets", status: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			request = request.WithContext(context.WithValue(request.Context(), UserContextKey, user))
			response := httptest.NewRecorder()
			RequireUserPermission(db)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.status, response.Body.String())
			}
			if test.apiError {
				var body struct {
					OK      bool   `json:"ok"`
					Error   string `json:"error"`
					Message string `json:"message"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatalf("API error response is not JSON: %v", err)
				}
				if body.OK || body.Error != "FORBIDDEN" || body.Message == "" {
					t.Fatalf("API error response = %#v, want canonical forbidden envelope", body)
				}
			}
		})
	}
}
