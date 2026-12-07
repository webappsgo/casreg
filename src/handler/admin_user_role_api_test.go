package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminAssignUserRoleAPIRequiresAdministrator(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/users/1/role", nil)
	AdminAssignUserRoleAPI(nil).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}
