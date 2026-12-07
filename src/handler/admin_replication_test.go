package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReplicationRulesAPIRequiresServerAdmin(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete} {
		request := httptest.NewRequest(method, "/rules/1", strings.NewReader(`{}`))
		response := httptest.NewRecorder()
		AdminReplicationRulesAPI(nil)(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s", method, response.Code, response.Body.String())
		}
	}
}
