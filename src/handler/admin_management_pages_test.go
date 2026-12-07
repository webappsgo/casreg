package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/webappsgo/casreg/src/config"
)

func TestAdminManagementPagesRequireAdminSession(t *testing.T) {
	assets := fstest.MapFS{}
	pages := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"backup", AdminBackupPage(&config.Config{}, nil, assets, nil)},
		{"email template list", AdminEmailTemplatesPage(&config.Config{}, nil, assets, false)},
		{"email template editor", AdminEmailTemplatesPage(&config.Config{}, nil, assets, true)},
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
			page.handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusSeeOther)
			}
			if got := recorder.Header().Get("Location"); got != "/server/auth/login" {
				t.Fatalf("location = %q, want login route", got)
			}
		})
	}
}
