package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func updateActionsTestRouter(t *testing.T) (*chi.Mux, *gorm.DB, *config.Config, string, model.ServerAdmin) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}, &model.UpdateCheckState{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", PasswordHash: "unused", IsActive: true, IsPrimary: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := "adm_update-test-token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(token), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: "1.2.3", Server: config.ServerConfig{AdminPath: "administration", APIVersion: "v1", Update: config.UpdateConfig{Branch: "stable"}}}
	router := chi.NewRouter()
	auth := middleware.AdminAuthenticate(cfg, db)
	check := UpdateCheckOperation(func(context.Context, string) (UpdateCheckResult, error) {
		return UpdateCheckResult{LatestVersion: "1.2.4", UpdateAvailable: true}, nil
	})
	apply := UpdateApplyOperation(func(context.Context, string) error {
		return UpdateActionError{Status: http.StatusConflict, Code: "NOT_ELEVATED", Message: "manual command required"}
	})
	restart := UpdateRestartOperation(func(context.Context) error { return nil })
	for _, action := range []string{"check", "apply", "dismiss", "restart"} {
		path := "/api/v1/server/administration/updates/" + action
		if action == "restart" {
			path = "/api/v1/server/administration/restart"
		}
		router.With(auth).Post(path, AdminUpdateActionsAPI(cfg, db, action, check, apply, restart))
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return router, db, cfg, token, admin
}

func updateActionsRequest(router http.Handler, token, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestAdminUpdateCheckPersistsOnlySuccessfulResult(t *testing.T) {
	router, db, _, token, _ := updateActionsTestRouter(t)
	response := updateActionsRequest(router, token, "/api/v1/server/administration/updates/check", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"latest": "1.2.4"`) || !strings.Contains(response.Body.String(), `"update_available": true`) {
		t.Fatalf("check status=%d body=%s", response.Code, response.Body.String())
	}
	state, err := model.LoadUpdateCheckState(db)
	if err != nil || state.CurrentVersion != "1.2.3" || state.LatestVersion != "1.2.4" || !state.Available || state.Channel != "stable" {
		t.Fatalf("persisted update result=%+v err=%v", state, err)
	}
}

func TestAdminUpdateApplyRequiresTypedConfirmationAndReturnsPrivilegeConflict(t *testing.T) {
	router, db, cfg, token, _ := updateActionsTestRouter(t)
	state := model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: "stable", CurrentVersion: cfg.Version, LatestVersion: "1.2.4", Available: true, CheckedAt: 1}
	if err := model.SaveUpdateCheckState(db, state); err != nil {
		t.Fatal(err)
	}
	response := updateActionsRequest(router, token, "/api/v1/server/administration/updates/apply", `{"confirm":"yes"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("bad confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	response = updateActionsRequest(router, token, "/api/v1/server/administration/updates/apply", `{"confirm":"UPDATE"}`)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error": "NOT_ELEVATED"`) {
		t.Fatalf("not-elevated status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminUpdateDismissalIsPerAdministrator(t *testing.T) {
	router, db, _, token, admin := updateActionsTestRouter(t)
	response := updateActionsRequest(router, token, "/api/v1/server/administration/updates/dismiss", `{"version":"20261204120000-beta"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("dismiss status=%d body=%s", response.Code, response.Body.String())
	}
	preferences, err := loadAdminPreferencesRecord(db, admin.ID)
	if err != nil || preferences.UpdateDismissedVersion != "20261204120000-beta" {
		t.Fatalf("dismissed version=%q err=%v", preferences.UpdateDismissedVersion, err)
	}
	other := model.ServerAdmin{Username: "another", PasswordHash: "unused", IsActive: true}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	otherPreferences, err := loadAdminPreferencesRecord(db, other.ID)
	if err != nil || otherPreferences.UpdateDismissedVersion != "" {
		t.Fatalf("another administrator dismissal=%q err=%v", otherPreferences.UpdateDismissedVersion, err)
	}
}

func TestAdminRestartRequiresTypedConfirmation(t *testing.T) {
	router, _, _, token, _ := updateActionsTestRouter(t)
	response := updateActionsRequest(router, token, "/api/v1/server/administration/restart", `{"confirm":"restart"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("restart confirmation status=%d body=%s", response.Code, response.Body.String())
	}
}
