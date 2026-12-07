package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminNotificationPreferenceDefaultsAndRequiredEvents(t *testing.T) {
	preferences := adminNotificationPreferenceMap("{")
	for _, key := range []string{"login_alert", "password_changed", "two_factor_changed", "token_regenerated"} {
		if !preferences["webui"][key] || !preferences["email"][key] {
			t.Errorf("required event %q must be enabled on both channels", key)
		}
	}
	if !preferences["webui"]["ssl_expiring"] || !preferences["email"]["ssl_expiring"] {
		t.Fatal("SSL expiry should default to WebUI and email")
	}
	if preferences["webui"]["update_available"] || preferences["email"]["update_available"] {
		t.Fatal("update available should default off")
	}
	if !preferences["webui"]["backup_complete"] || preferences["email"]["backup_complete"] {
		t.Fatal("backup complete should default to WebUI on and email off")
	}
	if !preferences["webui"]["backup_failed"] || !preferences["email"]["backup_failed"] {
		t.Fatal("backup failed should default on")
	}
}

func TestAdminNotificationPreferencesWebPageAndForm(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	assets := os.DirFS("..")
	pageRoutes := chi.NewRouter()
	pageRoutes.Get("/server/administration/{username}/notifications/preferences", AdminNotificationPreferencesPage(cfg, db, assets))
	page := middleware.AdminAuthenticate(cfg, db)(pageRoutes)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/"+admin.Username+"/notifications/preferences", nil)
	pageRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	pageResponse := httptest.NewRecorder()
	page.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || pageResponse.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(pageResponse.Body.String(), `name="webui_breach_admin_alert"`) {
		t.Fatalf("preferences page status=%d headers=%v body=%s", pageResponse.Code, pageResponse.Header(), pageResponse.Body.String())
	}

	form := url.Values{"email_preferences_visible": {"1"}, "webui_backup_failed": {"on"}, "email_backup_failed": {"on"}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/"+admin.Username+"/notifications/preferences", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	postResponse := httptest.NewRecorder()
	postRoutes := chi.NewRouter()
	postRoutes.Post("/server/administration/{username}/notifications/preferences", AdminNotificationPreferencesWebAction(cfg, db))
	middleware.AdminAuthenticate(cfg, db)(postRoutes).ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || !strings.Contains(postResponse.Header().Get("Location"), "notice=saved") {
		t.Fatalf("valid form status=%d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	persisted, err := loadAdminNotificationPreferences(db, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !adminNotificationPreferenceMap(persisted.Notifications)["email"]["backup_failed"] {
		t.Fatal("valid form did not persist the email preference")
	}

	bad := httptest.NewRequest(http.MethodPost, "/server/administration/"+admin.Username+"/notifications/preferences", strings.NewReader("unknown_event=on"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	badResponse := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(postRoutes).ServeHTTP(badResponse, bad)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid form status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
}

func TestMergeAdminNotificationPreferencesRejectsInvalidAndLockedChanges(t *testing.T) {
	for _, updates := range []map[string]map[string]bool{
		{"webpush": {"ssl_expiring": true}},
		{"email": {"admin_logout": true}},
		{"webui": {"unknown_event": true}},
		{"webui": {"password_changed": false}},
		{"email": {"login_alert": false}},
	} {
		if _, err := mergeAdminNotificationPreferences("{}", updates); err == nil {
			t.Errorf("invalid update %v was accepted", updates)
		}
	}
	updated, err := mergeAdminNotificationPreferences("{}", map[string]map[string]bool{"webui": {"backup_failed": false}})
	if err != nil {
		t.Fatalf("valid update failed: %v", err)
	}
	if updated["webui"]["backup_failed"] {
		t.Fatal("explicitly disabled event stayed enabled")
	}
}

func TestAdminNotificationPreferencesPersistOnSharedAdminTable(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-notification-preferences-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&adminPreference{}, &model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminNotificationPreferences(db); err != nil {
		t.Fatalf("notification column migration failed: %v", err)
	}
	first := model.ServerAdmin{Username: "first-admin", IsActive: true}
	second := model.ServerAdmin{Username: "second-admin", IsActive: true}
	if err := db.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	if err := saveAdminNotificationPreferenceUpdates(db, first.ID, map[string]map[string]bool{"webui": {"backup_failed": false}}); err != nil {
		t.Fatalf("save preferences: %v", err)
	}
	firstPreferences, err := loadAdminNotificationPreferences(db, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondPreferences, err := loadAdminNotificationPreferences(db, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if adminNotificationPreferenceMap(firstPreferences.Notifications)["webui"]["backup_failed"] {
		t.Fatal("first admin's change was not persisted")
	}
	if !adminNotificationPreferenceMap(secondPreferences.Notifications)["webui"]["backup_failed"] {
		t.Fatal("one admin's preference leaked to another admin")
	}
	var stored map[string]map[string]bool
	if err := json.Unmarshal([]byte(firstPreferences.Notifications), &stored); err != nil {
		t.Fatal(err)
	}
	if _, exists := stored["webui"]["password_changed"]; exists {
		t.Fatal("required security events must not be stored as user overrides")
	}
}

func TestAdminNotificationPreferencesAPIEnforcesOwnerAndMergesPatch(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	api := middleware.AdminAuthenticate(cfg, db)(http.HandlerFunc(AdminNotificationPreferencesAPI(db)))
	router := chi.NewRouter()
	router.Route("/api/v1/server/admins/{username}/notifications/preferences", func(r chi.Router) {
		r.Handle("/", api)
	})
	request := func(method, username, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/admins/"+username+"/notifications/preferences/", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	if response := request(http.MethodGet, admin.Username, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"login_alert": true`) {
		t.Fatalf("owner GET status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "another-admin", ""); response.Code != http.StatusForbidden {
		t.Fatalf("foreign GET status=%d body=%s", response.Code, response.Body.String())
	}
	patch := `{"notifications":{"webui":{"backup_failed":false},"email":{"ssl_expiring":false}}}`
	if response := request(http.MethodPatch, admin.Username, patch); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"backup_failed": false`) {
		t.Fatalf("valid PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, admin.Username, `{"notifications":{"webui":{"password_changed":false}}}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("required event PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, admin.Username, ""); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD, PATCH" {
		t.Fatalf("unsupported method status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := request(http.MethodGet, admin.Username, ""); response.Code != http.StatusOK {
		t.Fatalf("rejected PATCH changed preferences: status=%d body=%s", response.Code, response.Body.String())
	}
}
