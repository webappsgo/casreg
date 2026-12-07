package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func userSettingsTestDB(t *testing.T) (*gorm.DB, model.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "settings-user", Email: "settings@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db, user
}

func TestDecodeSettingsFormRejectsInvalidBoolean(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader("show_email=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := decodeSettingsForm(request, "privacy", false); err == nil {
		t.Fatal("invalid privacy boolean was accepted")
	}
}

func TestDecodeSettingsFormRejectsCrossResourceFields(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader("show_email=true&date_format=YYYY-MM-DD"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := decodeSettingsForm(request, "privacy", false); err == nil {
		t.Fatal("privacy form accepted an appearance field")
	}
}

func TestDecodeAppearanceFormParsesHiddenBooleanAndCheckbox(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/users/settings/appearance", strings.NewReader("reduce_motion=false&reduce_motion=true"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mutation, err := decodeSettingsForm(request, "appearance", false)
	if err != nil {
		t.Fatal(err)
	}
	if mutation.Appearance.ReduceMotion == nil || !bool(*mutation.Appearance.ReduceMotion) {
		t.Fatalf("appearance form did not preserve checked state: %+v", mutation.Appearance.ReduceMotion)
	}
}

func TestUserProfilePatchAndAccountSettingsContract(t *testing.T) {
	db, user := userSettingsTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en", "es"}}}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)

	legacyLanguagePatch := httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{"display_name":"Example","language":"fr"}`)).WithContext(ctx)
	legacyLanguagePatch.Header.Set("Content-Type", "application/json")
	legacyLanguageResponse := httptest.NewRecorder()
	PatchCurrentUserProfile(cfg, db).ServeHTTP(legacyLanguageResponse, legacyLanguagePatch)
	if legacyLanguageResponse.Code != http.StatusBadRequest {
		t.Fatalf("legacy profile language field status=%d body=%s", legacyLanguageResponse.Code, legacyLanguageResponse.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{"display_name":"Example","bio":"Container maintainer"}`)).WithContext(ctx)
	patch.Header.Set("Content-Type", "application/json")
	patched := httptest.NewRecorder()
	PatchCurrentUserProfile(cfg, db).ServeHTTP(patched, patch)
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"display_name": "Example"`) || strings.Contains(patched.Body.String(), `"language"`) {
		t.Fatalf("profile patch status=%d body=%s", patched.Code, patched.Body.String())
	}

	settingsPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"display_name":"Account name","bio":"Account bio","location":"Paris","website":"https://example.test","timezone":"Europe/Paris"}`)).WithContext(ctx)
	settingsPatch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	UserSettingsAPI(cfg, db).ServeHTTP(updated, settingsPatch)
	if updated.Code != http.StatusOK {
		t.Fatalf("settings patch status=%d body=%s", updated.Code, updated.Body.String())
	}
	var envelope struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Data) != 5 {
		t.Fatalf("account settings response has fields outside the contract: %s", updated.Body.String())
	}
	var storedUser model.User
	var preference model.UserPreference
	if err := db.First(&storedUser, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("user_id = ?", user.ID).First(&preference).Error; err != nil {
		t.Fatal(err)
	}
	if storedUser.DisplayName != "Account name" || storedUser.Timezone != "Europe/Paris" || storedUser.Website != "https://example.test" {
		t.Fatalf("settings were not persisted to their owning records: user=%+v preferences=%+v", storedUser, preference)
	}
	for body, status := range map[string]int{
		`{"account":{"language":"fr"}}`:     http.StatusBadRequest,
		`{"language":"fr"}`:                 http.StatusBadRequest,
		`{"website":"http://example.test"}`: http.StatusUnprocessableEntity,
		`{"date_format":"invalid"}`:         http.StatusBadRequest,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(body)).WithContext(ctx)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		UserSettingsAPI(cfg, db).ServeHTTP(response, request)
		if response.Code != status {
			t.Errorf("invalid settings %s status=%d want=%d body=%s", body, response.Code, status, response.Body.String())
		}
	}
	clearTimezone := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"timezone":null}`)).WithContext(ctx)
	clearTimezone.Header.Set("Content-Type", "application/json")
	cleared := httptest.NewRecorder()
	UserSettingsAPI(cfg, db).ServeHTTP(cleared, clearTimezone)
	var timezoneIsNull bool
	if cleared.Code != http.StatusOK || db.Raw("SELECT timezone IS NULL FROM users WHERE id = ?", user.ID).Scan(&timezoneIsNull).Error != nil || !timezoneIsNull || !strings.Contains(cleared.Body.String(), `"timezone": null`) {
		t.Fatalf("timezone null did not persist: status=%d null=%v body=%s", cleared.Code, timezoneIsNull, cleared.Body.String())
	}
}

func TestUserSettingsResourcesAreFlatAndIsolated(t *testing.T) {
	db, user := userSettingsTestDB(t)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	for _, test := range []struct {
		name       string
		patch      string
		wantField  string
		wantValue  string
		otherField string
	}{
		{name: "privacy", patch: `{"show_email":true,"visibility":"private"}`, wantField: "show_email", wantValue: "true", otherField: "font_size"},
		{name: "appearance", patch: `{"font_size":"large","date_format":"YYYY-MM-DD"}`, wantField: "font_size", wantValue: `"large"`, otherField: "show_email"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := UserSettingsResourceAPI(db, test.name)
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/"+test.name, strings.NewReader(test.patch)).WithContext(ctx)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"`+test.wantField+`": `+test.wantValue) || strings.Contains(response.Body.String(), `"`+test.otherField+`"`) {
				t.Fatalf("%s PATCH status=%d body=%s", test.name, response.Code, response.Body.String())
			}
			invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/"+test.name, strings.NewReader(`{"unknown":true}`)).WithContext(ctx)
			invalid.Header.Set("Content-Type", "application/json")
			invalidResponse := httptest.NewRecorder()
			handler.ServeHTTP(invalidResponse, invalid)
			if invalidResponse.Code != http.StatusBadRequest {
				t.Errorf("%s unknown field status=%d body=%s", test.name, invalidResponse.Code, invalidResponse.Body.String())
			}
		})
	}
}

func TestAccountSettingsFormRejectsAppearanceFields(t *testing.T) {
	db, user := userSettingsTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}}
	request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("csrf_token=test&display_name=Updated&date_format=DD%2FMM%2FYYYY"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserSettingsPage(cfg, db, server.Assets).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("account form accepted appearance field: status=%d body=%s", response.Code, response.Body.String())
	}
	var unchanged model.User
	if err := db.First(&unchanged, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if unchanged.DisplayName != "" {
		t.Fatalf("invalid form partially changed the account: %+v", unchanged)
	}
}

func TestUserNotificationPreferencesAPIIsOwnerScopedAndRequiresSecurityEvents(t *testing.T) {
	db, user := userSettingsTestDB(t)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	get := httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications/preferences", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	UserNotificationPreferencesAPI(db).ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"password_changed": true`) {
		t.Fatalf("preferences GET status=%d body=%s", response.Code, response.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"notifications":{"webui":{"profile_updated":false}}}`)).WithContext(ctx)
	patch.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	UserNotificationPreferencesAPI(db).ServeHTTP(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"profile_updated": false`) {
		t.Fatalf("preferences PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	var preference model.UserPreference
	if err := db.Where("user_id = ?", user.ID).First(&preference).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(preference.Notifications, `"password_changed"`) || !strings.Contains(preference.Notifications, `"profile_updated":false`) {
		t.Fatalf("preference storage did not omit required events or save optional updates: %s", preference.Notifications)
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"notifications":{"email":{"password_changed":false}}}`)).WithContext(ctx)
	invalid.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	UserNotificationPreferencesAPI(db).ServeHTTP(response, invalid)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("required security preference status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserProfilePageUsesServerTemplate(t *testing.T) {
	db, user := userSettingsTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}}
	assets := server.Assets
	request := httptest.NewRequest(http.MethodGet, "/users", nil).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserProfilePage(cfg, db, assets).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "settings-user") || strings.Contains(response.Body.String(), `name="language"`) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("profile page status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestTorProfileResponsesDoNotExposeGravatarOrigins(t *testing.T) {
	db, user := userSettingsTestDB(t)
	request := httptest.NewRequest(http.MethodGet, "http://casreg-example.onion/api/v1/users", nil)
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	CurrentUserProfile(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "gravatar.com") || !strings.Contains(response.Body.String(), "/static/img/default-avatar.svg") {
		t.Fatalf("Tor profile leaked an external avatar origin: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserSettingsPagesRenderByCategory(t *testing.T) {
	db, user := userSettingsTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}}
	handler := UserSettingsPage(cfg, db, server.Assets)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	for _, test := range []struct {
		path  string
		label string
	}{
		{path: "/users/settings", label: "Account settings"},
		{path: "/users/settings/privacy", label: "Privacy settings"},
		{path: "/users/settings/appearance", label: "Appearance settings"},
		{path: "/users/settings/notifications", label: "Notification settings"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil).WithContext(ctx))
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.Contains(body, test.label) || strings.Contains(body, `name="language"`) || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("settings page status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
			}
			contracts := []string{`href="#main-content">Skip to main content`, `href="#navigation">Skip to navigation`, `id="navigation"`}
			if test.path == "/users/settings/appearance" {
				contracts = append(contracts, `name="theme"`, `name="date_format"`, `name="time_format"`)
			}
			if test.path == "/users/settings" {
				contracts = append(contracts, `name="display_name"`, `href="/users/settings/notifications"`)
				if strings.Contains(body, `name="date_format"`) || strings.Contains(body, `name="time_format"`) {
					t.Error("account settings page contains appearance fields")
				}
			}
			if test.path == "/users/settings/notifications" && strings.Contains(body, `<th scope="col">Email</th>`) {
				t.Error("notification email controls were shown without SMTP")
			}
			for _, contract := range contracts {
				if !strings.Contains(body, contract) {
					t.Errorf("settings page %q missing shared navigation/theme contract %q", test.path, contract)
				}
			}
		})
	}
}

func TestSupportNotificationPreferencesAreConfigurable(t *testing.T) {
	events := readUserNotificationPreferences("{}")
	for _, key := range []string{"support_ticket_updates", "support_chat_transcripts", "support_sla_warnings"} {
		found := false
		for _, event := range events {
			if event.Key == key {
				found = true
				if !event.HasEmail || !event.WebUI || event.Email {
					t.Errorf("support notification %q defaults = %+v", key, event)
				}
			}
		}
		if !found {
			t.Errorf("support notification %q missing from settings", key)
		}
	}
	updated, err := updateUserNotificationPreferences("{}", map[string]map[string]bool{"webui": {"support_ticket_updates": false}, "email": {"support_ticket_updates": true}})
	if err != nil {
		t.Fatalf("update support notification preferences: %v", err)
	}
	if updated["webui"]["support_ticket_updates"] || !updated["email"]["support_ticket_updates"] {
		t.Fatalf("support notification preferences not updated: %#v", updated)
	}
}

func TestNotificationPreferencesNormalizeNullChannels(t *testing.T) {
	preferences := userNotificationPreferenceMap(`{"webui":null,"email":null}`)
	if !preferences["webui"]["password_changed"] || !preferences["email"]["password_changed"] {
		t.Fatalf("required notification preferences missing after null channel normalization: %#v", preferences)
	}
}

func TestNotificationSettingsShowsEmailControlsOnlyWhenSMTPIsAvailable(t *testing.T) {
	db, user := userSettingsTestDB(t)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}, SMTP: config.SMTPConfig{Enabled: true}}
	request := httptest.NewRequest(http.MethodGet, "/users/settings/notifications", nil).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserSettingsPage(cfg, db, server.Assets).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `name="email_support_ticket_updates"`) || !strings.Contains(body, `<th scope="col">Email</th>`) {
		t.Fatalf("SMTP-backed email preferences are missing: status=%d body=%s", response.Code, body)
	}
}

func TestNotificationFormKeepsEmailPreferencesWhenSMTPControlsAreHidden(t *testing.T) {
	db, user := userSettingsTestDB(t)
	current, preference, err := loadProfileState(db, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	preference.Notifications = `{"email":{"support_ticket_updates":true}}`
	if err := db.Save(&preference).Error; err != nil {
		t.Fatal(err)
	}
	form := url.Values{"webui_support_ticket_updates": {"false"}}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/notifications", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mutation, err := decodeSettingsForm(request, "notifications", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveSettings(db, current, preference, mutation); err != nil {
		t.Fatal(err)
	}
	_, saved, err := loadProfileState(db, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !userNotificationPreferenceMap(saved.Notifications)["email"]["support_ticket_updates"] {
		t.Fatalf("hidden email control overwrote a saved preference: %s", saved.Notifications)
	}
}

func TestPrivacyFormPersistsUncheckedValuesAndKeepsAccountFields(t *testing.T) {
	db, user := userSettingsTestDB(t)
	user.DisplayName = "Existing display name"
	user.Bio = "Existing biography"
	if err := db.Save(&user).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}}
	form := url.Values{
		"visibility":     {"private"},
		"show_email":     {"false"},
		"show_activity":  {"false"},
		"show_orgs":      {"false"},
		"searchable":     {"false"},
		"org_visibility": {"true"},
	}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader(form.Encode())).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	UserSettingsPage(cfg, db, server.Assets).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/settings/privacy?notice=updated" {
		t.Fatalf("privacy form status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var saved model.User
	var preference model.UserPreference
	if err := db.First(&saved, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("user_id = ?", user.ID).First(&preference).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Visibility != model.VisibilityPrivate || saved.DisplayName != "Existing display name" || saved.Bio != "Existing biography" || !saved.OrgVisibility || preference.ShowEmail || preference.ShowActivity || preference.ShowOrgs || preference.Searchable {
		t.Fatalf("privacy form changed unrelated fields or missed unchecked values: user=%+v preferences=%+v", saved, preference)
	}
}
