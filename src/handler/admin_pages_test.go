package handler

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"github.com/webappsgo/casreg/src/server/metrics"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestRenderAdminTemplateDoesNotWritePartialPages(t *testing.T) {
	page := template.Must(template.New("broken").Parse("partial{{call .}}"))
	response := httptest.NewRecorder()
	renderAdminTemplate(response, page, struct{}{}, httptest.NewRequest(http.MethodGet, "/", nil), &config.Config{})
	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "partial") {
		t.Fatalf("template failure returned status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestAdminDashboardIsSessionProtectedAndRendersOverview(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-page-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.User{}, &model.Organization{}, &model.Registry{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.User{Username: "public-user", Email: "public@example.test", Role: model.RoleUser}).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	stats := metrics.NewStats()
	if err := stats.RegisterStat("users_total", func() uint64 { return 1 }); err != nil {
		t.Fatal(err)
	}
	templates := os.DirFS("..")
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	page := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(AdminDashboardWithStats(cfg, db, templates, stats))))
	unauthorized := httptest.NewRecorder()
	page.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated dashboard status=%d", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "operator") || !strings.Contains(response.Body.String(), `aria-current="page">Overview</a>`) || !strings.Contains(response.Body.String(), ">1</dd>") || !strings.Contains(response.Body.String(), "csrf_token") || !strings.Contains(response.Body.String(), `class="theme-dark"`) || !strings.Contains(response.Body.String(), `data-theme="dark"`) || !strings.Contains(response.Body.String(), "/server/administration/users") {
		t.Fatalf("dashboard response status=%d body=%s", response.Code, response.Body.String())
	}

	for _, theme := range []string{"light", "auto"} {
		if err := db.Save(&adminPreference{AdminID: admin.ID, Theme: theme, FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"}).Error; err != nil {
			t.Fatal(err)
		}
		themedRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
		themedRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		themedResponse := httptest.NewRecorder()
		page.ServeHTTP(themedResponse, themedRequest)
		if themedResponse.Code != http.StatusOK || !strings.Contains(themedResponse.Body.String(), `class="theme-`+theme+`"`) {
			t.Errorf("theme %q was not rendered: status=%d body=%s", theme, themedResponse.Code, themedResponse.Body.String())
		}
		if theme == "light" && !strings.Contains(themedResponse.Body.String(), `data-theme="light"`) {
			t.Errorf("light theme data attribute was not rendered: %s", themedResponse.Body.String())
		}
		if theme == "auto" && strings.Contains(themedResponse.Body.String(), `data-theme=`) {
			t.Errorf("auto theme must be selected by CSS without a data-theme override: %s", themedResponse.Body.String())
		}
	}

	arabicRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	arabicRequest.Header.Set("Accept-Language", "ar")
	arabicRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	arabicResponse := httptest.NewRecorder()
	page.ServeHTTP(arabicResponse, arabicRequest)
	if arabicResponse.Code != http.StatusOK || !strings.Contains(arabicResponse.Body.String(), `<html lang="ar" dir="rtl"`) || !strings.Contains(arabicResponse.Body.String(), "مراجعة نشاط السجل والحسابات.") {
		t.Errorf("Arabic overview was not localized and rendered RTL: status=%d body=%s", arabicResponse.Code, arabicResponse.Body.String())
	}
}

func TestAdminPagesListStatsMigrationAndNotFound(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	user := createAdminPageFlowUser(t, db, "listed-user", "listed@example.test")
	organization := model.Organization{Name: "listed-org", DisplayName: "Listed organization"}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "listed-registry", OwnerType: "user", OwnerID: user.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatalf("first preference migration: %v", err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatalf("repeated preference migration: %v", err)
	}

	assets := os.DirFS("..")
	stats := metrics.NewStats()
	if err := stats.RegisterStat("images_total", func() uint64 { return 7 }); err != nil {
		t.Fatal(err)
	}
	stats.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/seed", nil))
	router := chi.NewRouter()
	router.Get("/server/administration/users", AdminUsersPage(cfg, db, os.DirFS("..")))
	router.Get("/orgs", AdminOrganizationsPage(cfg, db, assets))
	router.Get("/orgs/registries", AdminRegistriesPage(cfg, db, assets))
	router.Get("/stats", AdminStatsPage(cfg, db, assets, "sqlite", "local", stats))
	router.Get("/missing", AdminPageNotFound())
	page := protectedAdminPage(cfg, db, router)

	for _, test := range []struct {
		path   string
		want   string
		lang   string
		active string
		extra  string
	}{
		{path: "/orgs?lang=fr", want: "Organisations", lang: `lang="fr" dir="ltr"`, active: `href="/server/administration/orgs" aria-current="page"`},
		{path: "/orgs/registries?lang=es", want: "Registros", lang: `lang="es" dir="ltr"`, active: `href="/server/administration/orgs/registries" aria-current="page"`},
		{path: "/stats?lang=de", want: "Serverstatistiken", lang: `lang="de" dir="ltr"`, active: `href="/server/administration/stats" aria-current="page"`, extra: `Statistik: images_total</dt><dd>7</dd>`},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
			response := httptest.NewRecorder()
			page.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) || !strings.Contains(response.Body.String(), test.lang) || !strings.Contains(response.Body.String(), test.active) || !strings.Contains(response.Body.String(), `id="navigation"`) || !strings.Contains(response.Body.String(), `class="admin-footer site-footer"`) || test.extra != "" && (!strings.Contains(response.Body.String(), test.extra) || !strings.Contains(response.Body.String(), `Anfragen insgesamt</dt><dd>1</dd>`)) {
				t.Fatalf("page %s: status=%d body=%q, want %q", test.path, response.Code, response.Body.String(), test.want)
			}
		})
	}
	usersRequest := httptest.NewRequest(http.MethodGet, "/server/administration/users?lang=es", nil)
	usersRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	usersResponse := httptest.NewRecorder()
	page.ServeHTTP(usersResponse, usersRequest)
	if usersResponse.Code != http.StatusOK || !strings.Contains(usersResponse.Body.String(), "Crear una cuenta") || !strings.Contains(usersResponse.Body.String(), "Moderación de usuarios") || !strings.Contains(usersResponse.Body.String(), `lang="es" dir="ltr"`) || !strings.Contains(usersResponse.Body.String(), `href="/server/administration/users" aria-current="page"`) || strings.Contains(usersResponse.Body.String(), user.Email) {
		t.Fatalf("users page is incomplete or exposes full email: status=%d body=%s", usersResponse.Code, usersResponse.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, "/missing", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("admin page not-found status = %d", response.Code)
	}
}

func TestMigrateAdminPreferencesCopiesLegacyAppearanceValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-preferences-legacy-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&legacyAdminPreference{}); err != nil {
		t.Fatal(err)
	}
	legacy := legacyAdminPreference{AdminID: 42, Theme: "light", FontSize: "large", ReduceMotion: true, DateFormat: "DD/MM/YYYY", TimeFormat: "12h"}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatalf("migrate legacy preferences: %v", err)
	}
	var current adminPreference
	if err := db.Where("admin_id = ?", legacy.AdminID).First(&current).Error; err != nil {
		t.Fatal(err)
	}
	if current.Theme != legacy.Theme || current.FontSize != legacy.FontSize || current.ReduceMotion != legacy.ReduceMotion || current.DateFormat != legacy.DateFormat || current.TimeFormat != legacy.TimeFormat || current.Notifications != "{}" {
		t.Fatalf("legacy preferences were not carried into the unified table: %+v", current)
	}
	if !db.Migrator().HasTable(&legacyAdminPreference{}) {
		t.Fatal("legacy preference data was removed during migration")
	}
}

func TestModerationPageMasksAccountsAndOmitsPasswordControls(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	user := createAdminPageFlowUser(t, db, "listed-user", "listed@example.test")
	if err := db.Model(&user).Update("status", "active").Error; err != nil {
		t.Fatal(err)
	}
	pageHandler := AdminModerationUsersPage(cfg, db, os.DirFS(".."))
	moderationRouter := chi.NewRouter()
	moderationRouter.Get("/server/administration/moderation/users", pageHandler)
	moderationRouter.Get("/server/administration/moderation/users/{id}", pageHandler)
	page := protectedAdminPage(cfg, db, moderationRouter)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("moderation page status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if strings.Contains(body, user.Email) || !strings.Contains(body, "l****d@e******.test") || !strings.Contains(body, `theme-dark" data-theme="dark" data-font-size="medium" data-reduce-motion="false"`) {
		t.Fatalf("moderation page failed privacy or preference checks: leaked=%t masked=%t preferences=%t", strings.Contains(body, user.Email), strings.Contains(body, "l****d@e******.test"), strings.Contains(body, `theme-dark" data-theme="dark" data-font-size="medium" data-reduce-motion="false"`))
	}
	if strings.Contains(response.Body.String(), `type="password"`) || !strings.Contains(response.Body.String(), "Search accounts") || strings.Contains(response.Body.String(), "Create an account") {
		t.Fatalf("moderation page has incorrect account controls: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10)) {
		t.Fatalf("moderation page omitted account detail link: %s", response.Body.String())
	}
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now.Add(-time.Hour), LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: now.Add(-time.Minute), Result: "success"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.UserActivity{UserID: user.ID, EventType: "api", OccurredAt: now.Add(-time.Minute), Result: "success"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.TOTPSecret{UserType: "user", UserID: user.ID, Secret: "ciphertext", State: "active", BackupCodes: "[]"}).Error; err != nil {
		t.Fatal(err)
	}
	detailRequest := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users/"+strconv.FormatUint(uint64(user.ID), 10), nil)
	detailRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	detailResponse := httptest.NewRecorder()
	page.ServeHTTP(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), i18n.FormatTimeForRequest(now.Add(-time.Hour), "en", cfg.Server.Timezone, false)) || !strings.Contains(detailResponse.Body.String(), i18n.FormatTimeForRequest(now.Add(-time.Minute), "en", cfg.Server.Timezone, false)) || !strings.Contains(detailResponse.Body.String(), "Two-factor authentication</dt><dd>Enabled") || !strings.Contains(detailResponse.Body.String(), "Login history") || !strings.Contains(detailResponse.Body.String(), "1 requests") || !strings.Contains(detailResponse.Body.String(), "Browser or API client") {
		t.Fatalf("moderation detail did not render security/activity data: status=%d body=%s", detailResponse.Code, detailResponse.Body.String())
	}
}

func TestAdminUserCreationRequiresCSRFAndCreatesActivationState(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.UserActivation{}, &model.UserActivity{}, &model.UserSession{}, &model.UserDeletion{}); err != nil {
		t.Fatal(err)
	}
	page := protectedAdminPage(cfg, db, AdminCreateUserPage(cfg, db))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/users", strings.NewReader("username=csrf-user&email=csrf%40example.test&role=user&csrf_token="+url.QueryEscape(csrf)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "/server/auth/activate/") || !strings.Contains(response.Body.String(), `class="site-header"`) || !strings.Contains(response.Body.String(), `class="page-title"`) || !strings.Contains(response.Body.String(), "24 hours") {
		t.Fatalf("create response=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var user model.User
	if err := db.Where("username = ?", "csrf-user").First(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.PasswordHash != "" || user.Status != "pending_activation" || user.IsActive {
		t.Fatalf("account was not created pending activation: %+v", user)
	}
}

func newAdminPageFlow(t *testing.T) (*gorm.DB, *config.Config, string, model.ServerAdmin) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "admin-page-flow.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.AdminNotification{}, &model.PartialSession{}, &model.User{}, &model.UserSession{}, &model.UserActivity{}, &model.UserActivation{}, &model.UserDeletion{}, &model.TOTPSecret{}, &model.Organization{}, &model.OrganizationMember{}, &model.Registry{}, &model.Repository{}, &model.Ticket{}, &model.LearnedOrigin{}, &adminPreference{}, &legacyAdminPreference{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	admin := model.ServerAdmin{Username: "operator", PasswordHash: "test-hash", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(token), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "administration", PublicOrigin: "https://registry.example.com"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	return db, cfg, token, admin
}

func createAdminPageFlowUser(t *testing.T, db *gorm.DB, username, email string) model.User {
	t.Helper()
	user := model.User{Username: username, Email: email, PasswordHash: "test-hash", Role: model.RoleUser, IsActive: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func protectedAdminPage(cfg *config.Config, db *gorm.DB, next http.Handler) http.Handler {
	return middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(next)))
}

func TestAdminAppearancePreferencesPersistPerAdmin(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-preferences-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	templates := os.DirFS("..")
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	router := chi.NewRouter()
	router.Handle("/server/administration/{username}/preferences", AdminPreferencesPage(cfg, db, templates))
	page := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"theme": {"light"}, "font_size": {"large"}, "reduce_motion": {"on"}, "date_format": {"YYYY-MM-DD"}, "time_format": {"12h"}, "csrf_token": {csrf}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/operator/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("preference save status=%d body=%s", response.Code, response.Body.String())
	}
	var saved adminPreference
	if err := db.First(&saved, "admin_id = ?", admin.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Theme != "light" || saved.FontSize != "large" || !saved.ReduceMotion || saved.TimeFormat != "12h" {
		t.Fatalf("saved preferences=%+v", saved)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/operator/preferences", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	getResponse := httptest.NewRecorder()
	page.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `theme-light" data-theme="light" data-font-size="large" data-reduce-motion="true"`) || strings.Contains(getResponse.Body.String(), "admin.account_pages.admin.shell.overview") {
		t.Fatalf("preference page did not render persisted theme: status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
}

func TestAdminSchedulerPagePersistsSettingsRunsTaskAndShowsHistory(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{}, 1)
	var attempts atomic.Int32
	sched := scheduler.New(cfg, db, nil)
	if err := sched.Register("optional_job", "Optional job", "@hourly", "local", true, func(context.Context) error {
		if attempts.Add(1) == 1 {
			return errors.New("transient failure")
		}
		called <- struct{}{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := sched.Register("session_cleanup", "Session cleanup", "@every 15m", "global", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Stop()
	if err := sched.UpdateTaskSettings("optional_job", "@hourly", true, "10ms", "2h"); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	page := AdminSchedulerPage(cfg, db, os.DirFS(".."), sched)
	router.Get("/server/administration/scheduler", page)
	router.Get("/server/administration/scheduler/{id}", page)
	router.Post("/server/administration/scheduler/{id}", page)
	for _, action := range []string{"run", "enable", "disable"} {
		router.Post("/server/administration/scheduler/{id}/"+action, AdminSchedulerWebAction(cfg, sched, action))
	}
	protected := protectedAdminPage(cfg, db, router)
	get := httptest.NewRequest(http.MethodGet, "/server/administration/scheduler?lang=fr", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	list := httptest.NewRecorder()
	protected.ServeHTTP(list, get)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `lang="fr" dir="ltr"`) || !strings.Contains(list.Body.String(), "Tâches planifiées") || !strings.Contains(list.Body.String(), "Optional job") || !strings.Contains(list.Body.String(), "/scheduler/optional_job") || !strings.Contains(list.Body.String(), `id="navigation"`) {
		t.Fatalf("scheduler list status=%d body=%s", list.Code, list.Body.String())
	}
	var csrf string
	for _, cookie := range list.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("scheduler page did not issue a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "action": {"update"}, "schedule": {"@daily"}}
	update := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/optional_job", strings.NewReader(form.Encode()))
	update.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	update.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	update.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	saved := httptest.NewRecorder()
	protected.ServeHTTP(saved, update)
	if saved.Code != http.StatusSeeOther {
		t.Fatalf("scheduler settings update status=%d body=%s", saved.Code, saved.Body.String())
	}
	var task model.SchedulerTask
	if err := db.First(&task, "id = ?", "optional_job").Error; err != nil {
		t.Fatal(err)
	}
	if task.Schedule != "@daily" || !task.RetryOnFail || task.RetryDelay != "10ms" || task.Timeout != "2h" || !task.Enabled {
		t.Fatalf("persisted scheduler settings=%+v", task)
	}

	detail := httptest.NewRequest(http.MethodGet, "/server/administration/scheduler/optional_job", nil)
	detail.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	detailResponse := httptest.NewRecorder()
	protected.ServeHTTP(detailResponse, detail)
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), "Recent runs") || !strings.Contains(detailResponse.Body.String(), "@daily") {
		t.Fatalf("scheduler detail status=%d body=%s", detailResponse.Code, detailResponse.Body.String())
	}

	runForm := url.Values{"csrf_token": {csrf}}
	run := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/optional_job/run", strings.NewReader(runForm.Encode()))
	run.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	run.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	run.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	runResponse := httptest.NewRecorder()
	protected.ServeHTTP(runResponse, run)
	if runResponse.Code != http.StatusSeeOther {
		t.Fatalf("manual run status=%d body=%s", runResponse.Code, runResponse.Body.String())
	}
	select {
	case <-called:
	case <-time.After(3 * time.Second):
		t.Fatal("manual scheduler run did not execute task")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var count int64
		if err := db.Model(&model.SchedulerHistory{}).Where("task_id = ?", "optional_job").Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var history model.SchedulerHistory
	if err := db.Where("task_id = ?", "optional_job").First(&history).Error; err != nil {
		t.Fatalf("manual run history was not persisted: %v", err)
	}
	if history.Status != "success" || history.FinishedAt == nil || history.DurationMS == nil {
		t.Fatalf("manual run history missing outcome metadata: %+v", history)
	}
	if attempts.Load() != 2 {
		t.Fatalf("retry policy attempts=%d, want 2", attempts.Load())
	}
	for _, action := range []struct {
		name    string
		enabled bool
	}{{name: "disable", enabled: false}, {name: "enable", enabled: true}} {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/optional_job/"+action.name, strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther {
			t.Fatalf("scheduler %s status=%d body=%s", action.name, response.Code, response.Body.String())
		}
		updated, err := sched.TaskSettingsByID("optional_job")
		if err != nil || updated.Enabled != action.enabled {
			t.Fatalf("scheduler %s enabled=%t err=%v", action.name, updated.Enabled, err)
		}
	}
	sched.Stop()
	restarted := scheduler.New(cfg, db, nil)
	if err := restarted.Register("optional_job", "Optional job", "@hourly", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Register("session_cleanup", "Session cleanup", "@every 15m", "global", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	restarted.Start()
	defer restarted.Stop()
	reloaded, err := restarted.TaskSettingsByID("optional_job")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Schedule != "@daily" || !reloaded.RetryOnFail || reloaded.RetryDelay != "10ms" || reloaded.Timeout != "2h" {
		t.Fatalf("restarted scheduler did not load persisted settings: %+v", reloaded)
	}
}

func TestSchedulerAPIRejectsUnknownTasksInvalidSchedulesAndRequiredTaskDisablement(t *testing.T) {
	db, cfg, _, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	sched := scheduler.New(cfg, db, nil)
	for _, item := range []struct{ id, schedule string }{{"optional_job", "@hourly"}, {"session_cleanup", "@every 15m"}} {
		if err := sched.Register(item.id, item.id, item.schedule, "global", true, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	sched.Start()
	defer sched.Stop()
	router := chi.NewRouter()
	router.Get("/tasks", ListSchedulerTasks(sched))
	router.Get("/tasks/{id}", GetSchedulerTask(db, sched))
	router.Patch("/tasks/{id}", PatchSchedulerTask(sched))
	router.Post("/tasks/{id}/enable", SetSchedulerTaskEnabled(sched, true))
	router.Post("/tasks/{id}/disable", SetSchedulerTaskEnabled(sched, false))
	request := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "optional_job") {
		t.Fatalf("scheduler list API status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/tasks/optional_job", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"task"`) || !strings.Contains(response.Body.String(), `"history"`) {
		t.Fatalf("scheduler detail API status=%d body=%s", response.Code, response.Body.String())
	}
	missing := chi.NewRouter()
	missing.Get("/tasks/{id}", GetSchedulerTask(db, sched))
	request = httptest.NewRequest(http.MethodGet, "/tasks/not_registered", nil)
	response = httptest.NewRecorder()
	missing.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown task detail status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/tasks/optional_job", strings.NewReader(`{"schedule":"not-a-cron"}`))
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid schedule patch status=%d body=%s", response.Code, response.Body.String())
	}
	var task model.SchedulerTask
	if err := db.First(&task, "id = ?", "optional_job").Error; err != nil {
		t.Fatal(err)
	}
	if task.Schedule != "@hourly" {
		t.Fatalf("invalid schedule changed persisted schedule to %q", task.Schedule)
	}
	request = httptest.NewRequest(http.MethodPatch, "/tasks/optional_job", strings.NewReader(`{"unexpected":true}`))
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown scheduler setting status=%d body=%s", response.Code, response.Body.String())
	}
	for _, action := range []string{"disable", "disable", "enable", "enable"} {
		request = httptest.NewRequest(http.MethodPost, "/tasks/optional_job/"+action, nil)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("repeated task %s status=%d body=%s", action, response.Code, response.Body.String())
		}
	}
	if err := db.First(&task, "id = ?", "optional_job").Error; err != nil {
		t.Fatal(err)
	}
	if !task.Enabled {
		t.Fatal("repeated enable operation did not restore task")
	}
	request = httptest.NewRequest(http.MethodPost, "/tasks/session_cleanup/disable", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("required task disable status=%d body=%s", response.Code, response.Body.String())
	}
	task = model.SchedulerTask{}
	if err := db.First(&task, "id = ?", "session_cleanup").Error; err != nil {
		t.Fatal(err)
	}
	if !task.Enabled {
		t.Fatal("required session cleanup task was disabled")
	}
}
