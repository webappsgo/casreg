package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func notificationCenterTestDB(t *testing.T) (*gorm.DB, model.User, model.User, model.ServerAdmin, model.ServerAdmin) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.ServerAdmin{}, &model.AdminSession{}, &model.Notification{}, &model.AdminNotification{}, &adminPreference{}); err != nil {
		t.Fatal(err)
	}
	users := []model.User{
		{Username: "notice-one", Email: "notice-one@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, Timezone: "Asia/Tokyo", AvatarType: "gravatar"},
		{Username: "notice-two", Email: "notice-two@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, Timezone: "UTC", AvatarType: "gravatar"},
	}
	if err := db.Create(&users).Error; err != nil {
		t.Fatal(err)
	}
	admins := []model.ServerAdmin{{Username: "admin-one", PasswordHash: "hash", IsActive: true}, {Username: "admin-two", PasswordHash: "hash", IsActive: true}}
	if err := db.Create(&admins).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if raw, err := db.DB(); err == nil {
			_ = raw.Close()
		}
	})
	return db, users[0], users[1], admins[0], admins[1]
}

func notificationRequestContext(request *http.Request, key string, value string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add(key, value)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func notificationIDString(id uint) string { return strconv.FormatUint(uint64(id), 10) }

func TestNotificationLocationUsesAccountServerAndTorPrecedence(t *testing.T) {
	t.Setenv("TZ", "America/Los_Angeles")
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := notificationLocation(&model.User{Timezone: "Asia/Tokyo"}, request).String(); got != "Asia/Tokyo" {
		t.Fatalf("account notification timezone = %q", got)
	}
	if got := notificationLocation(&model.User{}, request).String(); got != "America/Los_Angeles" {
		t.Fatalf("empty account timezone fallback = %q", got)
	}
	if got := notificationLocation(&model.User{Timezone: "invalid/timezone"}, request).String(); got != "America/Los_Angeles" {
		t.Fatalf("invalid account timezone fallback = %q", got)
	}

	var torRequest *http.Request
	tor := middleware.TorRequest(func() string { return "example.onion" })(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		torRequest = r
	}))
	tor.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.onion/", nil))
	if got := notificationLocation(&model.User{Timezone: "Asia/Tokyo"}, torRequest).String(); got != "UTC" {
		t.Fatalf("Tor notification timezone = %q", got)
	}
}

func TestUserNotificationsAPIIsOwnerScoped(t *testing.T) {
	db, first, second, _, _ := notificationCenterTestDB(t)
	firstNotice := model.Notification{UserID: first.ID, Type: model.NotificationTypeSecurity, Title: "First", Message: "First user"}
	secondNotice := model.Notification{UserID: second.ID, Type: model.NotificationTypeSecurity, Title: "Second", Message: "Second user"}
	if err := db.Create(&firstNotice).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&secondNotice).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &first)
	list := httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications", nil).WithContext(ctx)
	listed := httptest.NewRecorder()
	UserNotificationsAPI(db, "list").ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"title": "First"`) || strings.Contains(listed.Body.String(), `"title": "Second"`) || strings.Contains(listed.Body.String(), `"user_id"`) {
		t.Fatalf("user history was not private or owner-safe: status=%d body=%s", listed.Code, listed.Body.String())
	}
	markOther := httptest.NewRequest(http.MethodPost, "/api/v1/users/notifications/"+notificationIDString(secondNotice.ID)+"/read", nil)
	markOther = notificationRequestContext(markOther, "notification_id", notificationIDString(secondNotice.ID))
	markOther = markOther.WithContext(context.WithValue(markOther.Context(), middleware.UserContextKey, &first))
	marked := httptest.NewRecorder()
	UserNotificationsAPI(db, "read").ServeHTTP(marked, markOther)
	if marked.Code != http.StatusNotFound {
		t.Fatalf("cross-owner notification read status=%d body=%s", marked.Code, marked.Body.String())
	}
	var unchanged model.Notification
	if err := db.First(&unchanged, secondNotice.ID).Error; err != nil {
		t.Fatal(err)
	}
	if unchanged.IsRead {
		t.Fatal("cross-owner read changed another user's notification")
	}
	clear := httptest.NewRequest(http.MethodDelete, "/api/v1/users/notifications", nil).WithContext(ctx)
	cleared := httptest.NewRecorder()
	UserNotificationsAPI(db, "clear").ServeHTTP(cleared, clear)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", cleared.Code, cleared.Body.String())
	}
	var remaining int64
	if err := db.Model(&model.Notification{}).Where("user_id = ?", second.ID).Count(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatal("clear removed another user's notification")
	}
}

func TestAdminNotificationsAPIIsOwnerScoped(t *testing.T) {
	db, _, _, first, second := notificationCenterTestDB(t)
	firstNotice := model.AdminNotification{AdminID: first.ID, Type: model.NotificationTypeOperational, Title: "First admin", Message: "First"}
	secondNotice := model.AdminNotification{AdminID: second.ID, Type: model.NotificationTypeOperational, Title: "Second admin", Message: "Second"}
	if err := db.Create(&firstNotice).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&secondNotice).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	sessionValue := "admin-session-value"
	if err := db.Create(&model.AdminSession{AdminID: first.ID, TokenHash: model.HashSessionToken(sessionValue), ExpiresAt: time.Now().Add(time.Hour).UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	list := notificationRequestContext(httptest.NewRequest(http.MethodGet, "/server/administration/admin-one/notifications", nil), "username", first.Username)
	list.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	listed := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(AdminNotificationsAPI(db, "list")).ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"title": "First admin"`) || strings.Contains(listed.Body.String(), `"title": "Second admin"`) || strings.Contains(listed.Body.String(), `"admin_id"`) {
		t.Fatalf("admin history was not private or owner-safe: status=%d body=%s", listed.Code, listed.Body.String())
	}
	wrongUser := notificationRequestContext(httptest.NewRequest(http.MethodGet, "/server/administration/admin-two/notifications", nil), "username", second.Username)
	wrongUser.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	denied := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(AdminNotificationsAPI(db, "list")).ServeHTTP(denied, wrongUser)
	if denied.Code != http.StatusNotFound {
		t.Fatalf("cross-admin route status=%d body=%s", denied.Code, denied.Body.String())
	}
}

func TestUserNotificationWebActionRequiresSessionAndSafeReturnPath(t *testing.T) {
	db, user, _, _, _ := notificationCenterTestDB(t)
	notice := model.Notification{UserID: user.ID, Type: model.NotificationTypeSecurity, Title: "Security notice", Message: "Message"}
	if err := db.Create(&notice).Error; err != nil {
		t.Fatal(err)
	}
	sessionValue := "user-session-value"
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(sessionValue), StartedAt: time.Now().UTC(), LastActiveAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}, Security: config.SecurityConfig{CSRFSecret: "notification-test-secret"}}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "return_to": {"https://example.invalid/"}}
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/users/notifications/1/read", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://registry.example.com")
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: sessionValue})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	request = notificationRequestContext(request, "notification_id", notificationIDString(notice.ID))
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	action := middleware.Security(cfg)(UserNotificationWebAction(cfg, db, "read"))
	response := httptest.NewRecorder()
	action.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || strings.Contains(response.Header().Get("Location"), "example.invalid") {
		t.Fatalf("read action returned unsafe redirect or wrong status: status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var updated model.Notification
	if err := db.First(&updated, notice.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !updated.IsRead {
		t.Fatal("valid owner session did not mark notification read")
	}
}

func TestNotificationPageRendersSharedShellAndActions(t *testing.T) {
	db, user, _, _, _ := notificationCenterTestDB(t)
	sessionValue := "user-session-value"
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(sessionValue), StartedAt: time.Now().UTC(), LastActiveAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	if err := db.Create(&model.Notification{UserID: user.ID, Type: model.NotificationTypeSecurity, Title: "Security notice", Message: "Review this event", Link: "/users/security", Base: model.Base{CreatedAt: createdAt}}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}}
	request := httptest.NewRequest(http.MethodGet, "/users/notifications", nil)
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: sessionValue})
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserNotificationCenter(cfg, db, server.Assets).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `<main id="main-content" class="site-main">`) || !strings.Contains(body, "Security notice") || !strings.Contains(body, `action="/users/notifications/1/read"`) || !strings.Contains(body, `name="csrf_token"`) || !strings.Contains(body, i18n.FormatTimeForRequest(createdAt, "en", user.Timezone, false)) {
		t.Fatalf("notification history page status=%d body=%s", response.Code, body)
	}
}
